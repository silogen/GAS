<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# AMD Deskside Agent Gateway

A self-contained, **fully open-source** secure gateway for coding agents that
runs entirely on **one machine** — no orchestrator, no rack control plane, no
third-party SaaS. It governs an agent (e.g. Claude Code) on **two planes** so
that every action it takes is sandboxed and audited:

- **Tool / audit plane** — the agent's built-in tools are disabled; the *only*
  way it can touch the machine is a single MCP `run` tool. Every call flows
  through an **AXIS** sandbox (Landlock + seccomp + netns) → a **SQLite audit
  event**. Nothing runs unrecorded.
- **Inference plane** — completions flow through a transparent **Lemonade
  proxy** that optionally consults a **semantic router** to keep cheap prompts
  on a local model and escalate hard ones to a frontier model, and emits an
  `llm.request` audit event correlated to the tool plane by a shared session id.

All audit events land in a local **SQLite database** — no Splunk, no external
service, no network dependency. The DB is queryable with any SQL tool or the
bundled Python helper.

Validated on **AMD Strix Halo** (Ryzen AI Max+ 395), unprivileged.

> **AXIS *contains* every call at execution time. SQLite records *what
> happened*.** The deep-dive architecture reference is in
> [`stack/README.md`](./stack/README.md).

## What's here

| Path | What it is |
|------|------------|
| [`CAPABILITY_DEMO.md`](./CAPABILITY_DEMO.md) | Walk-up proof of selective revocation, influence isolation, and work preservation, with explicit real/scripted/later boundaries. |
| [`stack/`](./stack/) | The gateway itself — one unified daemon (`gateway/unified_server.js`) governing both the tool plane (AXIS-sandboxed `run`) and the inference plane (router + Lemonade), plus SQLite wiring and the Strix Halo bring-up. Start here. |
| [`tests/agent_harness_integrations/`](./tests/agent_harness_integrations/) | End-to-end demos of the gateway driving real agents (Claude Code, gaia) on real tasks. |
| [`tests/router_test/`](./tests/router_test/), [`tests/lemonade_test/`](./tests/lemonade_test/) | Inference-plane A/B and telemetry verification suites. |
| [`experiments/`](./experiments/) | Benchmarks: isolation latency and router tokenomics. |

## Install

On a Strix Halo deskside (or any Ubuntu/Debian x86_64 box), no sudo:

```bash
git clone git@github.com:silogen/GAS.git && cd GAS
./install.sh                      # Node 22, Claude Code 2.1.121, Go, Rust, AXIS, npm deps, unit tests
./install.sh --with-router        # + vLLM Semantic Router and its embedding models (~20 min)
./install.sh --with-defenseclaw   # + DefenseClaw 0.8.10, for the Claude Code hook
./install.sh --with-microvm       # + Firecracker, guest kernel and rootfs (~30 min)
./install.sh --check              # what is installed; installs nothing
```

`--all` is the three `--with-*` together. Re-running is safe. Node goes to
`~/.nvm`, everything else to `~/halo-toolchain` (`HALO_TOOLS`); dotfiles are
not touched. Every version is pinned in
[`stack/platforms/halo/versions.env`](./stack/platforms/halo/versions.env).

What the box needs first:

| Need | For | If missing |
|------|-----|------------|
| git, curl, python3 with venv, gcc, make, pkg-config | the build | `sudo apt-get install -y git curl python3 python3-venv build-essential pkg-config` |
| outbound HTTPS to GitHub, crates.io, npm, Hugging Face | downloads | |
| [Lemonade](https://lemonade-server.ai/install_options.html#linux) serving a model on `:13305` | the local tier | `install.sh --check` says whether it is up and which model is loaded |
| `/dev/kvm` read/write, bubblewrap, docker or podman | `--with-microvm` only | `sudo usermod -aG kvm $USER`, `sudo apt-get install -y bubblewrap podman-docker` |

AXIS is built from a fork (`amd-balatoth/axis` at `b121cf7`) that adds the
`workspace_read_only` flag the ReadOnly envelope needs
([ROCm/axis PR #40](https://github.com/ROCm/axis/pull/40)). Stock `ROCm/axis`
≤ 0.3.5 runs ReadOnly turns read-write.

## Run it

In every new shell, from the repo root:

```bash
source stack/platforms/halo/env.sh
```

**Check the gateway end to end.** `smoke.sh` starts the unified gateway once
per setting, sends a governed `run` through AXIS and an inference call, and
checks the ledger rows they leave. A setting whose dependency is missing is
skipped, not failed.

```bash
bash stack/platforms/halo/smoke.sh
#   local      router off: every call served by Lemonade
#   router     router on: an easy prompt stays local, a hard one gets a claude-* decision
#   frontier   LEMON_FORCE_FRONTIER=1: every call to the frontier model
```

`smoke.sh` starts and stops the router itself. The frontier setting needs a
key first:

```bash
export FRONTIER_UPSTREAM=https://api.anthropic.com FRONTIER_AUTH_HEADER=x-api-key
read -rs FRONTIER_AUTH_KEY && export FRONTIER_AUTH_KEY
```

For an Anthropic-compatible gateway, set `FRONTIER_UPSTREAM` to its base URL
and `FRONTIER_AUTH_HEADER` to its header (e.g. `Ocp-Apim-Subscription-Key`).
`FRONTIER_MODEL` defaults to `claude-opus-4-8`.

**Which tier serves a call** is the gateway's choice, never the client's:

| Setting | Served by |
|---------|-----------|
| default (`LEMON_ROUTER` unset) | Lemonade |
| `LEMON_ROUTER=on SEMANTIC_ROUTER_URL=…` | the router's pick: `claude-*` → frontier, else Lemonade. Router down → Lemonade |
| `LEMON_FORCE_FRONTIER=1` | the frontier model |

A frontier pick with no frontier key is served by Lemonade and recorded as
`tier=local`.

**Run the gateway yourself.** `bash stack/gateway/run_unified.sh` with the
settings above as environment; its header lists every variable. It refuses to
start if a policy does not match its committed pin. Point Claude Code at it
as [`stack/scripts/halo_claude_unified_e2e.sh`](./stack/scripts/halo_claude_unified_e2e.sh) does.
For `LEMON_ROUTER=on`, start the router first:
`bash stack/platforms/halo/start_router.sh` prints `SEMANTIC_ROUTER_URL`
(`--stop` to stop).

**DefenseClaw.** `bash stack/platforms/halo/start_defenseclaw.sh` prints
`DEFENSECLAW_URL` and `DEFENSECLAW_TOKEN_FILE`; with `CLAUDE_HOOK=log` the
Claude Code hook records DefenseClaw's verdict next to each tool call (see the
[Claude Code test's README](./tests/agent_harness_integrations/claude_code/README.md#optional-the-pretooluse-hook)).
DefenseClaw refuses a data directory with a group- or other-writable parent,
`$HOME` included: `chmod go-w ~`, or set `DEFENSECLAW_HOME` elsewhere.
`install.sh --with-defenseclaw` checks this before building.

**Session microVM.** `ARTIFACTS=$MICROVM_ARTIFACTS bash stack/isolation_sandbox/scripts/e2e-firecracker.sh`
boots sandboxes and times them; with a frontier key in `ANTHROPIC_BASE_URL` and
`ANTHROPIC_CUSTOM_HEADERS`, `ARTIFACTS=$MICROVM_ARTIFACTS bash stack/scripts/halo_claude_session_microvm_e2e.sh`
runs Claude Code with every tool call in one Firecracker VM per session
([`stack/isolation_sandbox/`](./stack/isolation_sandbox/README.md)).

**Functional loop** (the standalone inference proxy and the stdio tool plane):
`bash stack/platforms/halo/run.sh`.

**Example traces.** [`stack/scripts/example_traces/`](./stack/scripts/example_traces/README.md)
runs short scenarios (routing, microVM, admission, revoke, DefenseClaw) and
packages their ledgers for telemetry integration.

## Quick start A — Claude Code solves a SWE-bench issue, fully governed

Drives **Claude Code** to solve the real SWE-bench instance `pallets__flask-5014`
end-to-end. Claude Code's own tools are disabled, so every command it runs is
sandboxed by AXIS and audited in the local SQLite DB.

```bash
source stack/platforms/halo/env.sh
cd tests/agent_harness_integrations/claude_code

# Option 1 — Anthropic API directly
ANTHROPIC_API_KEY=<key> bash run_swebench_client.sh

# Option 2 — Anthropic-compatible gateway (bearer token)
ANTHROPIC_BASE_URL=https://your-gateway ANTHROPIC_AUTH_TOKEN=<token> bash run_swebench_client.sh
```

> If your gateway authenticates with a custom header instead of `x-api-key` /
> a bearer token (e.g. `Ocp-Apim-Subscription-Key`), set it via
> `ANTHROPIC_CUSTOM_HEADERS`:
>
> ```bash
> export ANTHROPIC_BASE_URL=https://your-gateway
> export ANTHROPIC_CUSTOM_HEADERS="Your-Header-Name: <your-key>"
> ```
>
> This applies to every test below.

Green means: Claude Code emitted `mcp__axis__run`, the edit was persisted to
the repo under the sandbox, the `axis.toolcall` events are in the SQLite audit
DB, and the graded FAIL_TO_PASS test passes (`SOLVED=yes`). See
[`claude_code/README.md`](./tests/agent_harness_integrations/claude_code/README.md).
Claude Code sends its inference straight to the key's endpoint here, so this
test governs the tool plane only; `smoke.sh` covers the inference plane.

## Quick start B — a gaia agent through the same connector

Proves the **same** connector governs a *different* MCP host: AMD's
[gaia](https://github.com/amd/gaia) agent framework. gaia drives the `run` tool
through AXIS → SQLite, unchanged — one connector, two hosts.

```bash
source stack/platforms/halo/env.sh
cd tests/agent_harness_integrations/gaia

# Option 1 — Anthropic API directly
ANTHROPIC_API_KEY=<key> bash run_gaia_integration.sh

# Option 2 — Anthropic-compatible gateway (bearer token)
ANTHROPIC_BASE_URL=https://your-gateway ANTHROPIC_AUTH_TOKEN=<token> bash run_gaia_integration.sh
```

## Results

All measured on a **Strix Halo** deskside (AMD Ryzen AI Max+ PRO 395), unprivileged.

### Governance loop — works end-to-end

| Suite | Result | Date |
|-------|--------|------|
| Unified gateway unit tests (`node --test 'gateway/**/*.test.js'` — tool plane + inference plane + gateway) | **284 pass / 0 fail** | 2026-10-01 |
| Functional loop (`run_integration.sh`) — ALLOW sandboxed, a dangerous command contained by AXIS (denied syscall → `decision=deny`), both planes correlate under one session | **green** | 2026-07-15 |

### Isolation cost — near-container security at near-native latency

Per-tool-call sandbox cost, p50, N=30 ([`experiments/latency_bench/`](./experiments/latency_bench/RESULTS.md)):

| Mechanism | p50 latency | vs bare subprocess |
|-----------|------------:|-------------------:|
| subprocess (no isolation — floor) | 2.1 ms | 1× |
| **AXIS** (Landlock + seccomp + netns) | **19.8 ms** | **~9×** |
| Docker | 244.7 ms | ~116× |
| Firecracker (micro-VM) | 460.6 ms | ~219× |
| gVisor (runsc) | 493.4 ms | ~235× |

AXIS wraps *every* tool call in a fresh sandbox for tens of milliseconds — real
Landlock+seccomp isolation ~12× cheaper than Docker and ~23× cheaper than a
micro-VM.

### Tokenomics — a local model offloads real cost

τ-bench (50 tasks) × semantic router, frontier = Opus 4.8, local =
Qwen3-Coder-30B on the APU ([`experiments/tokenomics_tau_bench/`](./experiments/tokenomics_tau_bench/RESULTS.md)):

| Metric | Router on | Frontier-only |
|--------|----------:|--------------:|
| Turns served locally | **15.7%** | 0% |
| Total cost (50 tasks) | **$28.26** | $31.19 |
| Net saving | **9.4% ($2.92)** | — |
| Tasks solved | 36 / 50 | 38 / 50 |

### Device telemetry — where the inference energy goes

Same 5 prompts through the gateway on a Strix Halo, local Qwen3-8B vs
frontier, `device_samples` at 1 s ([`experiments/gpu_telemetry/`](./experiments/gpu_telemetry/RESULTS.md)):

| Metric | Local (iGPU) | Frontier |
|--------|-------------:|---------:|
| GPU busy during calls (avg) | **98%** | 0% |
| CPU busy during calls (avg) | **8%** | 0.2% |
| APU package power during calls (avg) | **93 W** | 6 W |
| Device energy above idle | **4394 J** (2.2 J / output token) | 15 J |
| `llm.request` with a `gpu` block | 5 / 5 | 0 / 5 |

## License

Released under the MIT License — see [`LICENSE`](./LICENSE).

### Third-party components

This blueprint integrates the following open-source components, each governed by its own license:

| Component | Role | License |
|-----------|------|---------|
| [AXIS](https://github.com/ROCm/axis) | Per-tool-call sandbox (Landlock + seccomp + netns) | Apache-2.0 |
| [Lemonade SDK](https://github.com/lemonade-sdk/lemonade) | Local LLM inference server (CPU/APU, GGUF models) | Apache-2.0 |
| [vLLM Semantic Router](https://github.com/vllm-project/semantic-router) | Per-prompt difficulty-based routing (consult-only) | Apache-2.0 |
| [gaia](https://github.com/amd/gaia) | AMD agent framework (second MCP host in the gaia demo) | MIT |
| [DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw) | Optional tool-call verdicts for the Claude Code hook (`--with-defenseclaw`) | Apache-2.0 |
| [Firecracker](https://github.com/firecracker-microvm/firecracker) | Optional session microVM (`--with-microvm`) | Apache-2.0 |
| [better-sqlite3](https://github.com/WiseLibs/better-sqlite3) | Synchronous SQLite bindings for Node.js — audit event sink | MIT |

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
