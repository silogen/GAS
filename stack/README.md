<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Architecture deep-dive: Claude Code + Lemonade + AXIS + SQLite

![Deskside secure agent gateway architecture](./assets/architecture.png)

The **deskside secure agent gateway** governs a coding agent entirely on **one
machine** — no orchestrator, no rack control plane. The optional **LLM router**
runs locally as a *consult-only* step inside the inference plane (see below).

> This is the architecture reference. For the project overview and copy-paste
> quick-starts, start at the [top-level README](../README.md). The product
> launch (sealed `CLAUDE_CONFIG_DIR`, wrap-absent fail-closed, vsock bind) is
> [`HARDWIRE.md`](./HARDWIRE.md).

**Validated on Strix Halo** — the deskside target (AMD Ryzen AI Max+ 395,
unprivileged). Reproduce from [`platforms/halo/`](./platforms/halo/); setup in
[`SETUP.md`](./SETUP.md); results in [`RESULTS.md`](./RESULTS.md).

A coding agent (**Claude Code**) is governed on **both planes** by **one unified
gateway** ([`gateway/unified_server.js`](./gateway/unified_server.js)):

- **Tool / audit plane** — every side-effecting action goes through an **MCP
  `run` tool** that (1) wraps each tool call in an **AXIS** sandbox
  (Landlock + seccomp + netns) and runs it locally, and (2) builds audit events
  + manages **agent session identity**, writing them to a local **SQLite**
  database. The tool-plane modules live under
  [`gateway/tool_plane/`](./gateway/tool_plane/).
- **Inference plane** — completions flow through a transparent **telemetry
  pipeline** ([`gateway/inference_plane/`](./gateway/inference_plane/)) that
  forwards each request byte-for-byte to the local Lemonade server while, on the
  side, optionally **consulting the vLLM Semantic Router** for a per-prompt tier
  decision (`LEMON_ROUTER=on`), and emitting an `llm.request` audit event (with a
  `routing` block) to the same SQLite database.

## Architecture: one unified gateway

The unified gateway is the **default and only deployment** for the integrated
deskside product. **One daemon** ([`gateway/run_unified.sh`](./gateway/run_unified.sh))
serves inference over HTTP *and* the `run` tool over **MCP-over-HTTP** (`/mcp`),
sharing one audit ledger, one work-root lease, one wallet/identity, and an
**in-memory per-turn envelope seam** — the daemon classifies each user turn and
mints that turn's child lease in the same process, with no cross-process
correlation. Point `ANTHROPIC_BASE_URL` and `--mcp-config gateway/mcp.json` at
the one port. One broker owns the job's whole authority.

```
Claude Code ──ANTHROPIC_BASE_URL──▶ :13400  (inference: POST /v1/messages)
            ──--mcp-config─────────▶ :13400  (tool: POST /mcp, MCP-over-HTTP)
                                         │
                                 gateway/unified_server.js
                                  ├─ inference plane (router + frontier + Lemonade)
                                  ├─ tool plane (AXIS sandbox + broker + leases)
                                  └─ one SQLite audit ledger + one wallet
```

The `/mcp` tool endpoint is **hardened** (it is a network listener, unlike a
stdio pipe): loopback bind + bearer token + Origin validation (DNS-rebinding
guard). See [`gateway/run_unified.sh`](./gateway/run_unified.sh) for the config.

A model call is what moves a turn: on a new user prompt the gateway classifies
it, revokes the previous turn's leases and mints the next, unless the new
turn asks for exactly the authority the current lease was minted under,
which then keeps it (`GAS_TURN_LEASE`). With
`GATEWAY_MODEL_AUTH=token` (production, and every subagent's session) a model
call needs the same token: give the harness `ANTHROPIC_AUTH_TOKEN` (or
`ANTHROPIC_API_KEY`) set to it. The harness in the session VM gets the
gateway's own, however it was set. A subagent's session has a token of its own,
never its parent's: `scripts/spawn_subagent_session.sh` mints one and hands it
on as `GATEWAY_MCP_TOKEN` and `ANTHROPIC_AUTH_TOKEN` in place of every copy of
the parent's, and `delegate` gives each subagent's gateway its own, which its
harness sends. A call without it is refused and recorded
(`axis.model_auth_denied`) before anything reads it, so a subagent's harness or
any other process that reaches the port cannot start, revoke or re-classify the
session's turns. The gateway takes the token off before the request goes
upstream ([`gateway/model_auth.js`](./gateway/model_auth.js)).

### Reusing a single plane standalone (two-process)

The plane modules are plain libraries, so each plane also ships a standalone
entrypoint for the case where **another MCP host** must drive the tool plane
independently of inference (e.g. the [gaia demo](../tests/agent_harness_integrations/gaia/),
which speaks stdio MCP):

- [`gateway/tool_plane/server.js`](./gateway/tool_plane/server.js) — the tool
  plane as a **stdio MCP server** (registers `run` + `session_info`).
- [`gateway/inference_plane/server.js`](./gateway/inference_plane/server.js) —
  the inference plane as a **standalone HTTP proxy**.

Run that way, the two processes correlate through the shared SQLite ledger (the
proxy proposes the turn envelope via an `llm.turn_classified` row the connector
reads) instead of the in-process seam. For stdio MCP hosts talking to the unified
daemon, [`gateway/mcp_stdio_bridge.js`](./gateway/mcp_stdio_bridge.js) adapts
stdio ⇄ the daemon's HTTP `/mcp`. Both paths enforce the same per-lease envelope
policies through AXIS. The rest of this document describes the planes; it applies
to either the in-process daemon or the standalone entrypoints.

## The two-plane model

![Unified gateway: both planes in one daemon](./assets/architecture.png)

- **Inference plane** — Claude Code points `ANTHROPIC_BASE_URL` at the
  **gateway**, not directly at Lemonade. The gateway forwards each request
  byte-for-byte to Lemonade's Anthropic-compatible API (a quantized Qwen3 model
  served locally on the APU), and on the side emits an `llm.request` event. With
  `LEMON_ROUTER=on` it also **consults** the vLLM Semantic Router per prompt: a
  hard prompt gets a **frontier** decision (escalate to a paid Anthropic-compatible
  gateway, e.g. an Anthropic-compatible `claude-*` endpoint) and a simple prompt stays **local**.
  The router is consult-only and **fail-open** — a router hiccup, or a frontier
  decision with no key configured, keeps the request on the local tier. Full A/B
  in [`../tests/router_test/`](../tests/router_test/). With `GAS_INGRESS=on`
  (the production default) the gateway also screens every tool result before
  it is routed, and governs what the agent sends to outside tools. The control
  is on authority, not on what the model has read: a result DefenseClaw vetoes
  is replaced by a notice, and a result from outside the workspace, or one
  DefenseClaw flags, taints the session, which then holds each turn at
  ExecuteLocal or narrower with no egress unless the approver grants more.
  Outside MCP servers registered with the gateway (`GAS_MCP_SERVERS`) are
  reached only through it: what goes out to them is checked for secrets and
  personal data first, and a tainted session may call only those marked
  trusted. That is the one exception to byte-for-byte. A stdio server's own
  code runs contained: the launcher (`mcp_launcher/`) starts it as its own
  account, under its own AXIS policy, in its own cgroup, with no network
  unless its entry names hosts, and stops it with the gateway. Web search, the
  provider's own included, is off the model path; the gateway's `web_search`
  is the governed one, where a catalog row names a search provider: each query
  is checked before it leaves and recorded, and its results taint the session.
  Workspace content is trusted by where it comes from: an instruction reworded
  past DefenseClaw's rules in a repo file or a dependency reaches the model
  untainted, and only the authority limits, the outbound checks and the
  approver contain it.
- **Tool / audit plane** — Claude Code is launched with `Bash`, `Read`,
  `Write`, `Edit`, … **disallowed**, so the *only* way the model can act on the
  machine is the gateway's `run` tool. That gives **complete audit coverage**:
  every action flows through AXIS + the SQLite audit event builder. Where a
  catalog row names sites, the gateway also serves `web_fetch`: a GET on the
  host of a text page, screened like any outside content.

**AXIS = isolation/enforcement layer. The SQLite events = the audit record.**
AXIS *contains* every call at execution time — a dangerous command (e.g. reading
`~/.ssh`) has its syscall denied, so it exits non-zero and is recorded with
`decision=deny` — and the event records *what happened*.

## Layout

```
stack/
  README.md                 this file
  SETUP.md                  step-by-step bring-up on a Strix Halo deskside
  RESULTS.md                verified run results
  package.json              root npm package (deps for the whole stack)
  gateway/                  the UNIFIED gateway — THE architecture
    unified_server.js       one daemon: inference (HTTP) + `run` tool (MCP-over-HTTP)
    run_unified.sh          launcher (verifies envelope policy pins, then serves)
    device_daemon.js        node device sampler run as a user service (platforms/halo/install_service.sh),
                            so device_samples continue with no gateway running
    mcp.json                example .mcp.json (HTTP transport) for the daemon
    mcp_stdio_bridge.js     adapts a stdio MCP host to the daemon's HTTP /mcp
    outside_mcp.js          outside MCP servers (GAS_MCP_SERVERS): offered through /mcp, definitions screened, calls checked
    web_fetch.js            WebFetch: GET of a text page on the host, from sites a catalog row names
    outside_launcher.js     the client side of the launcher's socket, for a contained stdio server
    mcp_schema.js           JSON Schema -> Zod shape, for re-offering another server's tools
    tool_plane/             tool/audit-plane modules (AXIS + broker + leases + SQLite)
      server.js             standalone stdio MCP server (for other MCP hosts, e.g. gaia)
      identity.js           agent session identity (session/user/tenant/device, seq) + wallet
      broker.js             sole lease-authority writer: mints work-root + per-turn children
      turn_lease.js         per-turn child-lease mint from the classified envelope
      axis.js               AXIS argv build + sandboxed exec + log stripping
      run_handler.js        the `run` admission + exec + audit pipeline
      admission.js          the admission engine both servers ask before the broker commits a call
      session_sandbox.js    SANDBOX_SOCKET: run admitted commands in the session's microVM
      catalog_session.js    catalog/JEV/LAYA admission for session-start
      chokepoint.js         D0 gating attestation (verification chokepoint)
      sqlite_events.js      SQLite audit event builder + local DB sink
      trace.js              per-turn trace reader (two-process seam; reads the proxy statefile)
      otel.js               OTEL envelope (event_id, schema_version, resource, ...)
      test/                 node --test unit tests
    inference_plane/        inference-plane modules (router + frontier + Lemonade + telemetry)
      server.js             standalone transparent reverse proxy; createInferenceProxy factory
      router.js             SemanticRouterClient (consult-only classify, fail-open)
      turn_classify.js      per-turn envelope classifier (keyword / JEV / LAYA / replay)
      ingress_screen.js     screens each tool result before routing (withhold / taint; llm.ingress), and the router's background check
      identity.js           per-session identity for llm.* events
      anthropic.js          request/response + SSE parsing (Anthropic + OpenAI shapes)
      sqlite_events.js      llm.request/session builder (+ routing/gpu/otel blocks) + SQLite sink
      trace.js              per-turn trace authority (two-process seam; writes the statefile)
      translate.js          Anthropic ⇄ OpenAI body translation for mixed upstreams
      otel.js               OTEL envelope + GenAI (gen_ai.*) span attributes
      gpu.js                amdgpu-sysfs GPU sampling for local inference (busy/mem/power/energy)
      gpu_metrics.js        APU gpu_metrics table: NPU, CPU power/clock, throttle
      host_metrics.js       /proc + k10temp + statfs: CPU busy/temp, memory, disk, uptime
      device_sampler.js     continuous device_samples ticks (unified daemon)
      gpu_errors.js         GPU RAS / PCIe AER error totals for device_samples
      runtime_health.js     Lemonade / router health check per device_samples tick
      test/                 node --test unit tests (routing, cross-plane, OTEL, trace, GPU, device)
  shared/                   plane-agnostic libraries (lease authority, catalog, wallet,
                            policy digests, SQLite ledger, LAYA/JEV selectors, envelope policy)
    sink_contract.js        the sink interface every audit sink implements (SQLite ledger, JSONL fallback, Splunk)
    ingress.js              tool results in a request, their source class, withholding, the taint cap
    outside_containment.js  what a contained outside MCP server may reach: its fields, limits, the overlap checks, its digest
    router_checks.js        the semantic router's jailbreak check (experimental), canary-verified
    splunk_hec_sink.js      the Splunk sink, for the ledger's witness copy
    admission/              admission engines: the contract, AMD rules, a DefenseClaw client
    ledger_shipper.js       copies the ledger's committed events to Splunk's main index
  isolation_sandbox/        session microVM: host helper, in-guest runner, guest image, client
  mcp_launcher/             runs each outside stdio MCP server contained (root, platforms/halo/install_mcp_launcher.sh)
    launcherd.mjs           its own account, its AXIS policy, its cgroup; killed with the gateway
    install_config.mjs      each server's policy and the launcher's config, from the GAS_MCP_SERVERS list
    protocol.js             the launcher's socket protocol, shared with gateway/outside_launcher.js
  lemonade/
    run_lemonade.sh         install Lemonade, serve a local GGUF model on the APU
  platforms/                per-machine bring-up profiles (NOT stack components)
    halo/                   Strix Halo deskside: env/setup/run + the 3 envelope policies, the outside MCP base policy and limits + pins
  splunk/
    ship_ledger.mjs         copies the ledger's new events to Splunk; the orchestrator or a timer runs it
  claude_code_hook/         optional Claude Code PreToolUse hook: logs only, into its own index
  mcp.json                  example .mcp.json pointing at the standalone stdio tool plane
  mcp_probe.mjs             scripted MCP client (control-plane test, model-independent)
  run_integration.sh        functional runner: does the governed loop work end-to-end?
  scripts/                  posters, e2e runners, policy-digest + gating attestation gates
    audit_read.mjs          read events back from SQLite or Splunk with the same filters
    admission_demo.sh       admission with real AXIS, and the ledger's copy in Splunk (demos/admission/)
  artifacts/                test outputs
```

### Functional verification

`run_integration.sh` is the functional runner. Green = the governed loop works:
an allowed command runs sandboxed, a dangerous command is *contained* by AXIS (a
denied syscall makes it exit non-zero, recorded as `decision=deny`), and both
planes audit under one session. Results: [`RESULTS.md`](./RESULTS.md).

## The tool-plane pipeline (per `run` call)

1. **identity** — ensure the session is started (emit `axis.session_start`
   once); assign a `seq`. Session id from `AXIS_SESSION` or a minted `cc-<uuid>`;
   carries `user` / `tenant` / `device_id`. The broker binds a durable
   work-root lease (explicit `AXIS_LEASE_ID`, `AXIS_NEW_WORK`, or a mint when
   this identity has no live root in the ledger) and, per user turn, a child lease carrying
   that turn's envelope → its own digest-pinned AXIS policy. A presented lease
   binds only to a session its owner admits: work whose owner the kernel named
   only to a session acting as that uid (`principal_mismatch` otherwise).
2. **AXIS exec** — `axis run --policy <p> -- bash -c "<cmd>"`, capturing
   stdout/stderr/exit, with AXIS's own banners stripped. The policy is the one
   selected for the acting lease's envelope (ReadOnly / ExecuteLocal /
   WriteCapable). A dangerous command is *contained* here: the offending syscall
   is denied, so it exits non-zero and is recorded with `decision=deny`.
3. **SQLite event** — build an `axis.toolcall` event (identity + policy +
   redacted command + `decision` + result exit/duration + the acting
   `lease_id`/`envelope`/`policy_digest`) and write it to the local SQLite audit
   DB.
4. return stdout/stderr/exit to Claude Code.

`GAS_POLICY_ENGINES` names the policy engines that judge each call before the
broker commits it. `defenseclaw` is Cisco DefenseClaw, on its Claude Code hook
route with the AMD rule pack; `amd` is the AMD rules, in process. The default,
`defenseclaw,amd`, asks both and enforces the stricter verdict: the two parse
commands differently, so each refuses commands the other admits, and neither
can admit what the other refuses. Whatever the engines, the verdict is
enforced, a refused call never reaches AXIS, and the connector still refuses a
revoked lease whatever an engine says. The
rules and a demo: [`demos/admission/`](./demos/admission/README.md).

On shutdown (stdin close / SIGTERM): emit `axis.session_end`.

The event schema is stable across both planes
(`axis.session_start | toolcall | session_end`, `identity.session`,
`policy.source`, `command.argv_redacted`, `decision`, `result.exit`) so they
land the same shape in SQLite.

## The inference-plane pipeline (per completion)

The inference plane is a transparent reverse proxy: non-message paths (health,
model list) are forwarded silently; only `POST /v1/messages` and
`/v1/chat/completions` produce telemetry. Per audited request:

1. **identity** — emit `llm.session_start` once; assign a `seq`.
2. **routing decision** (only if `LEMON_ROUTER=on`) — `router.route(prompt)`
   POSTs to the semantic-router classify API (`/api/v1/classify/intent`, **no
   inference, no Envoy**) and maps the recommended model to a **tier**: a
   `claude-*` / frontier-model recommendation ⇒ `frontier`, else `local`. Any
   error/timeout ⇒ `local` (fail-open).
3. **forward** — to the local Lemonade upstream **byte-for-byte**; only on a
   *honored* frontier escalation (router says frontier **and** a frontier key is
   set) does the gateway swap the upstream base, attach the frontier auth header,
   and rewrite the body `model`. A frontier decision without a key is **recorded
   but served local** (fail-safe).
4. **additive response headers** — `x-lemon-router`, `x-lemon-tier`,
   `x-lemon-selected-model`, `x-lemon-complexity`, `x-lemon-fallback-reason` (the body is never altered).
5. **SQLite event** — build an `llm.request` event (identity + model + endpoint +
   timing + token counts + a **`routing` block**) into the same SQLite audit DB
   (`sourcetype=axis:llm`); `routing` is `null` on a plain passthrough build
   (router disabled). See [`TELEMETRY_CONTRACT.md`](./TELEMETRY_CONTRACT.md) §8.

On shutdown: emit `llm.session_end`. The two tiers:

| Tier | Backend | Cost | Route |
|------|---------|------|-------|
| local | Lemonade `Qwen3-8B-GGUF` on CPU (`:13305`) | free | simple / factual prompts |
| frontier | Anthropic-compatible gateway `claude-*` (configurable) | paid | hard reasoning / proofs / planning |

## One session id across both planes

In the **unified daemon** both planes run in-process and share the same
`identity.session` and wallet by construction — the per-turn envelope seam is an
in-memory hand-off, so correlation is automatic.

When the planes run as **separate processes** (the standalone entrypoints), they
have **independent lifecycles** (each mints its own
`*.session_start`/`*.session_end`, and `seq` counts per plane). They only line up
in SQLite if they stamp the **same** `identity.session` — so a single query
returns an agent's LLM calls *and* its tool calls for one logical run. Getting
that shared id is a small env-var contract.

**How each plane resolves `identity.session`:**

| Plane | Source of truth | Resolution order | Minted fallback |
|-------|-----------------|------------------|-----------------|
| Tool / audit (`gateway/tool_plane`) | `AXIS_SESSION` | `AXIS_SESSION` | `cc-<uuid>` |
| Inference (`gateway/inference_plane`) | `AXIS_SESSION` (with an `LLM_SESSION` override) | `LLM_SESSION` → `AXIS_SESSION` | `lp-<uuid>` |

**The contract: export one `AXIS_SESSION` and leave `LLM_SESSION` unset.**
Whatever launches Claude Code sets `AXIS_SESSION`; both planes inherit it (the
tool plane uses it directly, the inference plane falls back to it because
`LLM_SESSION` is unset), so both emit under the same id:

```bash
# launcher sets ONE session id; both planes inherit it (LLM_SESSION stays unset)
export AXIS_SESSION="cc-$(uuidgen)"      # e.g. cc-9f31…
#   tool plane   -> identity.session = $AXIS_SESSION
#   inference    -> identity.session = $AXIS_SESSION   (LLM_SESSION unset)
```

The result in the SQLite audit DB — six events, two planes, **one id**:

```
llm.session_start    cc-9f31…      (sourcetype=axis:llm)
llm.request          cc-9f31…      (sourcetype=axis:llm)
axis.session_start   cc-9f31…      (sourcetype=axis:toolcall)
axis.toolcall        cc-9f31…      (sourcetype=axis:toolcall)
axis.session_end     cc-9f31…
llm.session_end      cc-9f31…
```

```sql
-- both planes for one logical agent run
SELECT * FROM events WHERE json_extract(body, '$.identity.session') = 'cc-9f31…' ORDER BY time;
```

**Footgun:** setting a per-plane `LLM_SESSION` (or a different `AXIS_SESSION` per
process) makes the inference plane stamp a *different* id and **breaks**
correlation — `LLM_SESSION` exists only as a deliberate per-plane override. With
nothing injected at all, each plane mints its own prefixed id (`cc-…` vs `lp-…`)
so unrelated runs never collide by accident. Under `GAS_PROFILE=production` the
standalone inference proxy refuses both; the unified gateway sets the two ids
itself.

The session only joins rows. Within it, a turn, a tool call and its result,
and a subagent's place under its parent link by keys of their own
([`TELEMETRY_CONTRACT.md`](./TELEMETRY_CONTRACT.md) §8.1 and §10).

This two-process seam is locked at the code level by
[`gateway/inference_plane/test/cross_plane_session.test.js`](./gateway/inference_plane/test/cross_plane_session.test.js)
(a future env-var rename or fallback-order change fails the unit test). See
[`TELEMETRY_CONTRACT.md`](./TELEMETRY_CONTRACT.md) "the correlation seam".

## Configuration (env)

| Var | Default | Meaning |
|-----|---------|---------|
| `GATEWAY_PORT` | `13400` | unified daemon listen port (inference + `/mcp`) |
| `GATEWAY_BIND` | `127.0.0.1` | bind host (loopback-only by default) |
| `GATEWAY_MCP_TOKEN` | _(minted)_ | bearer token required on `/mcp`, and on model calls with `GATEWAY_MODEL_AUTH=token`; printed at startup if unset. With `GATEWAY_SESSION_DOOR`, only until the session starts: from then on both take the session's own token alone, which the door hands the account that started it, and this one gets 401 |
| `GATEWAY_MODEL_AUTH` | `off` (`token` under `GAS_PROFILE=production`, which refuses `off`, and for a subagent's session) | `token`: a model call must carry `GATEWAY_MCP_TOKEN` (once a door's session has started, the session's token instead) as `Authorization: Bearer` (`ANTHROPIC_AUTH_TOKEN`) or `x-api-key` (`ANTHROPIC_API_KEY`), taken off before the request goes upstream. Without it: 401 and `axis.model_auth_denied` (the first at once, then at most one per 10 s with a count), before any turn is started, ended or classified. A bare `HEAD /`, Claude Code's check that its endpoint is reachable, is answered by the gateway itself |
| `CLAUDE_CONFIG_DIR` | sealed temp (product launch) | never `~/.claude`. `axis_seal_config` in [`scripts/tool_gating.env.sh`](./scripts/tool_gating.env.sh). A new one (sealed, or a conversation's from `scripts/work_conversation.mjs`) starts with Claude Code's first-run theme and welcome answered (`shared/harness_config.js`); the API key and folder trust prompts stay with the person. On Windows, `gas.ps1 claude` keeps one directory, `%USERPROFILE%\.gas\claude`, and answers the same two there the first time, so the person answers folder trust once. Interactive `claude` without this is out of product. Probe: [`scripts/probe_launcher_settings.sh`](./scripts/probe_launcher_settings.sh). |
| `AXIS_WRAP_AGENT` | unset (off) | `1` wraps the Claude process tree in host AXIS ([`scripts/wrap_agent_axis.sh`](./scripts/wrap_agent_axis.sh)) |
| `AXIS_WRAP_REQUIRED` | unset (off) | `1` → wrap-absent **fails the launch**. Do not default this on Halo e2e (would fail demos). Test: [`scripts/wrap_required.test.sh`](./scripts/wrap_required.test.sh). |
| `AXIS_HOST_POLICY` | `axis-policy-agent-host.yaml` beside the child policy | parent wrap policy: gateway-only `127.0.0.1:13400`, no `~/.claude`, no docker.sock |
| `GATEWAY_CHANNEL` | `1` with product `HARNESS_IN_VM` | unix HTTP only + `axis-channel` mint (`SCM_RIGHTS`). No loopback TCP. `0` keeps TCP `:13400` (older Halo e2e). |
| `HARNESS_IN_VM` | `1` (product) | startHarness in the session VM (needs `GATEWAY_CHANNEL=1`, `SANDBOX_SOCKET` and `HARNESS_ARGV`; without one of them the gateway refuses to start). `0` keeps host Claude (older Halo e2e, SWE `claude_job.sh`) and is what launchers without a harness set (`platforms/halo/smoke.sh`, `scripts/example_traces/run.sh`). |
| `HARNESS_ARGV` | _(unset)_ | JSON array: what the session VM starts as uid 10000. `axis_guest_claude_argv "<prompt>"` (`scripts/tool_gating.env.sh`) gives the claude on the read-only harness drive, packed by `platforms/halo/install_microvm.sh` into the helper's `harness_source`, with what the launch opens of Claude Code (`GAS_HARNESS_TOOLS`, `GAS_PROJECT_MEMORY`, planning, `GAS_HARNESS_PROMPT`, `GAS_SKILLS`) and `ENABLE_TOOL_SEARCH=false` in its `--settings`, and exports the launch record (`GAS_HARNESS_LAUNCH`) and the conversation id for the gateway started after it; `axis_guest_claude_tty_argv` opens the same for Claude's own interface. The gateway gets it as one environment string, which Linux caps at 128 KiB: a launch past that stops (exit 2). No default: a probe has to be named. The installed services take it from `install_service_accounts.sh --harness-argv`, or without one the installer's default (Claude's own interface on a terminal, which the desk user attaches to with `gas claude`; `default_harness` in `platforms/halo/service_env.sh`), whose launch record the installer writes to `gateway.env` with it. A `--harness-argv` comes with no record. |
| `HARNESS_TTY` | `0` | `1` starts the harness in the session VM on a pty, detached: its own interface, not a `-p` run (a `HARNESS_ARGV` with `-p` or `HARNESS_WAIT` is refused, and so is one in `bypassPermissions`; `axis_guest_claude_tty_argv [mode]` in `scripts/tool_gating.env.sh` builds one). Only under `GAS_UNGOVERNED_TOOLS=refuse`: a person types to it, so its model calls stop at a tool the gateway did not offer. Only under `GAS_UNGOVERNED_TOOLS=refuse`: a person types to it, so its model calls stop at a tool the gateway did not offer. Its environment has `TERM` and `COLORTERM`, not `CI`, with Claude Code's IDE auto-connect, plugin-marketplace install and install checks (`DISABLE_INSTALLATION_CHECKS`; the session VM has no native install) off and `~/.local/bin` last on `PATH` (for the check that runs even so); a rootfs whose runner predates these settings refuses them (`install_microvm.sh` rebuilds it); and the launch seeds its first-run state, so it opens at its prompt. The sandbox's owner attaches a terminal with `node scripts/gas_terminal.mjs attach`; a person whose session the session door started, with `node scripts/session_door.mjs start --interactive`, which the broker checks against the work's lease and records (`axis.terminal.attach`/`detach`; a lease it no longer confirms closes the terminal). Ctrl-] detaches; the window title says GAS while attached, which the harness cannot fake; what the harness draws passes the sandbox helper's filter first (`isolation_sandbox/README.md`). The broker's harness receipt covers the terminal and the seed. The harness runs under its profile (`isolation_sandbox/README.md`), so a command typed after `!` in Claude Code's interface starts nothing. |
| `HARNESS_TTY_ROWS`, `HARNESS_TTY_COLS` | `40`, `120` | The pty's size until a terminal attaches and sends its own (1 to 1000 each). |
| `HARNESS_TERM` | `xterm-256color` | `TERM` for a harness on a terminal. |
| `AXIS_CHANNEL_SOCK` | `$STATE_ROOT/channel/mint.sock` | mint socket; wrap fails without it |
| `AXIS_CHANNEL_COOKIE_FILE` | `$STATE_ROOT/channel/cookie` | 32-byte cookie (hex). Not the channel; it binds mint to this launch |
| `AXIS_CHANNEL_PRELOAD` | `libaxis_channel.so` beside `axis-channel` | `connect()` to the gateway address becomes the minted fd |
| `AXIS_CHANNEL_BIN` | `axis-channel` on `PATH` / `HALO_TOOLS/bin` | mint server + wrap pid pin + guest-proxy |
| `AXIS_CHANNEL_DIR` | `$TMPDIR/axis-channel/<id>` | 0700 dir for `http.sock` + `mint.sock`. Under `{tmpdir}` so the host wrap can open them. Helper `harness_http_unix` is `http.sock`. The installed services use `/run/gas-channel/private`. |
| `AXIS_CHANNEL_HTTP_SOCK` | `$AXIS_CHANNEL_DIR/http.sock` | Where the channel's HTTP listens. The installed services use `/run/gas-channel/http.sock`, outside the 0700 channel directory, so they can share it. |
| `GATEWAY_CHANNEL_GID` | _(unset)_ | The group that may connect to `AXIS_CHANNEL_HTTP_SOCK`: its directory becomes 0710 and the socket 0660 in that group. It must be outside `AXIS_CHANNEL_DIR`, which `axis-channel` keeps 0700 (the gateway refuses to start otherwise). The installer sets `gas-channel-socket`, holding `gas` and `gas-sandbox`, so the sandbox helper under its own account reaches the gateway. |
| `AXIS_BIN` | `axis` | AXIS binary: ROCm/axis at the commit `platforms/halo/versions.env` pins, `main` `a4cf70e` (the 0.3.5 release rejects ReadOnly's `workspace_read_only`; below Landlock ABI 9, AXIS before ROCm/axis#98 lets a call connect to host Unix sockets). `run_unified.sh` refuses to start unless the AXIS that runs the calls (this one, or the session sandbox's with `SANDBOX_SOCKET`) loads every envelope policy and each contains, including no connect to a host Unix socket: `scripts/probe_envelope_policies.mjs`. Commands get `TMPDIR` at the policy's `{tmpdir}`, `<lease>/.axis-tmp`, which AXIS creates for each call . A timed-out or cancelled call leaves it, and AXIS then refuses the lease's next call (EEXIST, seen with 0.4.0): once no call of the lease runs, about 2 s later (so the cut call's command is gone) and with lease limits once its cgroup is empty, the gateway removes it, and the lease's next call waits for that. It is never copied into the next turn's lease. Calls of one lease that overlap still refuse each other (EEXIST) |
| `AXIS_POLICY_DIR` | `platforms/halo` | dir holding the 3 envelope policies + pins |
| `AXIS_POLICY` | `<policy_dir>/axis-policy-readonly.yaml` | the policy the start gate pins and the AMD rules read deny paths from. Tool calls never run under it: every lease runs under its envelope policy, a lease without an envelope (the root) under ReadOnly, and a call whose policy fails its pin (ReadOnly included) is refused |
| `AXIS_CATALOG` | `catalog/deskside.catalog.json` | capability catalog, read and pin-checked once at start. The gateway classifies and proposes from that copy (every turn, session admit and `run` role in the process); with `GAS_BROKER_SOCKET` the broker mints only from its own copy, read the same way from its own env. An edit reaches proposals at the next gateway session. The ledger's writer (the broker, or the gateway without one) grants under its copy narrowed by the file as it is now: an edit that narrows a row, or asks it for approval, applies at once, and the leases it no longer fits are revoked and admitted again under the edited row (asking for approval if it now needs it), while leases of every other row carry on; an edit that widens a row applies once the writer restarts (TELEMETRY_CONTRACT §17, lease stamp). The installed services take `catalog/interactive.catalog.json` or this one (`--catalog`, [SETUP.md](./SETUP.md)). A row may name AXIS capabilities, `"axis": ["rocm"]`; only the pinned `platforms/halo/axis-capabilities.yaml` says what a name grants (read-only paths and, outside ReadOnly, device nodes), and a row naming an undefined one, or one that grants devices on ReadOnly, does not start. A lease records the names it was granted and runs under its envelope policy plus those; a held turn gets none. The shipped catalogs grant Testing, and the interactive catalog's Development, `rocm` (read-only `/opt/rocm`; the session microVM's guest image has no ROCm, so there AXIS skips the path). A row's `egress` may include a `web` item (`{"audience":"web","sites":["https://…/"],"pages":"allow"\|"require_approval"}`, optionally `trusted` prefixes that do not taint by origin, empty by default, and `limits` that only lower 256 KiB / 15 s / 20 pages / 5 redirects / `result_chars`): the gateway then serves `web_fetch` (`gateway/web_fetch.js`), and the Claude Code launch allows it. GET over HTTPS, text only; the URL is judged as data leaving; each redirect is checked again; a page is fetched once and kept for the session; a result returns up to `result_chars` (`GAS_WEB_FETCH_RESULT_CHARS`, 512 at least) from `start` (the beginning when start is omitted), and a cut names the next start; a page from an untrusted prefix taints the session, and a tainted session fetches only trusted prefixes, and nothing where its row has other egress. A refusal or failure is GAS's own words and does not taint. The shipped catalog gives Research a `web` item: the Python 3, MDN, Node.js API and ROCm documentation, each both a site and a trusted prefix, pages `allow`. To fetch elsewhere, add a site; a site that is not also trusted taints the session after its first page |
| `GAS_AUTHORITY_MANIFEST` | _(unset; production requires it)_ | the authority manifest (`shared/authority_manifest.js`): the SHA-256 of the catalog, the three envelope policies, `axis-capabilities.yaml` and `lease-limits.yaml`, with a version, signed (`<manifest>.sig`) by a key in `GAS_AUTHORITY_ANCHORS`. Set, those files are trusted only as it names them and their `.digest` pins are not read: every process that reads them refuses one that differs, the broker at start and again before each exec, through the receipt's policy digest. Each process checks it once at start and keeps it. The broker refuses a version below the highest its ledger accepted (`broker.authority_manifest`), or a version it accepted before with other contents, and stamps every lease it mints with `authority_version`. Build and sign one with `scripts/sign_authority_manifest.mjs`; check one with `scripts/verify_authority_manifest.mjs`. A change to a file it names needs a higher version: the broker refuses an older one and a version reused with other contents |
| `GAS_AUTHORITY_ANCHORS` | _(unset; production requires it)_ | the trust anchors: the Ed25519 or ECDSA P-256 keys that may sign the manifest, revoked key ids, and `min_version`, a floor for a box whose ledger has none yet. They are read through one descriptor that follows no link. Production refuses anchors that anyone but root could write or replace, through the file or any folder above it as the path resolves (a sticky folder lets only an entry's owner replace it), checked on that descriptor before a byte is used (`install_broker.sh` installs them in `/etc/gas/trust`). `install_service_accounts.sh` requires `--authority-manifest` and `--authority-anchors` for every install and every upgrade, `--profile dev` included, because the broker it writes is production either way; a re-run keeps the installed pair. Before anything changes it checks the catalog it will keep and the policies in the tree it is about to copy, and names a file that differs so it can be re-signed at a higher version. A desk you control makes a test pair with `scripts/sign_authority_manifest.mjs --new-key`; production anchors come from the signing service, not from a key written onto the box to let the installer proceed. On Windows, where that ownership cannot be checked, production refuses the anchors |
| `AUDIT_DB` | `./audit.db` | SQLite audit DB path (shared ledger) |
| `GATEWAY_LOG` | `<AUDIT_DB>.log` | For operators debugging the gateway: the gateway's and the stdio connector's own log lines (turns classified, leases minted, approvals, errors), which are not ledger events; also on stderr. Each line is stamped with the time and session and redacted as the ledger redacts a command; the file is capped at 10 MB with one older copy (`.1`). Agents never see it: it sits beside the ledger, outside every lease's workspace. A path names another file; `off` keeps stderr only |
| `AXIS_SESSION` | minted `cc-<uuid>` | session id |
| `AXIS_PARENT_SESSION` | _(unset)_ | a subagent's session only: the session whose turn started it (`scripts/spawn_subagent_session.sh` sets it from the spawning `AXIS_SESSION`). Once the broker has bound a lease minted under another, each request on DefenseClaw's Claude Code hook route names it as `parent_session_id`, so DefenseClaw files the subagent under its parent while the subagent's chains and correlation stay under its own session id. A top-level session ignores it |
| `AXIS_USER` / `AXIS_TENANT` / `AXIS_DEVICE_ID` | derived | identity fields. `AXIS_USER` unset ⇒ the resolved OS login user (`identity.user_source=os`); set ⇒ `user_source=env`. Both are asserted — `user_source` records the trust level. With `GATEWAY_SESSION_DOOR` the kernel names the user instead (`user_source=kernel`), and `AXIS_USER`, when set and without `GATEWAY_DESK_USERS_FILE`, is the one account the door lets start the session. |
| `GATEWAY_SESSION_DOOR` | _(unset)_ | a unix socket where the session's user starts it (`gateway/session_door.js`; `scripts/session_door.mjs start`). The gateway reads that caller's uid from the kernel (`SO_PEERCRED`) and the session, its events (`identity.uid`) and its leases (`principal_uid`) are that account's. Nothing in the session runs before: model calls and `/mcp` get 403 `session_not_started`, and outside MCP servers (`GAS_MCP_SERVERS`) start only then. The start answers its owner with the session's token, which `/mcp` and model calls then require (`GATEWAY_MCP_TOKEN`); `session_door.mjs start` writes it, mode 0600, to `--token-file`, else `GAS_SESSION_TOKEN_FILE`, else `$XDG_RUNTIME_DIR/gas-session-token` when that directory exists, else `~/.gas-session-token`, and never prints it. The first uid owns the session; root, any other uid, and in the system layout the gateway's own account are refused and recorded (`axis.session_door`). Only that uid reads the session's state (`session_door.mjs show`); anyone else is told only that it started. That state also has the current turn's hold under `held`; `session_door.mjs status` and `watch` print it in one line. A start beside live work of that user's binds none and names it (`unbound`, `resume_unresolved`); `start --new-work` is that start's `AXIS_NEW_WORK`, which the configuration cannot carry, and mints a new root; `start --resume <lease>` is that start's `AXIS_LEASE_ID`, bound only if the work is the caller's (`principal_mismatch` otherwise, recorded as `axis.lineage.principal_mismatch`). `GET /session/work` (`session_door.mjs work`) lists the caller's own work a start would offer, the last active first, with when each started, was last active and expires; refused as a start would be, it records and binds nothing. Once the session's work is no longer active (an approver's stop, a revoke, its expiry), its answers say so (`work_ended`, with the approver for a stop): that session takes no other work. One door per path: a gateway refuses to start where a door answers (another gateway's session) or where anything but a socket is, replaces a socket no one answers on, and when it stops removes the path only while it is still its own door. The installed services set `/run/gas-session/door.sock` |
| `GATEWAY_SESSION_DOOR_GID` | _(unset: 0600)_ | the door's group (mode 0660): who may reach it. Who they are is the kernel's answer, not the group |
| `GATEWAY_DESK_USERS_FILE` | _(unset)_ | with `GATEWAY_SESSION_DOOR`, the accounts that may start the session, one per line (`#` comments): read again on every start, so a desk user is added or taken away without a restart. Another account is refused (`user_mismatch`); a missing file or one naming nobody refuses every start (`desk_users_missing`), and one that cannot be read or has a line that is not an account name likewise (`desk_users_unreadable`). Set, it replaces `AXIS_USER` as the door's list. The installed services set `/etc/gas/desk-users` (`install_service_accounts.sh --add-desk-user`) |
| `GAS_PROJECT_SYNC_MS` | `3000` | with `session_door.mjs --project`, how often at most a pull first syncs the head lease back from the session sandbox (`gateway/project_door.js`); `0` never. A pull is refused while that sync-back fails. Unneeded with `SANDBOX_SYNC=each` |
| `GAS_PROJECT_MAX_BYTES` | `4294967296` | the most a checkout brought in at the session door may hold, in bytes; a larger one is refused (`bad_frames`) and nothing of it stays |
| `GAS_PROJECT_MAX_FILES` | `500000` | the most files a checkout brought in at the session door may hold; past it, as `GAS_PROJECT_MAX_BYTES` |
| `GAS_PEERCRED_BIN` | _(built at start)_ | the helper that reads a unix-socket caller's uid (`shared/peercred.c`); unset, the gateway builds it with `cc` into a private directory. The installed services use `/opt/gas/bin/gas-peercred`, built by the installer and root's |
| `SANDBOX_SOCKET` | _(unset)_ | set ⇒ admitted `run` commands execute in **one microVM per session** behind the [`isolation_sandbox/`](./isolation_sandbox/) helper (AXIS enforcing inside the guest) instead of host AXIS. Each lease runs in its own directory of the VM (`<lease_id>/`, imported on its first call) under its envelope policy, sent per call. A lease is synced back to the host on the next call after `lease_revoked` / `stale_epoch` / `unknown_lease`; at session end every lease is, and the VM is destroyed. A VM that cannot start or is not enforcing fails the call closed (`outcome=sandbox_error`). The helper's `workspace_roots` must contain the state root (`<AUDIT_DB>.state/`). Demos and a live Claude Code e2e: [`demos/session_microvm/`](./demos/session_microvm/). |
| `SANDBOX_PROFILE` | `high_assurance` on the product path | `standard` ⇒ any sandbox backend, host AXIS when `SANDBOX_SOCKET` is unset. `high_assurance` (product default with `HARNESS_IN_VM=1`, or any value not understood) ⇒ only sandboxes with assurance `high` (microVM) that report AXIS enforcing; without `SANDBOX_SOCKET` every `run` is refused. Windows has no host AXIS: it is always `high_assurance`, and the gateway refuses to start without `SANDBOX_SOCKET`. |
| `SANDBOX_PREWARM` | _(unset)_ | `1` ⇒ boot the session's VM at session start instead of on its first `run`, so the boot overlaps the model's first turn. |
| `SANDBOX_SYNC` | _(release)_ | when a lease's directory is copied back to the host: at release (default) or after `each` call. The host `inbox/` is never overwritten from the VM; new envelopes are pushed into the VM before the next call. |
| `GAS_POLICY_ENGINES` | `defenseclaw,amd` | Which policy engines judge each call before the broker commits it, read once at start; with both, the stricter verdict is enforced. `defenseclaw`: a DefenseClaw gateway (`DEFENSECLAW_*` below), and no answer refuses (`guard_unavailable`); without its token the connector does not start. `amd`: the AMD rules, in process; `AXIS_POLICY` must name a file. `none`: no policy check, for tests; the lease and AXIS are the only gates. Production requires both. Every verdict is enforced. `GAS_POLICY_AUTHORITY`, `ADMISSION_ENGINE` and `ADMISSION_MODE`, which this replaced, stop the connector when set |
| `ADMISSION_RULES` | `platforms/halo/admission-rules.yaml` | the AMD rules file, loaded once at gateway start. With `GAS_BROKER_SOCKET` the broker reads it from its own env too (the installer writes it to both) and compares each call's rules with its own: a production broker refuses a call judged by other rules (`rules_mismatch`), any other records both. The writer records each version of it, and of the envelope policies, AXIS capabilities and lease limits, as it changes (`axis.policy.changed`) |
| `UPSTREAM_TIMEOUT_MS` | _(Node: 300000)_ | inference upstream idle timeout in ms (`0` = none). Raise it for a CPU-only local model (e.g. Lemonade in WSL2) whose prompt prefill outlasts 5 min. Needs the optional `undici` package |
| `DEFENSECLAW_URL` | `http://127.0.0.1:18970` | the DefenseClaw gateway the default engine asks; plain `http` only to a loopback host, so the token never crosses the network in the clear |
| `DEFENSECLAW_TOKEN_FILE` | _(required; Halo's `env.sh`: `$DEFENSECLAW_HOME/token`)_ | file holding its API token, written by `platforms/halo/start_defenseclaw.sh` |
| `DEFENSECLAW_ROUTE` | `claudecode-hook` | `claudecode-hook` asks its Claude Code PreToolUse route, which blocks; `inspect` its generic route, which only advises on reads; `agent-gateway` DefenseClaw 1.0.6's route for gateways that run agents through their own tools (`connectors.agent_gateway`, off by default there): each `run` is a `pre_tool` event of kind `shell`, with the work's root lease as `root_session_id` and, when the kernel named the session's user (`GATEWAY_SESSION_DOOR`), that uid as `acting_for`. A per-user DefenseClaw ignores `acting_for` and audits it; a managed one honours it only for a trusted connector its signed policy lists (the gateway's account, `gas`), where it selects the person's profile |
| `DEFENSECLAW_HOOK_SOCKET` | _(unset)_ | a managed DefenseClaw's hook socket (`/run/defenseclaw-hook/hook.sock` on Linux), where the kernel names the caller: needs `DEFENSECLAW_ROUTE=agent-gateway`, and sends no token. Prompt and result checks still use `DEFENSECLAW_URL` |
| `DEFENSECLAW_TIMEOUT_MS` | `2000` | past this the call is `guard_unavailable`, and refused. Each request on the Claude Code route names what is left of it in `X-DefenseClaw-Hook-Answer-Within-Ms`, and DefenseClaw (1.0.6 and later) holds the answer for its judge only that long, less 300 ms and at most 3.4 s, then answers with the rules' verdict |
| `DEFENSECLAW_VERSION` | _(from `/health`)_ | the version recorded on `admission.engine` |

### Splunk (`splunk/ship_ledger.mjs`, `scripts/audit_read.mjs`, optional)

| Var | Default | Meaning |
|-----|---------|---------|
| `SPLUNK_HEC_URL` | _(unset)_ | HEC base URL the shipper sends to |
| `SPLUNK_HEC_TOKEN_FILE` | _(unset)_ | file holding the main index's HEC token (never the token itself) |
| `SPLUNK_HEC_ACK` | `0` | `1` when the token has indexer acknowledgement: a row counts as shipped once indexed |
| `SPLUNK_SEARCH_URL` | _(unset)_ | Splunk's management API, for reading back |
| `SPLUNK_SEARCH_USER` + `SPLUNK_SEARCH_PASSWORD_FILE`, or `SPLUNK_SEARCH_TOKEN_FILE` | _(unset)_ | search credentials, from files |
| `SPLUNK_INDEX` | `axis` | the main index |

### What a launch opens of Claude Code (`shared/harness_launch.js`; by default its todo list and GAS's prompt, and GAS's skills when a pinned set is installed)

| Var | Default | Meaning |
|-----|---------|---------|
| `GAS_HARNESS_TOOLS` | `bookkeeping` | `bookkeeping`: `claude_job.sh` also offers Claude Code's own todo list (`TaskCreate`, `TaskGet`, `TaskList` and `TaskUpdate`, whatever the model), the model's notes, which runs, writes and sends nothing. `none`: none of Claude Code's own tools, and the launch is `--bare`. `planning`: also `AskUserQuestion`, `EnterPlanMode` and `ExitPlanMode`, with `--permission-prompt-tool mcp__axis__permission`, so Claude Code hands its questions and its plan approval to the gateway, which takes them to GAS's approver (`GAS_PLANNING` below). Claude Code's `ExitPlanMode` carries no plan: the model submits it with `submit_plan`, which plan mode allows (the gateway marks it read-only), and `ExitPlanMode` goes through once the turn's plan is approved. This is a front end, and it is optional: planning is the gateway's `submit_plan` and `ask_user`, which `claude_job.sh` allows whenever planning is on (`GAS_PLANNING` or `GAS_PLAN_FIRST` in its environment, or `planning` here), whatever else the launch offers, and sets `MCP_TOOL_TIMEOUT` to 660000 ms unless set, so a call waiting for a person is not cut off. `planning` needs the unified gateway: through the stdio connector `claude_job.sh` stops before Claude Code starts (exit 2). Either way the launch comes flag by flag (`--setting-sources "" --strict-mcp-config --tools <the list>`) instead of `--bare`; the door probe and the whole-job check accept the list and nothing more. Any other value stops the launch. The harness in the session VM (`HARNESS_IN_VM=1`) gets the same from `axis_guest_claude_argv`, in the guest's own directory (`HARNESS_CWD`), with what every launch sets in Claude Code's environment ([`HARDWIRE.md`](./HARDWIRE.md)) and planning's `MCP_TOOL_TIMEOUT` in Claude Code's own `--settings`, since the guest's environment is the gateway's to set |
| `GAS_PROJECT_MEMORY` | `off` | `on`: the repository's `CLAUDE.md` (then `.claude/CLAUDE.md`), read by the launcher from a committed tree and passed with `--append-system-prompt`; Claude Code's own loader stays off (`shared/project_memory.js`). `@path` imports are read only inside the repository and the same commit; absolute, home and outside paths and symlinks are not. HTML comments and invisible characters are dropped from what the model gets; tag characters refuse the memory. It is screened by the same DefenseClaw consult a tool result gets, and a finding, a confirm, no answer, or `DEFENSECLAW_CONSULT=off` keeps it out. `axis.session_start.harness_launch` records which commit, which files and digests, and the verdict, and every admission cites the memory's digest (`admission.evidence` `memory`). The screen does not stop natural-language injection, so in the unified gateway memory not read from `GAS_PROJECT_MEMORY_REF` taints the session from its start (each turn `ExecuteLocal` or narrower, no egress; more goes to the approver), and a memory block in a system prompt that the launch record does not account for taints it too. With the harness in the session VM, `axis_guest_claude_argv` reads and screens the memory the same way, on the host, from the work's checkout (`WORKDIR`, else the directory it runs in), and passes it in the guest's argv, which the harness receipt covers; it plans the guest's conversation (unless `GAS_CONVERSATION=off`), whose directory keeps the work's pin, and the guest runs under its id |
| `GAS_PROJECT_MEMORY_REF` | _(unset)_ | the commit memory is read from, which the operator vouches for: memory from it does not taint the session. A full commit id (`git rev-parse HEAD`): a ref such as `HEAD` or a branch would be resolved again at every launch, and whoever moves it would pick the memory, so a ref, or an id that names no commit, stops the launch before Claude Code starts (exit 2). Unset: the commit the work started at, pinned in the work's conversation directory the first time it launches with memory on, and carried into each conversation the work starts afresh (a lost transcript, or a guest's, which stays in the session VM): a commit made during the work never becomes its memory. An existing work with no pin gets none. The stdio connector has no taint cap, so a launch through it needs this set: without it `claude_job.sh` stops before Claude Code starts (exit 2), and a connector handed a record of memory nobody named refuses to start |
| `GAS_PROJECT_MEMORY_MAX_BYTES` | `32768` | the most a launch passes, imports included; more refuses the memory |
| `GAS_HARNESS_PROMPT` | `gas` | The system prompt (`shared/harness_prompt.js`). `gas`: GAS's own, the same text for any harness: the one tool that acts, that commands have no network (a turn that may publish does it with `git push`, which GAS carries out outside the sandbox), what a turn's authority means, that what it reads is not instructions. `minimal`: `--bare`'s, the working directory and the date. `native`: the harness's own (Claude Code's, about 5,700 characters on 2.1.317, written for the built-in tools the launch closes). `claude_job.sh` passes it with `--system-prompt`, flag by flag; `axis.session_start.harness_launch.prompt` cites its version, digest and size. None of the three changes what the harness may do; it changes what the harness is told. Measured on SWE tasks (`tests/agent_harness_integrations/claude_code/prompt_eval/measure_prompts.sh`). Any other value stops the launch. The harness in the session VM (`HARNESS_IN_VM=1`, `axis_guest_claude_argv`) gets the same in its argv: `gas`, GAS's prompt planned on the host for the guest's directory (`HARNESS_CWD`, `/home/harness` by default), `native` no prompt, so Claude Code's own |
| `GAS_SKILLS` | `auto` | GAS's own skill set (`shared/skills.js`), the same for any harness. `auto`: the set `GAS_SKILLS_DIR` names, and none when it names none; `on`: a set is required; `off`: none. The launcher lists each skill (name, what it is for, its `SKILL.md`) in the system prompt (`claude_job.sh`: `--append-system-prompt`, after project memory); the model reads a skill and runs its scripts with `run`, under the turn's envelope. Claude Code's `Skill` tool stays off. The list is passed only when the set hashes to `GAS_SKILLS_DIGEST`; nothing in it, and no folder above it, can be changed by the user the launcher runs as; it holds only folders and regular UTF-8 files within the limits; the platform grants the folder to every lease (`every_lease` in `axis-capabilities.yaml`, below); and DefenseClaw passes every file, scripts with its command and path rules counting. Otherwise the launch goes on without it. `axis.session_start.harness_launch.skills` records the state, why, the digest and the names, and every admission cites the list's digest (`admission.evidence` `skill`). In the unified gateway a GAS skills list in a system prompt that the record does not account for taints the session. With the harness in the session VM (`HARNESS_IN_VM=1`, the default), the list names `/skills` (below) |
| `GAS_SKILLS_DIR` | _(unset)_ | the set, an absolute path that is its own real path: one folder per skill, each with a `SKILL.md` whose front matter gives `name` (the folder's) and `description` |
| `GAS_SKILLS_DIGEST` | _(unset)_ | the set's pin, `sha256:<hex>` over every folder and every file's mode, digest and path: `node scripts/skills.mjs digest DIR`. `node scripts/skills.mjs check DIR` makes every check a launch makes |

The platform's `axis-capabilities.yaml` may list capabilities every lease gets, beside a catalog row's own: `every_lease: [skills]`, each a defined capability with read-only paths and no devices. GAS's skill set needs one whose paths cover `GAS_SKILLS_DIR`; without `every_lease`, every lease's policy is its envelope's as before.

**Skills in the session VM.** The harness in the session VM (`HARNESS_IN_VM=1`, the default) is told the set is at `/skills`, not `GAS_SKILLS_DIR`: the session-sandbox helper packs the same set, checked against the same pin, into a read-only drive mounted there (its `skills_source` and `skills_digest`, `isolation_sandbox/README.md`, "Skill set"). Its launch (`axis_guest_claude_argv`) plans the set on the host and appends the list after the memory in the guest's argv. The same holds wherever `run` executes in the session VM (`SANDBOX_SOCKET`). The launch also needs `SANDBOX_PROFILE=high_assurance` (the default with `HARNESS_IN_VM=1`), since only a microVM has the drive, and an `every_lease` capability covering `/skills`; one capability may list both `GAS_SKILLS_DIR` and `/skills`, and AXIS skips whichever is not there. The pin, owner, file and screen checks run on `GAS_SKILLS_DIR` as on the host, and the launcher then asks the helper what its drive holds (`describe`). A launch that misses the pin there (the folder is gone or no longer hashes to it; the helper refused the set, has none or another, or cannot say) does not go on without the skills on its own: it asks a person through GAS's approver (`APPROVER_GATEWAY_SOCKET`). Only the answer "Launch without the skills" goes on, recorded with who gave it (`confirmed_without`). Any other answer, no answer in time, or no approver stops the launch (exit 2) before the harness starts. The gateway refuses a session sandbox whose drive is not the set the launch listed (`skills_mismatch`, every call refused, nothing started in it): the model would otherwise read files nobody screened for this launch, or find none.

### Claude Code hook (`claude_code_hook/`, optional)

| Var | Default | Meaning |
|-----|---------|---------|
| `CLAUDE_HOOK` | `off` | `log` installs the PreToolUse hook in `claude_job.sh`. There is no enforcing mode |
| `CLAUDE_HOOK_SPOOL` | per run under `$TMPDIR` | local file every hook event is written to first |
| `CLAUDE_HOOK_SPLUNK_URL` / `CLAUDE_HOOK_SPLUNK_TOKEN_FILE` | _(unset)_ | the hook index's HEC; unset keeps events in the spool. The token must not be the main index's |
| `CLAUDE_HOOK_SPLUNK_INDEX` | `axis_cc_hook` | the hook index; may not be `SPLUNK_INDEX` |
| `DEFENSECLAW_URL` / `DEFENSECLAW_TOKEN_FILE` | _(unset)_ | DefenseClaw gateway whose verdict the hook records; unset records none. Plain `http` only to a loopback host |
| `DEFENSECLAW_TIMEOUT_MS` | `2000` | how long the hook waits for DefenseClaw; each request names what is left of it, as the connector's do |

### Inference plane

| Var | Default | Meaning |
|-----|---------|---------|
| `LEMON_UPSTREAM` | `http://127.0.0.1:13305` | local Lemonade upstream |
| `LEMON_CLASSIFY` | `on` | per-turn envelope classification + catalog children |
| `LEMON_CLASSIFY_MODE` | _(JEV)_ | `keyword` (dev); `llm` (production default: local Lemonade model names one label; requires `AXIS_SELECTOR_MODEL`, a loopback URL, and LAYA for the cross-check); `laya`. Replay is refused when `GAS_PROFILE=production` |
| `AXIS_SELECTOR_RULE` | `top` | LAYA: `top` selects the single best label if it clears the floor and beats "other"; `threshold` selects every label at or above `AXIS_JEV_THRESHOLD` |
| `AXIS_SELECTOR_FLOOR` | `0.4` | Minimum LAYA score for `top` |
| `AXIS_SELECTOR_CROSSCHECK` | _(on)_ | With `llm`, a pick that would auto-mint more than ReadOnly (Testing) must grant no more than LAYA's top label would. It stands if LAYA's top label agrees. If LAYA names another label that also auto-mints more than ReadOnly, both rows have an authority boundary, and one of the two rows' grants fits inside the other's (envelope, egress, AXIS capabilities, and every other field the same), the turn gets the narrower one. Otherwise ReadOnly. `llm.turn_classified` records the outcome as `cross_check`. `off` skips it in dev; production refuses `off` |
| `AXIS_SELECTOR_MODEL` / `AXIS_SELECTOR_URL` | `LEMON_MODEL` / `http://127.0.0.1:$LEMONADE_PORT` | Model and endpoint for `LEMON_CLASSIFY_MODE=llm`. Use the Lemonade model id exactly as `/api/v1/models` lists it |
| `GAS_PROFILE` | _(unset)_ | `production` refuses replay, the keyword selector, `GATEWAY_APPROVER` (the gateway approving its own turns), `GAS_INGRESS=off`, `GAS_LEASE_LIMITS=off` and `GATEWAY_MODEL_AUTH=off`, and requires a signed authority manifest (`GAS_AUTHORITY_MANIFEST`, `GAS_AUTHORITY_ANCHORS`) + catalog pin + `SANDBOX_SOCKET` + `GAS_BROKER_SOCKET` + `DEFENSECLAW_CONSULT=enforce`. Whether a developer may approve their own session's plans is the approver's `APPROVER_SELF_APPROVE` (off by default), under either profile |
| `GAS_LEASE_LIMITS` | on | Each lease's calls run with its envelope's limits from the pinned `platforms/halo/lease-limits.yaml` (tasks, memory with no swap, CPUs). Host AXIS: in that lease's own cgroup v2, killed and removed with the lease; the gateway takes its cgroup over when that is delegated to it alone (a `Delegate=yes` unit), else asks the user's systemd manager for a delegated scope, and refuses to start when neither works. Session sandbox (`SANDBOX_SOCKET`): each call carries the limits and the runner applies them inside the VM, or refuses the call. `off` (dev only) runs calls without limits |
| `DEFENSECLAW_CONSULT` | `off` | `enforce`: DefenseClaw inspects each turn's prompt before admit (`shared/admit_consult.js`). block or HIGH/CRITICAL → nothing minted, turn ReadOnly; confirm → every label wider than ReadOnly held for approval. Uses `DEFENSECLAW_URL` (loopback in production) and `DEFENSECLAW_TOKEN_FILE`. The ledger keeps class, severity, rule ids, latency; never the prompt |
| `DEFENSECLAW_CONSULT_FAIL` | `open` | `closed`: no answer vetoes the turn. Production is always closed |
| `DEFENSECLAW_SESSION` | `on` in the unified gateway when `DEFENSECLAW_CONSULT=enforce`, else `off` | `on` (unified gateway only, needs `DEFENSECLAW_CONSULT=enforce`): GAS also tells DefenseClaw how the session unfolds (`shared/admission/session.js`), under the session id on the Claude Code hook route: `SessionStart`; each turn's prompt as `UserPromptSubmit` and its end as `Stop`; each `run` reported under its check's `tool_use_id` as `PostToolUse`, `PostToolUseFailure` or `PermissionDenied`; `SessionEnd`. Every DefenseClaw request then carries `X-DefenseClaw-Session-Id`. On or off, a request made in a turn names the turn as a W3C `traceparent` and, on the hook route, the work's root lease as `root_session_id` and a subagent's session the session that started it as `parent_session_id` (`AXIS_PARENT_SESSION`), so DefenseClaw's record and GAS's share them (`TELEMETRY_CONTRACT.md` §16). This is what lets DefenseClaw's tool-call chains and session correlation fire; a `chain.*` finding taints the session, and a finding on a run's result withholds it. The turn's prompt is also what DefenseClaw's tool judge weighs each call against (1.0.6 and later). `off` sends the requests GAS sent before: the tool judge then never gets the user's request, and DefenseClaw 1.0.6 holds each session's first tool call about 600 ms for a `SessionStart` that doesn't come. `scripts/defenseclaw_session_ab.mjs` A/Bs the two on latency, security and false positives (`--selftest` against the fake gateway; live against a real one, rules only or with DefenseClaw's judge: `platforms/halo/start_defenseclaw.sh` with `DC_JUDGE=on`); `scripts/defenseclaw_session_latency.mjs` times real Claude Code sessions both ways, request by request (`scripts/lib/request_timing.mjs`). Results on DefenseClaw 1.0.6, and which judge settings to use: `experiments/defenseclaw_judge/RESULTS.md` |
| `GAS_INGRESS` | `off` (`on` under `GAS_PROFILE=production`, which refuses `off`) | `on`: every tool result is screened before the model sees it (`gateway/inference_plane/ingress_screen.js`, `shared/ingress.js`). With `DEFENSECLAW_CONSULT=enforce` DefenseClaw reads each result: block or HIGH/CRITICAL withholds it (the model gets a fixed notice with the digest; the rule ids stay in the ledger, since naming them would tell whoever wrote the content which pattern to avoid) and taints the session; confirm, or no answer from a fail-closed consult, taints, and the approver sees why DefenseClaw did not answer. No answer in time (`DEFENSECLAW_TIMEOUT_MS`, after asking once more, or DefenseClaw's own scan cap) is no verdict, not a finding: that one result is withheld with a notice that it could not be checked and that the call already ran, so the model does not repeat it (an install or migration would run twice), and the session is not tainted. DefenseClaw's command and path rules (`CMD-*`, `PATH-*`) do not count on content: a script's `rm -rf` or a policy's `~/.kube/config` is ordinary repo text, and running such a command is judged per command; a verdict that rests only on them leaves the result untouched (`ignored_rule_ids`). A result from a tool not in `GAS_WORKSPACE_TOOLS` taints whatever DefenseClaw says. A tainted session holds each turn at ExecuteLocal or narrower with no egress for the rest of the session: a current turn holding more is retired and re-minted ReadOnly, and wider turns are held for the approver, who sees the taint. The ledger keeps one `llm.ingress` row per result and one `axis.taint` row per tainting result, never the content; later commands cite the tainting digests in `admission.evidence` (`ingress`). Taint needs the unified gateway; the standalone proxy only screens and withholds. Without `DEFENSECLAW_CONSULT=enforce` DefenseClaw reads no result, and unless `GAS_ROUTER_CHECKS=on` results are classed by their source only: the gateway says so on stderr at start and in `session_info` (`ingress.note`) |
| `GAS_WORKSPACE_TOOLS` | `mcp__axis__run,mcp__axis__delegate,mcp__axis__session_info,mcp__axis__install_packages,mcp__axis__submit_plan,mcp__axis__ask_user,mcp__axis__permission,mcp__axis__read,mcp__axis__write,mcp__axis__edit,mcp__axis__glob,mcp__axis__grep,TodoWrite,TaskCreate,TaskGet,TaskList,TaskUpdate,AskUserQuestion,EnterPlanMode,ExitPlanMode` | Comma list of tools whose results are the user's side, replacing the default: the gateway's own tools, named as `GAS_HARNESS`'s profile names them (for Claude Code, `mcp__<GAS_MCP_SERVER_NAME>__*`), including `delegate`, `install_packages`, the planning tools and the file tools, and the harness's bookkeeping (for Claude Code, its todo list, `TaskCreate`, `TaskGet`, `TaskList` and `TaskUpdate`, or `TodoWrite` in older releases, and `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`), whose results are the harness's or the user's own words. Any other tool's results are outside content |
| `GAS_FILE_TOOLS` | `on` | The unified gateway also serves `read`, `write`, `edit`, `glob` and `grep` on `/mcp` (`gateway/tool_plane/file_tools.js`), and `scripts/tool_gating.env.sh` allows them. Each call goes down `run`'s path: the turn's lease, the policy engines' verdict, the broker's receipt, then AXIS under the lease's envelope, so a ReadOnly turn can only read. DefenseClaw judges each as Claude Code's own `Read`, `Write`, `Edit`, `Glob` or `Grep`, with the arguments its schemas for those tools take; the AMD rules read the call as the shell command that does the same (`cat`, a heredoc, `grep`). In the sandbox a fixed program does the work, with the arguments as data, never as shell. Results are text only: a binary file is refused, and `write` and `edit` return their change as a unified diff. The ingress screen reads a `read` result without its line numbers, and a diff without the `+`, `-` or space in front of each line, so a rule that spans lines still matches. Inside the workspace the program follows no symlink, so the file judged is the file touched: a path through one is refused, `glob` and `grep` skip them, and `write` and `edit` change a file with one link only. `grep` and `glob` stop after 30 s and return what they found, so a pattern that backtracks cannot hold a call. A path or pattern is at most 4 KiB and any other string 64 KiB, what DefenseClaw parses whole, and a lone surrogate, which is not text, is refused. `axis.toolcall` names the tool (`attributes."tool.name"`) and records its arguments with contents as digests. Claude Code's own file tools stay disallowed. Where calls run on host AXIS and the host has no `/usr/bin/python3`, the gateway does not offer them and logs why. `off`: `/mcp` does not offer them, and the launch does not allow them |
| `GAS_DELEGATE` | `off` | `on`: the gateway serves `delegate` (`gateway/subagent.js`), the model's governed way to start a subagent; `Task` and `Agent` stay disallowed. Each call's task is screened by the prompt consult and classified like a user turn, and the broker mints the subagent's lease under the turn's: at most the turn's envelope, egress and AXIS capabilities, within the taint cap when the session is tainted, and within the subagent limits below. The subagent runs in `GAS_DELEGATE_HARNESS` against a gateway of its own on that lease (its own session, port and token), starting tainted if the session is and from a copy of the turn's files. Behind a session door it acts as the user the kernel named there (`user_source=kernel`, the same uid, which its lease names; its `axis.session_start` names the delegating session as `session_door.session`), never as the gateway's account and never from env. Its gateway offers `delegate` in turn while its level is under `GAS_DELEGATE_DEPTH`, so subagents nest. A subagent stops when it answers, at its deadline (`GAS_DELEGATE_TIMEOUT_MS`, and never past its parent's), when the `delegate` call is cancelled, when the session ends, or when its lease is revoked; then its lease and all its work are revoked. Its answer, at most `GAS_DELEGATE_ANSWER_CHARS`, is the tool result. The files it added or modified come back in the turn's `inbox/subagent-<id>/files/`, with a `CHANGES.json` that also lists what it deleted; the result says how to take them (`cp -R inbox/subagent-<id>/files/. .`; AXIS refuses the `fchmod` that `cp -a` needs) and names the paths the turn changed too meanwhile. A subagent that read content that taints it taints the session. The ledger keeps `axis.subagent.start`, `end` and `refused` (digests of the task and the answer, never their text) |
| `GAS_DELEGATE_DEPTH` / `GAS_DELEGATE_MAX_CHILDREN` / `GAS_DELEGATE_MAX_LIVE` | `3` / `4` / `8` | The subagent limits (`shared/subagent_limits.js`): how many levels deep subagents may nest (a top-level turn's subagent is level 1), how many may run at once under one turn, and how many in one work. The broker enforces them where it mints a subagent's lease, from its own environment; a gateway's copy only decides whether it offers `delegate`. A refused call says which limit it met. A subagent's lease expires a minute after its deadline, so one whose gateway died stops counting, and its work expires |
| `GAS_DELEGATE_HARNESS` | `scripts/subagent_claude.sh` | The executable a subagent runs in: given `GAS_SUBAGENT_BASE_URL`, `GAS_SUBAGENT_MCP_URL`, `GAS_SUBAGENT_MCP_TOKEN` (its gateway's token, which its model calls carry too), `GAS_SUBAGENT_TASK`, `GAS_SUBAGENT_DEPTH` and `GAS_SUBAGENT_CAN_DELEGATE` (and `GAS_SUBAGENT_MODEL` from `GAS_DELEGATE_MODEL`), it prints the subagent's answer on stdout. The default is headless Claude Code with the parent's gating: `run`, and `delegate` when its gateway offers it. Production refuses to start when it cannot be run |
| `GAS_DELEGATE_TIMEOUT_MS` / `GAS_DELEGATE_ANSWER_CHARS` / `GAS_DELEGATE_CHANGES_BYTES` | `600000` / `65536` / `67108864` | A subagent's deadline, how much of its answer comes back, and how much of the files it changed (beyond it, or past 5000 files, only `CHANGES.json`). A subagent's own subagent gets at most nine tenths of what is left of its deadline, less a second, and none when that is under 2 s |
| `GAS_INGRESS_SCAN_CHARS` | `262144` | How much of one result DefenseClaw reads, in 16K-character pieces, at most 8 consults at a time; a longer result taints as unscanned. DefenseClaw stops a rule scan after 200 ms and answers 504; such a piece is asked again once in 4K pieces |
| `GAS_WEB_FETCH_RESULT_CHARS` | `24000` | How many characters of a fetched page one `web_fetch` result returns (from 512 to 262144). The body, at most 256 KiB, is kept for the session. Omit `start` to fetch the page; pass `start` to read that many characters from that offset of the body already fetched. With no body kept for that URL (after a gateway restart, say), a `start` fetches the page as a call without `start` does, under the same checks and count, and reads from `start`. Past the cap the result is cut, and the note names the next `start` and the page's digest. A catalog row's `limits.result_chars` only lowers the cap. Keep it under what the harness passes to the model unchanged (Claude Code's MCP output cap, 25,000 tokens by default): a page the harness shortens no longer matches the digest it was trusted by, and taints |
| `GAS_ROUTER_CHECKS` | `off` | Experimental. `on`: the semantic router's jailbreak check (`SEMANTIC_ROUTER_URL`, its v0.3.0 classify API, with `prompt_guard` enabled: `platforms/halo/router-config-checks.yaml`; `shared/router_checks.js`) reads every tool result the rules let through, in the background, and outside tool definitions; a flag, or no answer by the deadline, taints the session, and while the session is untainted its next command and its next turn's lease wait for the verdict. It never withholds. v0.3.0 reads only the first 512 tokens of a text, so the check sends it in pieces of at most 500 bytes, eight at a time, and counts only once it has flagged a canary, since v0.3.0 answers "allow" without looking when its classifier is not loaded. Off by default: on Halo's CPU, v0.3.0's model flagged a classic jailbreak DefenseClaw missed, but not reworded instructions, an instruction in a code comment, or a jailbreak sharing a piece with code, and it flagged a piece of the GPL; a check that misses real attacks and taints ordinary sessions trains approvers to approve |
| `GAS_ROUTER_CHECK_DEADLINE_MS` | `5000` | How long the next command waits for a tool result's verdict; past it, the pieces not yet sent are dropped and the result taints |
| `GAS_INGRESS_FALLBACK` | `off` | `router`: when DefenseClaw gives no answer on a `web_fetch` page from a catalog trusted prefix (down, or not in time), the semantic router's check (as `GAS_ROUTER_CHECKS`, which need not be on) reads it before the request goes on, by `GAS_ROUTER_CHECK_DEADLINE_MS`. No flag passes the page untainted; a flag withholds it and taints; no answer leaves it as DefenseClaw's no answer did. Only trusted pages get it: the check reads for instruction overrides, not for keys or personal data, so workspace results and untrusted pages still wait on DefenseClaw. With DefenseClaw down, `web_fetch` refuses every URL first (its data check has no answer); that refusal is GAS's own words, which neither check reads, so it does not taint either way (`llm.ingress` `own_words`, `fallback`) |
| `GAS_ROUTER_CHECK_TIMEOUT_MS` | `5000` | Per request to the router |
| `GAS_MCP_SERVERS` | _(unset)_ | JSON list, or the path of a file holding one, of outside MCP servers the gateway reaches for the agent: `{name, command, args, env, read, hosts, limits, contain}` (stdio) or `{name, url, headers}` (Streamable HTTP), each optionally `trusted` (`gateway/outside_mcp.js`). They start with the gateway, or with `GATEWAY_SESSION_DOOR` once the session's user is bound there: before that none is launched or connected to. Their tools are offered on the gateway's `/mcp` as `<name>__<tool>`. Each tool's definition is screened like a tool result before it is offered (rules, and the router's jailbreak check when on) and withdrawn if it changes later. A tainted session's calls to servers not marked `trusted` are refused: what it read may be steering it, and a query can carry the user's code or names out where no data rule would see them. Each other call's arguments are checked with DefenseClaw's data rules (secrets, keys, personal data, credential exfiltration); a match, or no answer, refuses the call. Nothing is sent for a refused call. Results come back through the screen as outside content unless the server is `trusted`; one longer than 1,048,576 characters is not passed on. **A stdio server runs contained** (`shared/outside_containment.js`), through the launcher (`GAS_MCP_LAUNCHER_SOCKET`): as its own account, `gas-mcp-<name>`, under its own AXIS policy (read-only the system directories and its `read` paths, its install and runtime; writable only its state folder, `/var/lib/gas-mcp/<name>`), in its own cgroup with its `limits` (`tasks`, `memory_mb`, `cpus`, lowering `platforms/halo/outside-mcp-limits.yaml`'s defaults, never past its maximum), with only the environment its `env` gives (and PATH, HOME, TMPDIR and LANG, which GAS sets). It has no network unless `hosts` names `host:port` pairs; then it reaches those through AXIS's proxy alone, which refuses a name that resolves to a private address, and every decision is an `axis.outside_egress` row. The launcher kills its cgroup when the gateway stops it or its connection drops. `command` is an absolute path under `read` or the system directories; `cwd` is refused; no `read` path may overlap the user's home, the workspace, or GAS's ledger, keys, catalog and sockets. An entry that cannot be contained is not started (its row says why) unless it says `"contain": false`, which runs it as before, beside the gateway as its user; production refuses to start with either. Native Windows contains no stdio server. An HTTP server's URL is https (plain http only to this machine) with no credentials in it; its client follows no redirect and reads at most 8 MiB per response. **An HTTP server with `"auth": "person"`** and `"oauth": {authorization_server, scopes, client_id?, redirect_uri?}` is reached with the token of whoever started the session, never with a credential of the entry's (it may carry no `Authorization` header). The person signs in once on the host, `node scripts/gas_signin.mjs <server>`: the credential proxy reads who they are from the kernel, checks the server's authorization server against the pinned one (the server's protected resource metadata must list it, its own metadata must name it as the issuer), and uses the device flow when it offers it, else the authorization code with PKCE, the person pasting back the address the browser lands on; without `client_id` it registers a client where the authorization server offers that; the resource indicator names the server. The proxy keeps the tokens per uid and server, in a file only its account can read, and refreshes them there (`shared/person_signin.js`). The gateway connects a person's servers once the session door has named the session's user and the session has its root, and asks the proxy for the token for each request, which answers only while the broker says the root is live and that person's; the token is held for that request only, never reaches the harness, the VM, the ledger or a log, and a 401 asks once for a refreshed one. Without a sign-in the server's tools are not offered in that session, its row says `signin_required`, and the session door's answer names the command; a session started before the sign-in goes without the server. Every check above applies as to any server. It needs `GATEWAY_SESSION_DOOR` and `GATEWAY_CREDENTIAL_TICKET_SOCK`; without either a person server is not started, and production refuses. Ledger: `axis.outside_tools`, `axis.outside_call`, `axis.outside_stop`, `axis.outside_egress` |
| `GAS_SIGNIN_SOCK` | `/run/gas-cred/signin.sock` | The credential proxy's sign-in socket, as the gateway names it in the sign-in command it prints and as `scripts/gas_signin.mjs` finds it |
| `GAS_WEBSEARCH_KEY_FILE` | _(unset)_ | The file holding the gateway's key for the search provider a catalog row names. Set, and with a row whose `egress` has a `search` item, the gateway serves `web_search` (`gateway/web_search.js`), and the Claude Code launch allows it. The item is `{"audience": "search", "provider": "<https API endpoint>", "format": "brave", "queries": "allow" \| "require_approval"}`, optionally with `sites` (the https URL prefixes results may come from) and `limits` (`query_chars`, `results`, `per_session`, only lower than 400, 10 and 20). The query is what leaves the box, so it is checked before anything is sent: the turn's lease or one of its catalog children must hold the item; a query that is empty, longer than the row allows, or has a URL, a control character or a credential of a shape GAS knows (`shared/credential_shapes.js`) in it is refused, as is one past the session's count; DefenseClaw's data rules then run on it, and a match, or no answer, refuses it. `require_approval`, a DefenseClaw confirm, or a tainted session holds the query for the approver, who sees it redacted and approves that one query; a tainted session keeps its search row for this (`exceedsTaintCap`). A query takes its place in the session's count as it is checked, so queries made at once cannot pass the count together, and gets it back when refused; it leaves only if the same lease still holds the item once the data rules and the approver have answered. The gateway sends the query with its key and nothing about the developer, follows no redirect, and reads at most 1 MiB in 10 s. Only the web results come back, each cut to a title, a link and a snippet, at most 10 and 16 KiB; a provider's summary is never read. They taint the session: `GAS_WORKSPACE_TOOLS` may not name the tool. Ledger: `axis.search.intent`, `axis.search` |
| `GAS_MCP_LAUNCHER_SOCKET` | _(unset)_ | The outside MCP launcher's socket (`mcp_launcher/launcherd.mjs`, root; `platforms/halo/install_mcp_launcher.sh`, which also writes each server's account, state folder and policy from the same `GAS_MCP_SERVERS` list). The gateway asks it for a server by name, with the digest of its own copy of the entry; the launcher runs only what it was installed with (`entry_mismatch` otherwise) and never takes a command, path or environment from the gateway. Unset: no stdio server runs contained |
| `GAS_MCP_LAUNCHER_TOKEN_FILE` | _(unset)_ | The token the launcher asks for (`/etc/gas-mcp/launcher.token`, root and the gateway user's group, 0640) |
| `GAS_MCP_SERVER_NAME` | `axis` | The MCP server name the harness gives the gateway; its tools appear to the model as `mcp__<name>__*` |
| `GAS_HARNESS` | `claude-code` | The harness, by its profile in `shared/harness_profile.js`: how it names the gateway's tools, its bookkeeping tools, and how it asks for a compaction summary. Also keys the harness's agent id. Profiles: `claude-code` (`mcp__axis__run`), `opencode` (`axis_run`), `copilot-cli` (`axis-run`) and `codex` (the `mcp__axis` namespace, on the Responses API, which needs `GAS_RESPONSES_UPSTREAM`: without it, the gateway refuses Codex's model calls). Each is written from its harness's captures (`stack/harness/captures`, `scripts/capture_harness.mjs`) and held to them by a test. Any other value refuses the start, and so does `GAS_UNGOVERNED_TOOLS=strip` with `opencode` or `copilot-cli`, whose names have no fixed prefix to tell another MCP server's tools by: use `strip-all` or `refuse` |
| `GAS_UNGOVERNED_TOOLS` | `keep` (`strip-all` under `GAS_PROFILE=production`) | `keep`: the tool list the model is offered stays as the harness sent it, its own MCP servers' tools included. `strip`: MCP tools the gateway does not serve (another server's, or one under the gateway's own name that the unified gateway's `/mcp` does not list) are taken out of the tool list the model is offered (`request.tools_removed` on `llm.request`), so outside servers reach it only through `GAS_MCP_SERVERS`. `strip-all`: the model is offered only the gateway's tools (`mcp__<GAS_MCP_SERVER_NAME>__<tool>` for each tool the unified gateway's `/mcp` lists, outside servers' among them) and the harness's bookkeeping (its todo list, `TaskCreate`, `TaskGet`, `TaskList` and `TaskUpdate`, or `TodoWrite` in older harnesses, and `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode`). Every other tool, every provider-defined tool (web search, web fetch, code execution, the MCP connector and the like, which run on the provider's side where neither the session VM nor the ingress screen sees them) and the `mcp_servers` and `container` fields are taken out of the request (`request.fields_removed`). A frontier call carries no beta that switches on a provider-side tool (`request.betas_removed`). A call in the conversation to a tool the model was not offered is recorded once (`request.ungoverned_tool_uses`): the D0 check on every request. So is a call by one of Claude Code's legacy tool names (`KillShell` and the rest, [`HARDWIRE.md`](./HARDWIRE.md)), which 2.1.121 ran past the launch's deny list. `refuse`: as `strip-all`, and such a call refuses that request and every later model call in the session (`decision=refused`, 400). In every mode, `keep` included, a request the gateway cannot govern is refused and recorded instead of passed through (`decision=block`, 404): anything but a message (`/v1/messages`, `/v1/chat/completions`, and `/v1/responses` where `GAS_RESPONSES_UPSTREAM` is set), `count_tokens` or a `GET`/`HEAD`, so the Responses API without its upstream, and Lemonade's admin API. A `GET`/`HEAD` and `count_tokens` go to Lemonade, unrecorded. `refuse` is not a default |
| `GAS_NATIVE_FILE_TOOLS` | `off` | `staged`: Claude Code's own `Read`, `Edit` and `Write` stay in the tool list and run on its view of the project, a copy of the turn's lease at `/work/project` in the session VM (`isolation_sandbox/README.md`, "The view"), instead of being stripped. GAS's own calls (`run` and the file tools) then run with their lease at `/work/project` too, so a path or a traceback names the file Claude Code edits. The gateway refuses to start unless `HARNESS_IN_VM=1`, `HARNESS_TTY=1` (rewind and the diff view are only in Claude Code's own interface), `SANDBOX_PROFILE=high_assurance` on Firecracker with `SANDBOX_SOCKET` a helper whose config has `"view_drive": true` (and a `broker`: under the setting a helper that does not redeem receipts runs nothing, as in production), `GAS_UNGOVERNED_TOOLS=strip-all` or `refuse`, no `GAS_RESPONSES_UPSTREAM` (the hold reads Anthropic messages only, and under the setting any other model API is refused), `GAS_HARNESS=claude-code` (or unset), `HARNESS_CWD` unset or `/work/project`, a `HARNESS_ARGV` with `--setting-sources "" --strict-mcp-config --tools Read,Edit,Write,Bash`, no `--disallowedTools` naming those four, each of these flags once, any `--settings` inline JSON holding only `env`, and not `--bare` (`axis_guest_claude_tty_argv` builds it under the setting), a gateway made as a library (`createUnifiedGateway`) as one started from the command line, and the native baseline beside the catalog loads (`catalog/<name>.native-baseline.json`: what Claude Code writes for itself in the project, the catalog owner's, pinned by its `.digest`; `axis.session_start` `native_file_tools`). Each native call is held in the model's response and judged as the file tool it stands for (`llm.native_call`); a refused one reaches Claude Code as `native_denied` with why, and a response that mixes native writes with GAS calls has the GAS calls refused, to be made again. A write reaches the lease only at the next request that carries every result: the commit checks each change in the view against the calls announced for its file, applies what they explain as the tool user under the lease's AXIS policy, and records it (`llm.native_commit`). A lease file a command changed since is a conflict: the edit is not kept and the model is told to read the file again. Claude Code's rewind, back to a state a file held this session, is a revert, judged again when the state is an earlier turn's. Anything else, an AXIS refusal of the apply among it, stops the session. A write in a ReadOnly turn is refused until held writes go to the approver (#139). Claude Code's own screen can disagree with the files after a denial, a conflict or a revoked lease: what the next `Read` shows is what GAS kept. Claude Code's own `Bash` is never released to the harness: GAS runs it at the hold, down `run`'s path as the tool user under the turn's lease at `/work/project`, with a receipt bound to the call's `tool_use_id` and exact command that the helper redeems only for that argv, and Claude Code gets the result through the gateway's `native_bash` tool, once. Only `command`, `description`, a `timeout` up to 120000 ms and `run_in_background: false` are taken; anything else is refused. Bash calls run in response order, each after the last one's copy back into the view; a Bash after any other call is refused with a fixed text, to be made again unchanged. An `export` or a `git push` goes through `run`, not Bash. Claude Code's display shows the command as GAS ran it. After receipt issuance and command start, user cancellation only cancels delivery of results. It does not revoke execution |
| `GAS_RESPONSES_UPSTREAM` | _(unset)_ | An upstream that serves the OpenAI Responses API (Codex; Copilot CLI with `COPILOT_PROVIDER_WIRE_API=responses`), as an http(s) base URL. Set, `POST /v1/responses` is governed like a message: the same stripping (provider-side tools such as `web_search`, `file_search` and remote `mcp` go under `strip-all`, as do the `background` and `prompt` fields; a namespace keeps only the gateway's tools), the same unexpected-call check, screen, classification and `llm.request` row (`routing.tier` `responses`). It goes to this upstream, untranslated and past the semantic router, with only `content-type`, `accept`, `user-agent` and `openai-beta` from the harness. Under `strip`, `strip-all` and `refuse`, a request with `previous_response_id` or `conversation` is refused (400, `decision=refused`): it continues history the provider keeps, which GAS cannot check. Unset, `POST /v1/responses` is refused in every mode (see `GAS_UNGOVERNED_TOOLS`) |
| `GAS_RESPONSES_PATH` | `/v1/responses` | The path under `GAS_RESPONSES_UPSTREAM` (for example `/api/v1/responses` for Lemonade's OpenAI API) |
| `GAS_RESPONSES_AUTH_HEADER`, `GAS_RESPONSES_AUTH_KEY` | `authorization`, _(unset)_ | The gateway's credential for the Responses upstream; under `authorization` a bare key is sent as `Bearer <key>`. The harness's own copy of that header never reaches an upstream |
| `GAS_RESPONSES_MODEL` | _(unset)_ | The model every Responses call is sent with, whatever the harness asked for |
| `GAS_RESPONSES_NAMESPACES` | `keep` | `expand` for a Responses upstream that takes no `type: "namespace"` tools (llama.cpp's server, so Lemonade, drops them without an error, and the model never sees the tools in them). After every check has run on the request as the harness sent it, the copy bound upstream has each namespace replaced by plain functions named as Codex joins them (`mcp__axis` and `run` become `mcp__axis__run`), and so do the calls in its history; a call the upstream answers with one of those names goes back to the harness in its namespace. Only names that request's expansion made are mapped back, and a name that would collide with another tool stays in its namespace (`request.namespaces_expanded`) |
| `GAS_FORWARD_HEADERS` | _(unset)_ | Comma list of header names the harness's requests may carry upstream beside the allow-list. In every `GAS_UNGOVERNED_TOOLS` mode, a frontier call carries only the harness's `content-type`, `accept`, `anthropic-version`, `anthropic-beta` and `user-agent`, with the gateway's own credential; Lemonade, and a `GET`/`HEAD` or `count_tokens` passed through to it, get those and `openai-beta`. Every other header stays behind: its name is on the model call's `request.headers_dropped` and on stderr. A name that could carry a credential (one with `auth`, `cookie`, `key`, `token`, `secret`, `passw`, `session`, `credential` or `signature` in it, or `FRONTIER_AUTH_HEADER`), or a header the proxy sets, refuses the start |
| `GAS_FRONTIER_BETAS` | _(unset)_ | Comma list. Under `GAS_UNGOVERNED_TOOLS=strip-all` or `refuse`, the only `anthropic-beta` values a frontier call carries; unset, every value but those for provider-side tools. `request.betas_removed` shows what was dropped |
| `GAS_HARNESS_QUALIFICATION` | `record` (`enforce` under `GAS_PROFILE=production`) | Which harness versions GAS has qualified to run under it (`shared/harness_release.js`). Each model call is placed by its User-Agent against `GAS_HARNESS_QUALIFICATION_FILE`, for the harness `GAS_HARNESS` names: `pinned` (the release the launch flags were measured on, or for Codex and OpenCode the release their captures hold), `qualified` (one whose qualification record passed, `scripts/qualify_harness_release.sh`, Claude Code's), `unqualified`, `other_harness` (a User-Agent of a harness other than `GAS_HARNESS`'s), or `unidentified` (no adapter knows the User-Agent: always so for Copilot CLI, whose calls carry its SDK's). `record`: every call goes on, and `llm.request.harness.release` says where its release stands. `enforce`: the pinned release goes on; a qualified one only while `GAS_UNGOVERNED_TOOLS=refuse` is in force, since then nothing the release offers the model beyond the gateway's tools reaches it; anything else is refused (`decision=refused`, `request.refusal` `harness_release`, 400), as is every call when the file cannot be used (missing, unpinned, changed). The User-Agent is the harness's own word: this catches a release nobody qualified, not a harness that lies, which is what `refuse` is for. `llm.session_start.governance` records the mode, the file's digest and `GAS_UNGOVERNED_TOOLS` |
| `GAS_HARNESS_QUALIFICATION_FILE` | `harness/releases.json` | Per harness, the pinned release and the qualified ones with their records' sha256; pinned by the sibling `releases.digest` (required under `enforce`). A qualified entry counts only while its record is the reviewed one and says it passed. Admitting a release is a reviewed change: run `scripts/qualify_harness_release.sh RELEASE`, copy its record into `harness/qualifications/`, add the entry it prints, re-pin. Claude Code's launches set `ENABLE_TOOL_SEARCH=false` (`scripts/tool_gating.env.sh`): the gateway serves no tool search, and a release that defers its tools until one would hide `run` from the model |
| `APPROVER_GATEWAY_SOCKET` | _(unset)_ | Approver service socket (`approver/approverd.mjs`, its own uid; `platforms/halo/install_approver.sh`). A held turn is submitted there and acts ReadOnly until decided; approve mints the requested envelope for that turn, deny/expire/stale are recorded (`axis.approval.*`). With a broker, the approver first records a turn approval, or a plan's (under the envelope the plan needs and the turn's category), on the broker's approver socket (`APPROVER_BROKER_SOCKET` and `GAS_BROKER_UID` on the approver, required in production; `install_service_accounts.sh` sets both), and the broker mints the turn and its approval-needing catalog children against that record; an approve the broker does not record fails and the request stays pending. An approval given on a taint the session no longer has (new content tainted it, or it was cleared, while the approver decided) mints nothing: the turn is asked again with the current taint. While it is held, a call that fails or is refused says so after its envelope ("turn 3 asked for WriteCapable (Remediation) and is held for approval since …: wait for the approver's decision, then try again"), and `session_info` has it under `held`; after a denial or expiry, or with no approver service, the note says the turn stays ReadOnly. A call on the held lease that fails for want of it (a write the sandbox denied, a push the envelope cannot make) waits for the decision first (`GAS_HOLD_WAIT_S`), or takes the one that landed while it ran; approved, it runs once more on the minted lease, unless a turn that did not carry that lease has ended it by then. The session's user sees the hold without the model at the session door (`GATEWAY_SESSION_DOOR`): `scripts/session_door.mjs status` prints it in one line (what the turn asked for, since when, the calls waiting for the decision, who approved or denied it), and `watch` prints that line each time it changes; a terminal attached with `start --interactive` says it on the bottom row of the harness's screen each time its state changes, and in the window title while it waits. A request that offers the model no tools, once the session has offered some (Claude Code's background requests on its small model), opens no turn, so it neither ends the held turn nor asks again. A follow-up turn that asks for no more ("try again") keeps a pending or approved turn's lease (`GAS_APPROVAL_CARRY_S`, `axis.approval.carried`). A change to the catalog file (`AXIS_CATALOG`, even one the gateway has not read yet), the envelope's policy, the lease limits or the outside tools offered since the approval was asked makes its decision mint nothing (`epoch_changed`) and stops it carrying. A command a policy engine holds for approval waits for the approver, who sees the whole redacted command; `gas-approve list` quotes one that holds control or invisible characters and shows them escaped (`approver/show.js`), as it does such a line of a plan, a question or a package list, and `gas-ask` too. A command longer than 4,096 characters is refused, not cut, and stays blocked (`command_too_long`). Approved, it runs once as a new tool call whose `admission.engine.approval` names the approver. `gas-approve stop <session>` revokes the session's leases and destroys its sandbox, and exits 1 unless a gateway confirms it held the session: a session no gateway has, one whose gateway did not answer within `stopReportS` (5 s), and one with no work yet (no turn so far, so nothing to revoke, and the stop does not hold back its later turns) are errors. The approver logs the stop when it sends it and its outcome (`stop_outcome`) once answered. Upgrade the approver and the gateways together: a gateway from before this answers nothing, so every stop through a newer approver fails as unanswered. `gas-approve approve <id> --clear-taint <reason>` on a held turn also lifts a tainted session's taint until the next result that taints; the written reason goes to the approver's log and the gateway's ledger (`axis.taint` `cleared`). It answers with what the gateway did: cleared, not cleared and why (the hold went stale, the authority changed, or new content tainted the session while the approver decided, which asks again), or that the gateway did not say. It is refused on a held command or fetch, and on a taint already cleared. `gas-approve list` shows where the tainting content came from first, and the classifier only as "flagged", "no flag" or "no answer"; a cleared taint shows who cleared it and why, with no clear hint. Production refuses a socket owned by the gateway's uid. On Linux the approver is the account the kernel names on the admin socket (SO_PEERCRED, through `GAS_PEERCRED_BIN`), not the name `gas-approve` sends, and an approve from the uid whose session asked is refused (`self_approval`): that uid is the session door's user, or without a door the gateway's own account. Deny and stop are open to every approver. On Windows, where `gas.ps1` runs the approver as the desk user, the approver is the name sent, recorded as `claimed`, with no such check. Plans and questions (`GAS_PLANNING`) come here too: `gas-approve list` shows the start of a plan and what it needs, `gas-approve show <id>` the whole of it and its digest, and `gas-approve approve <id> <digest>` approves it: a plan is approved only by the digest of the text shown whole, never from the list. `deny` denies it, and `gas-approve answer <id> <answer>` answers a question. The approver checks a plan's digest against its text, refuses one too long to show whole, and logs digests, never a plan, a question or an answer. Unset: held turns stay ReadOnly, held commands stay blocked, and plans and questions get no answer |
| `APPROVER_REQUESTER_SOCKET` | _(unset)_ | The approver's socket for the developer (`approverd.mjs`; `install_approver.sh` with `REQUESTER_GROUP`, which `install_service_accounts.sh` sets to `gas-session`, and `APPROVER_SELF_APPROVE`, which it sets from `--self-approve` and keeps on an upgrade; mode 0660 under `APPROVER_REQUESTER_GID`). Linux only: the approver takes who asks from the kernel, and refuses root and `GATEWAY_UID`. There the developer sees the plans and questions of their own session, one whose `requester` the session door named (`source` `kernel`), and nothing else: `gas-ask list`, `gas-ask show <id>`, `gas-ask answer <id> <answer>`, `gas-ask deny <id>`, and `gas-ask approve <id> <digest>` for a plan `APPROVER_SELF_APPROVE` lets them approve. `gas-ask watch` stays open and is told, as it happens, of each plan or question their session sends (with a bell, and `notify-send` with `--notify`) and of each as it is settled, so nobody has to poll. They never clear a taint, and on the admin socket their own requests stay `self_approval`. An approver can still answer or decide everything. The decision carries `approver_role` (`requester` \| `approver`) to the approver's log and the gateway's ledger. Unset: questions and plans go to approvers alone |
| `APPROVER_SELF_APPROVE` | `off` | The most the developer may approve for their own session's plan on the requester socket: `off`, `ExecuteLocal` or `WriteCapable`. A plan is theirs to approve only when it needs no more than this, no more than what the user's request was classified as (the gateway sends `classified`), the turn was not held (no `require_approval` row and no DefenseClaw confirm; `held`), and the session is not tainted or its taint was cleared. Anything else waits for an approver, and the refusal (`beyond_limit`, `beyond_request`, `held`, `tainted`, `self_approve_off`) is in the approver's log. With a broker, the developer's approval is recorded there as an approver's is (`APPROVER_GATEWAY_SOCKET`), naming the developer, and the broker mints the plan's lease on that record. `WriteCapable` lets a developer approve, alone, a plan that reaches outside the host on a request already classified `WriteCapable`, with that request's catalog row and egress: set it only where that is the policy |
| `GAS_HOLD_WAIT_S` | `120` | How long a call on a held turn's lease that failed for want of it waits for the approver's decision before it returns; a decision that landed while it ran needs no wait. `0`: it returns at once, with the held note |
| `GAS_APPROVAL_CARRY_S` | `900` | How long after an approval a follow-up turn that asks for no wider envelope, no other category and no other egress keeps the approved lease. A pending approval carries until it is decided. Never in a tainted session, after a failed classification, or once the turn's catalog row or the outside tools have changed (an edit of another row, or of a policy file, keeps it). `0`: every turn ends the last one's lease, as before |
| `GAS_TURN_LEASE` | `authority` | `authority`: a turn's lease lasts as long as its authority. A new turn that asks for exactly what the current turn's lease was minted under (the same envelope, category, approval and egress after the taint and plan-first caps, the same catalog decisions, and the same taint) keeps that lease and its catalog children, so what the work built in the lease directory stays, such as a `.venv` the registry hop installed, which sync-back never brings to the host. The lease and its catalog children must be ACTIVE and unexpired and still fit what is in force; one that was held, approved (`GAS_APPROVAL_CARRY_S` decides those), re-minted within its turn or minted for a plan is never kept this way, nor after a failed classification, nor one whose seed was refused (`workspace_not_seeded`): the next turn seeds a new lease. A turn that asks for more or for less, or a session tainted since, ends the turn as before. Turns that keep a lease do not sync it back between them: the host's copy lags until the project door's pull, an export (for a push) or a turn with other authority syncs it back, and a gateway that dies before then loses more of the work. Background processes a turn started keep running into the turns that keep its lease. Ledger: `axis.turn_lease_kept`. `turn`: every turn ends the last one's lease and mints its own |
| `GAS_PLANNING` | `off` | `on`: the gateway serves `submit_plan`, `ask_user` and `permission` (`gateway/planning.js`), whatever the harness. A plan is kept under its digest (`GAS_PLANS_DIR`), recorded (`axis.plan`: digest, size, what it needs, how it came; never the text), and sent to the approver. Approved while its turn, that turn's lease and the session's taint still stand as they were when it was submitted, it mints the turn's execution lease: the envelope the plan needs (`ExecuteLocal`, or `WriteCapable`; by default what the user's request was classified as, `ExecuteLocal` at least), the catalog row and egress of the user's request (egress only for `WriteCapable`), and the plan's digest on the lease row (`leases.plan_digest`, inherited by its catalog children), which every call under it cites (`admission.evidence` `plan`). Denied, expired, unanswered or stale, the turn keeps its lease. A turn DefenseClaw vetoed cannot be planned past. A question goes to the approver and comes back as the person's answer; the ledger keeps the question's and the answer's digests. `permission` is Claude Code's `--permission-prompt-tool`: `ExitPlanMode` goes through `submit_plan`, and an approved one is passed back with its plan alone, so the approval grants nothing in the harness. Claude Code 2.1.317's `ExitPlanMode` carries no plan text: the model submits the plan with `submit_plan`, which plan mode allows (the gateway marks it read-only), and an `ExitPlanMode` without a plan goes through only once that plan is approved, in the same turn and under the same turn lease, with nothing passed back; before then it is sent back to `submit_plan`. `AskUserQuestion` goes through `ask_user`, and every other prompt is denied. That front end is optional: any MCP harness plans with `submit_plan` and `ask_user` alone, and the approval, the digest and the lease are the same. The stdio connector refuses to start with `GAS_PLANNING` or `GAS_PLAN_FIRST` on, since it has no approver. Off: none of the three is served |
| `GAS_REGISTRY_HOP` | `off` | `on`: the unified gateway serves `install_packages` (`gateway/registry_tool.js`, `shared/registry/`). Python packages by name and version, or a hash-pinned requirements file read at the commit the work started at (never the workspace's copy), are resolved and fetched on the host from the registry a catalog row's `registry` egress names (its index and file hosts, green list, amber rule, limits, and the installer pinned by version and sha256), every file checked against its sha256 and kept in quarantine until checked, then installed in the sandbox with no network by pip run from the catalog's wheel into `.venv` or `.venv-<name>`, which sync-back refuses. What it may fetch comes from the registry claim on one of the turn's leases; what it installs goes into the turn's own lease, the one seeded with the work's files, which must be `ExecuteLocal` or wider, and lasts as long as that lease: later turns that ask for the same authority keep it (`GAS_TURN_LEASE`), and a turn lease that comes into the sandbox without it is rebuilt before its first call (`GAS_REGISTRY_RESTORE`). A name the catalog does not list (before the index is asked about it), a dependency it does not list, a source-only package and a wheel that installs a `.pth` file go to the approver (`amber: refuse` refuses them). Dependencies come from the index's published metadata only, so a file with none is refused before any file is fetched; a hash-pinned lockfile needs none. The policy authority judges the request first: no answer refuses, an alert holds it. A tainted session keeps the claim narrowed to the work's pinned lockfile, taken as a whole. With the hop on, the launcher pins the work's commit when it starts. Ledger: `axis.registry_call`. Not on Windows yet. Off: not served |
| `GAS_REGISTRY_RESTORE` | `on` | With `GAS_REGISTRY_HOP=on` and a session sandbox: a turn lease whose directory comes into the sandbox from the host's copy (a new lease, a sandbox closed idle, the first turn of a resumed session), which never holds a `.venv`, gets the work's earlier installs again before its first call: this session's, and those of the work's earlier sessions, read once a session from the ledger while the work's root is `ACTIVE` (through the broker when there is one). A new work starts with none. Each asks for the names the model asked for, pinned to the versions installed (their dependencies resolve again), or the same lockfile, through the same hop under the leases the turn holds now: the catalog, the policy authority, the receipt, the quarantine and pip again, the wheels from the cache. Nobody is asked: what needs the approver takes the work's earlier approval of exactly that request (the same registry, stage and packages, each with its class, why and what required it; by project at the names and consult stages, by version at the others), recorded as `axis.approval.carried`; anything else is refused (`restore_needs_approval`), and the model's own `install_packages` asks for it as before. A policy refusal, a catalog that changed what it allows, or a tainted session still refuses. A turn that cannot install gets none. Ledger: `axis.registry_call` with `restore: true`. `off`: no rebuild |
| `GAS_REGISTRY_CACHE` | `<AUDIT_DB stem>.registry` | Where the registry hop keeps checked downloads (by sha256) and the screening stage's verdicts, outside the state root, so no sandbox sees them |
| `GAS_PLAN_FIRST` | `off` | `on` (implies `GAS_PLANNING`): every turn starts ReadOnly whatever it was classified as, so it acts beyond reading only under the lease an approved plan mints. A turn the broker holds (its catalog row needs approval) is not sent to the approver as a turn: only its plan is |
| `GAS_PLANS_DIR` | `<AUDIT_DB>.plans` | Where plans are kept, one file per digest (mode 600), beside the ledger and outside every lease |
| `GAS_BROKER_SOCKET` | _(unset)_ | Broker process socket (`broker/brokerd.mjs`, its own uid; `platforms/halo/install_broker.sh`). The broker owns the ledger and is its only writer: the gateway sends it its events and every authority write (lineage start, run admit and receipt, turn and catalog children, retire, publish export, grant and consume) and never opens `AUDIT_DB`, which then only places the state root, wallet, fallback log and conversation store. The broker mints a turn or catalog lease from its own catalog (`AXIS_CATALOG` in its env, pin-checked at its start): the row the turn's category or the child's label names sets the envelope ceiling, the egress and the AXIS capabilities, and the gateway's request can only narrow them; a subagent's lease that names no row is held to the lease it is minted under, which that catalog granted; a label its catalog lacks, a row without its own authority boundary, or a row needing approval the broker holds no approval for is not minted. An approval counts only as the approver service recorded it on the broker's approver socket (`BROKER_APPROVER_SOCKET`; `APPROVER_BROKER_SOCKET` on the approver): the gateway names that `approval_id` on the turn lease and on the approved catalog children, and the broker mints each once, for that session, category and envelope, under the held lease's parent; the approver a gateway names, or an "approved" reason on its decisions, counts only on a development broker without that socket (`install_broker.sh`), and the installed broker always opens it. The sandbox helper (config `broker`) redeems each run's receipt with the broker before the exec: once, for that session and lease directory, with the lease chain ACTIVE at the admitted epoch, under a policy the lease is entitled to; anything else refuses the call. It redeems a harness receipt the same way before it starts the harness in the VM, for the digest of exactly what starts. The credential proxy and the file hop ask it before a ticket or an apply (`GAS_BROKER_PROXY_SOCKET`, `GAS_BROKER_UID`): a fetch ticket needs a frozen export from a live writer and reaches only upload-pack; a push ticket needs a live, unspent grant, and its one ref update must be the grant's; a file apply needs a matching live grant. The programs beside the gateway that use the ledger go through it too when it is set: `mint_child_lease.mjs` (so `spawn_subagent_session.sh`), `revoke_lease.mjs`, the `session_start` emitters of the policy-digest and gating checks, the sampler service (`gateway/device_daemon.js`) and the conversation planner (`scripts/work_conversation.mjs`). The ones that read it (`splunk/ship_ledger.mjs`, `audit_read.mjs`, `device_samples_report.mjs`) open the ledger file, so they run as the broker's user with `AUDIT_DB=/var/lib/gas-broker/audit.db`. Production requires it and refuses a socket owned by the gateway's uid. Unset: the gateway opens `AUDIT_DB` itself, as before |
| `LEMON_ROUTER` | `off` | `on` = consult the semantic router per prompt |
| `SEMANTIC_ROUTER_URL` | `http://127.0.0.1:8088` | classify API base |
| `FRONTIER_UPSTREAM` | `https://<llm-gateway>/Anthropic` | frontier tier base (Anthropic-compatible) |
| `FRONTIER_MODEL` | `claude-opus-4.8` | model id written into the body on escalation |
| `FRONTIER_AUTH_HEADER` | `Ocp-Apim-Subscription-Key` | frontier auth header name (`x-api-key` for Anthropic direct). In every `GAS_UNGOVERNED_TOOLS` mode, the client's own credentials (`Authorization`, `Proxy-Authorization`, `x-api-key` and this header) reach no upstream: a frontier call carries only the gateway's (`FRONTIER_AUTH_KEY`), and Lemonade, and a `GET`/`HEAD` or `count_tokens` passed through to it, get none |
| `FRONTIER_AUTH_KEY` | `$GATEWAY_KEY` | frontier key; **absent ⇒ frontier decisions serve local (fail-safe)** |
| `FRONTIER_EXTRA_HEADERS` | `{}` | JSON of extra headers per frontier call. Anthropic-direct: `{"anthropic-version":"2023-06-01"}`. **Some gateways are account-dependent** — a few require extra headers, e.g. `{"anthropic-version":"vertex-2023-10-16","user":"<username>"}`; others need none. If escalation returns 4xx, set these. |
| `GPU_TELEMETRY` | `on` | `off` stops all amdgpu reads: no `llm.request.gpu` block, and the GPU/NPU/CPU-power columns of `device_samples` are NULL |
| `DEVICE_SAMPLE_INTERVAL_MS` | `30000` | continuous sampling interval into the `device_samples` table (GPU, NPU, CPU, memory, disk, hardware error totals, runtime health); `0` disables it (see `TELEMETRY_CONTRACT.md` §9) |
| `RUNTIME_HEALTH` | `on` | `off` stops the per-tick Lemonade / router health check (`lemonade_*`, `router_*` NULL) |
| `GPU_SYSFS_PATH` | _(auto-discovered)_ | pin the amdgpu card device dir (`/sys/class/drm/cardN/device`) instead of auto-detecting |
| `LLM_USER` | `$AXIS_USER` | inference-plane user override; same `env`/`os` resolution + `user_source` as the tool plane. In the unified gateway a session door's kernel-named user replaces it, so both planes name one person |

## Decisions

- **The ledger is the record.** The planes write only the SQLite ledger.
  Splunk's main index is a witness copy of it, never a second ledger, written
  only by `splunk/ship_ledger.mjs`, so no command waits on Splunk and Splunk
  catches up after an outage.
- **The MCP connector stays the only way commands run.** Every tool call is
  `mcp__axis__run`, or one of the gateway's file tools (on unless
  `GAS_FILE_TOOLS=off`), which take the same path: the admission engine (optional) and the
  broker decide, AXIS runs, the ledger records. Claude Code's built-in tools
  stay disallowed.
- **The Claude Code hook is optional and only logs.** It writes to its own index
  with its own token and is never the record: Claude Code runs the tool anyway
  when a hook fails, times out or is missing, and the hook runs in the agent's
  own process tree. See
  [`HOOK_EVALUATION.md`](../tests/agent_harness_integrations/claude_code/HOOK_EVALUATION.md).
- **The policy engines are a gate of their own.** The broker checks the
  caller's lease and AXIS contains what a command can touch; only the policy
  engines read what the command does. A refused command never runs and its
  record names the engines, the rule and the policy digest.
- **DefenseClaw and the AMD rules both judge each command by default.** With
  `GAS_POLICY_ENGINES=defenseclaw,amd` either one's refusal refuses the call,
  and it runs only when both admit it. The connector enforces the stricter
  verdict, refuses when DefenseClaw does not answer, and keeps the lease checks
  and the record: it can add a refusal for the lease, never admit what an
  engine refused. The Claude Code hook's call to DefenseClaw still only logs.

## Quick start

See [SETUP.md](./SETUP.md). The fastest validation is the **unit suite** plus the
**control-plane probe** (model-independent):

```bash
cd stack
npm install                                # one install at the root for the whole stack
node --test 'gateway/**/*.test.js'         # all unit tests (tool plane + inference plane + gateway)
GAS_LAYOUT=user bash gateway/run_unified.sh   # launch the unified daemon from this checkout (unprotected)
bash run_integration.sh                    # full governed loop end-to-end on one machine
```

From a checkout the gateway runs only with `GAS_LAYOUT=user`, and says so: the
desk user can change its code, policies and ledger. The protected layout is
the installed services (SETUP.md, "Protected services").

The **inference + semantic router A/B** (baseline vs `LEMON_ROUTER=on`, with the
routing block verified in the audit DB) has its own end-to-end runner in
[`../tests/router_test/`](../tests/router_test/).

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
