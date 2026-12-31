<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# AMD Deskside Agent Gateway

A self-contained, **fully open-source** gateway that runs a coding agent
(e.g. Claude Code) on **one machine** and treats the agent as untrusted: the
agent can only propose actions, the gateway decides and carries them out
under a lease a person can revoke, and every step is recorded. No
orchestrator, no rack control plane, no third-party SaaS.

![Trust boundaries in GAS: the agent and its tool calls run untrusted in a session microVM; the enforcement plane on the host admits, records and performs every call; the model and the witness are external.](./stack/assets/trust-boundaries.svg)

- **Untrusted:** the agent harness runs unmodified in a per-session
  Firecracker microVM with no network interface and no host mount. Its only
  channel out is the gateway, over vsock. Each tool call runs fresh in an
  **AXIS** sandbox (Landlock, seccomp, network namespace) inside that microVM.
- **Trusted:** the enforcement plane on the host. The gateway classifies the
  turn and routes calls. The broker mints each turn's lease within a signed
  catalog, checks every call against that lease, records it in a hash-chained
  **SQLite ledger** and returns a one-use receipt. The sandbox helper redeems
  that receipt before it starts the call in the microVM. The credential proxy
  and appliers, never the agent, hold the credentials and perform the effects.
  Changes reach your checkout only through a checked release from staging.
- **Declared exceptions:** the model (Lemonade on this machine, or a frontier
  API you opt into) sees the prompts, and an off-machine witness cosigns
  ledger checkpoints signed with this machine's TPM key, so rewriting
  checkpointed history is caught.

This describes the default `--harness vm` install, except the file, mail and
SQL appliers: the installer does not set them up, and the gateway does not
route effects to them yet. Assets, adversaries and
residual risks are in [`THREAT_MODEL.md`](./THREAT_MODEL.md).

The agent is governed on **two planes**:

- **Tool / audit plane** — the agent's built-in tools are disabled; the *only*
  way it can touch the machine is the gateway's own MCP tools, and every call is
  admitted, sandboxed and recorded. Nothing runs unrecorded.
- **Inference plane** — completions flow through a transparent **Lemonade
  proxy** that optionally consults a **semantic router** to keep cheap prompts
  on a local model and escalate hard ones to a frontier model, and emits an
  `llm.request` audit event that shares a `trace_id` with the tool calls of
  the same turn.

The ledger can also be copied to Splunk. The event schema is
[`stack/TELEMETRY_CONTRACT.md`](./stack/TELEMETRY_CONTRACT.md).

**Supported agents:** Claude Code, and any MCP host ([gaia](https://github.com/amd/gaia) is the second example).

**Coming from Claude Code?** [`FOR_CLAUDE_CODE_USERS.md`](./FOR_CLAUDE_CODE_USERS.md)
is one page on what changes under GAS: how you start and leave a session,
what Claude can use, why a command is refused or waits, how your work gets
out, and what of your own Claude setup carries over.

**Cursor and Devin:** the gateway governs an agent's model calls by standing
in for its model base URL, so the agent must let you set that URL and must
send a model API the gateway reads: Anthropic Messages (`/v1/messages`),
OpenAI Chat Completions (`/v1/chat/completions`) or, where it is turned on,
OpenAI Responses (`/v1/responses`), from this machine. Neither Cursor nor
cloud Devin can send its model calls through a gateway on this machine:

- **Cursor.** The CLI's `--endpoint` replaces Cursor's own backend and
  carries Cursor's private protobuf API, not a model API. The IDE's
  "Override OpenAI Base URL" does send Chat Completions, but from Cursor's
  servers, which build the prompt first, so the URL must be reachable from
  the internet and a gateway on loopback never sees the call. Opening the
  gateway to the internet is not a supported setup, and the prompt would
  still be built outside GAS. As an MCP host, Cursor can use the `run` tool,
  as gaia does, but only where the gateway serves `/mcp` to it: a
  `--harness host` install, or a dev run with `HARNESS_IN_VM=0`, with the
  session's token from the door as the bearer. The default `--harness vm`
  install binds no TCP port, and gaia here uses the standalone stdio
  connector instead, a development setup. GAS then sandboxes and records
  each call made through `run`, and nothing else: not Cursor's model calls, and not Cursor's own terminal
  and file edits, which GAS cannot turn off. The ledger holds only what came
  through `run`.
- **Devin** in its vendor's cloud has no endpoint setting and cannot reach
  the gateway's `/mcp`, which listens on loopback. GAS does not support it.
  Air-gapped Devin (Desktop and CLI) reads its model endpoints from a models
  file that may name a loopback Chat Completions or Responses URL, so its
  model calls could reach the gateway. That has not been tried with GAS, and
  until it is, it is not supported.

> **AXIS *contains* every call at execution time. SQLite records *what
> happened*.**

## Architecture

![GAS architecture: the harness in the session microVM reaches the gateway only through the sandbox helper; the broker mints each turn's lease from the signed catalog, admits each call, writes it to the SQLite ledger and returns a receipt that the helper redeems before the runner starts the call under AXIS; the credential proxy performs git effects; the file, mail and SQL appliers are built but not used yet; the witness cosigns ledger checkpoints.](./stack/assets/architecture.svg)

Each host service runs under its own account. The lettered steps happen once
per turn, the numbered steps for each tool call. Each component is described
in [`stack/README.md`](./stack/README.md).

## What's in it

| Component | What it does |
|-----------|--------------|
| [Unified gateway](./stack/README.md) | One daemon serving the MCP `run` tool and the inference proxy. |
| [AXIS sandbox](./stack/README.md) | Runs every tool call under Landlock, seccomp and a network namespace. |
| [SQLite ledger](./stack/TELEMETRY_CONTRACT.md) | Hash-chained record of every tool call, model call and decision. |
| [Leases and revocation](./CAPABILITY_DEMO.md) | Grants an agent scoped authority and withdraws it mid-task. |
| [Lemonade](./tests/lemonade_test/README.md) | Serves the local model. Installed separately. |
| [Admission rules](./stack/demos/admission/README.md) | Refuses dangerous commands before they run; off by default. |
| [Semantic router](./tests/router_test/README.md) | Keeps easy prompts local, sends hard ones to a frontier model. |
| [DefenseClaw hook](./tests/agent_harness_integrations/claude_code/README.md#optional-the-pretooluse-hook) | Records DefenseClaw's verdict beside each Claude Code tool call. |
| [Session microVM](./stack/isolation_sandbox/README.md) | One Firecracker microVM per agent session, AXIS enforcing inside. |
| [Threat model](./THREAT_MODEL.md) | Why every tool call is isolated, not only every session: assets, adversaries, controls, residual risks. |
| [HARDWIRE](./stack/HARDWIRE.md) | Product launch: sealed `CLAUDE_CONFIG_DIR`, wrap-absent fail-closed, vsock bind. |
| [Splunk shipper](./stack/TELEMETRY_CONTRACT.md#14-splunk-a-witness-copy-of-the-ledger) | Copies the ledger to Splunk HEC. |
| [Agent integrations](./tests/agent_harness_integrations/README.md) | Claude Code and gaia on real tasks, end to end. |
| Benchmarks | [Isolation latency](./experiments/latency_bench/README.md), [router tokenomics](./experiments/tokenomics_tau_bench/README.md), [GPU telemetry](./experiments/gpu_telemetry/README.md), [session replay](./experiments/session_replay/README.md). |

How the components fit together is in the
[architecture deep-dive](./stack/README.md).

## Install

Linux x86_64 (Ubuntu/Debian), no sudo. Tested on AMD Strix Halo (Ryzen AI Max+ 395).
Install a release to use GAS; install from a clone to change it.

On Windows (no WSL), see [`stack/platforms/windows/`](./stack/platforms/windows/README.md):
`gas.cmd install`, then `gas.cmd start` and `gas.cmd claude`. Every command
runs in a Linux microVM there; its limitations are listed in that README.

What the box needs first:

| Need | For | If missing |
|------|-----|------------|
| git, curl, python3 with venv, gcc, make, pkg-config | the install (gcc builds an npm addon, from a release too) | `sudo apt-get install -y git curl python3 python3-venv build-essential pkg-config` |
| [`gh`](https://cli.github.com), signed in | a release, while the repository is private | `gh auth login` |
| outbound HTTPS to GitHub, npm, Hugging Face, and crates.io from a clone | downloads | |
| [Lemonade](https://lemonade-server.ai/install_options.html#linux) serving a model on `:13305` | the local model | `install.sh --check` says whether it is up and which model is loaded |
| `/dev/kvm` read/write, bubblewrap, docker or podman (docker or podman only from a clone) | the session microVM | `sudo usermod -aG kvm $USER`, `sudo apt-get install -y bubblewrap podman-docker` |
| a clone and `HALO_TOOLS` on local disk, not an NFS home (docker only) | the microVM build from a clone | clone under `/scratch/$USER` and set `HALO_TOOLS` (default `~/halo-toolchain`, in your home) to a local path too; docker's daemon usually cannot bind-mount an NFS home, and `install.sh` warns when it sees one |
| an AppArmor profile for bubblewrap, on Ubuntu 24.04 | the session microVM | `sudo bash stack/platforms/halo/bwrap_userns.sh --install`, once; `install.sh --check` says whether the host needs it |

### Install a release

```bash
v=$(gh release view -R silogen/GAS --json tagName -q .tagName) &&   # the latest release; or v=vX.Y.Z
gh release download "$v" -R silogen/GAS -p get-gas.sh -p "gas-$v.sigstore.json" &&
if [ "$v" = v0.1.0 ]; then proof=(--limit 1000); else proof=(--bundle "gas-$v.sigstore.json"); fi &&   # v0.1.0 has none
gh attestation verify get-gas.sh -R silogen/GAS "${proof[@]}" --signer-workflow silogen/GAS/.github/workflows/release.yml \
  --source-ref "refs/tags/$v" --deny-self-hosted-runners &&
bash get-gas.sh --version "$v" &&
cd "gas-$v" && source stack/platforms/halo/env.sh && bash stack/platforms/halo/smoke.sh
```

A release (`gas-<version>-linux-x86_64.tar.gz`, built by
`.github/workflows/release.yml` for Ubuntu 24.04) brings AXIS, the sandbox
helper and the session microVM's kernel, rootfs and Firecracker built in CI:
no Rust, no docker or podman, no kernel build, and no unit tests: `release.yml`
ran them on the release's commit before packing it. `get-gas.sh` is checked
first, against the provenance `release.yml` signed for it with that tag: it
is what checks the rest. It then checks the
archive against the release's `SHA256SUMS` and its build provenance
(`gh attestation verify`: signed by `release.yml` for that tag on a
GitHub-hosted runner), unpacks it to `./gas-<version>` and runs its
`install.sh` (arguments after `--` go to it, `install.sh` options below).
`gas-<version>-linux-x86_64.spdx.json` beside it is its SBOM,
`linux-<tag>.tar.gz` the source of the session microVM's kernel (the
archive's `prebuilt/microvm/SOURCES` says where the source of the guest's
kernel and packages is), and
`gas-<version>.sigstore.json` the signed provenance of every file in
`SHA256SUMS`: both checks read it, so they do not depend on what GitHub still
lists. v0.1.0 has no such file. Its checks look up GitHub's attestations
instead, at most the newest 1000 for a file, and every release run of an
unchanged `get-gas.sh` adds one.
While the repository is private it downloads with `gh`, signed in. The
semantic router still builds from source and needs Rust: without it the
install skips the router and says so. To change GAS itself, install from a
clone. To try a commit as a release, `bash stack/platforms/halo/build_release.sh
v0.0.0-dev <dir>` in a clone with no uncommitted changes builds and packs it as
`release.yml` does (Rust and docker or podman; it builds under
`~/.cache/gas-release`), and `bash stack/platforms/halo/get-gas.sh --from <dir>
--version v0.0.0-dev` installs it, checked against its `SHA256SUMS` only (it
has no provenance). On Windows, a release is its tag's source and
`gas.cmd install`.

### Install a nightly

A nightly is main's latest commit, built and checked as a release is, every day
at 06:00 UTC when main has changed: a prerelease named `nightly-<commit>`. It is
for trying what main has now; the commands above never pick one. A nightly is
kept for 30 days after it is published, so a pin on one keeps working that
long; pin a `vX.Y.Z` release for longer.

```bash
v=$(gh release list -R silogen/GAS --limit 1000 --json tagName,isPrerelease,isDraft,publishedAt \
  -q '[.[] | select(.isPrerelease and (.isDraft | not) and (.tagName | test("^nightly-[0-9a-f]{40}$")))] | sort_by(.publishedAt) | last | .tagName // empty') &&
gh release download "$v" -R silogen/GAS -p get-gas.sh -p "gas-$v.sigstore.json" &&
gh attestation verify get-gas.sh -R silogen/GAS --bundle "gas-$v.sigstore.json" --signer-workflow silogen/GAS/.github/workflows/release.yml \
  --source-ref refs/heads/main --source-digest "${v#nightly-}" --deny-self-hosted-runners &&
bash get-gas.sh --version "$v"
```

`get-gas.sh` checks a nightly's archive as it does a release's, against the
provenance `release.yml` signed for main at that commit. A nightly's own
`get-gas.sh` also takes `--nightly` and picks the newest one itself; the
`get-gas.sh` of v0.1.0 does not know that option.

### Install with your coding agent

Paste this into Cursor, Claude Code, Codex or another coding agent that can
run commands on the machine. That agent only runs the install; it is not
itself connected to GAS.

```text
Install the AMD Deskside Agent Gateway from https://github.com/silogen/GAS on
this machine. Read the "Install" section of its README.md and stack/SETUP.md,
and follow them. Use its latest release: download get-gas.sh, check it with
gh attestation verify as "Install a release" shows, run it with --no-install,
and work in the gas-<version> directory it unpacks. Install from a clone instead
only if I want to change GAS or there is no release.
- First run ./install.sh --check and tell me what is installed and what is missing.
- Ask me one question at a time, e.g. which optional components I want
  (semantic router, DefenseClaw, session microVM).
- Run a command only after I approve it. Never run sudo yourself: show me the
  command and let me run it.
- Never ask me to paste an API key into the chat. If one is needed, have me
  type it in my own terminal with `read -rs`.
- When the install is done, run stack/platforms/halo/smoke.sh in a shell that
  has sourced stack/platforms/halo/env.sh, and explain the result. Where the
  protected services run, install.sh installs nothing and prints the command
  that starts a session, or what keeps them from starting one: show me that,
  then run
  stack/platforms/halo/probe_service_accounts.sh instead of smoke.sh and
  explain its result.
```

### Install from a clone

To change GAS, or to run a commit that is not a release:

```bash
git clone https://github.com/silogen/GAS.git && cd GAS
./install.sh                              # everything; about 10 minutes on a Strix Halo
source stack/platforms/halo/env.sh        # puts what it installed on PATH, in each new shell
bash stack/platforms/halo/smoke.sh        # checks the gateway end to end
```

`install.sh` installs Node 22, Claude Code 2.1.317, Go, Rust, AXIS, the npm
deps, the semantic router, DefenseClaw, the session microVM and the device
sampler service, then runs the unit tests. If the box lacks what an optional component needs (for the microVM,
`/dev/kvm`), that component is skipped and the install says what to add.

| Option | Effect |
|--------|--------|
| `--no-router` | skip the semantic router and its embedding models |
| `--no-defenseclaw` | skip DefenseClaw |
| `--no-microvm` | skip the session microVM (its kernel and rootfs builds take the longest) |
| `--no-service` | skip the device sampler user service, which records `device_samples` and runtime health while no agent session runs |
| `--core` | skip all four |
| `--check` | show what is installed, the protected services included; install nothing |
| `--toolchain` | install even on a desk where the protected services run (below) |

Re-running is safe. On a desk where the protected services run, the desk
user needs nothing installed: the session door runs from `/opt/gas`, so
`install.sh` installs nothing there and prints the command that starts a
session (`stack/SETUP.md`, "Who the session is for"). If a service is not
active, `/opt/gas` is incomplete or the door does not answer you, it says which and
exits 1 instead. `env.sh` and
`smoke.sh` need the toolchain it did not install; there
`bash stack/platforms/halo/probe_service_accounts.sh` checks the services
instead. With `--toolchain` it
is the first half of an upgrade: it leaves the services alone and ends with
the second half, `install_service_accounts.sh --upgrade`, which prints its plan
and keeps the install's settings (`stack/SETUP.md`, "Upgrade an installed
desk"). A desk with no authority pair yet also needs `--authority-manifest`
and `--authority-anchors`. A catalog or policy this checkout changed must be
re-signed at a higher version first; the upgrade stops before it replaces
`/opt/gas` and names the file. There, as `gas.cmd claude` does on Windows, the
desk user runs `gas claude`: it starts the session and puts the terminal on a
governed Claude Code in the session microVM (Ctrl-] detaches, `gas claude`
attaches again). Node goes to `~/.nvm`, everything else to
`~/halo-toolchain` (`HALO_TOOLS`); dotfiles are not touched, which is why each
shell sources `env.sh`. Versions are pinned in
[`stack/platforms/halo/versions.env`](./stack/platforms/halo/versions.env)
(Rust is rustup stable).

AXIS is built from `ROCm/axis` at `main` commit `36e1c39`; set `AXIS_REF=main`
to follow `main` instead. A GAS release carries AXIS's own nightly build of
that commit, checked against the sha256 `versions.env` pins for it
(`AXIS_NIGHTLY_SHA256`), and refuses another `AXIS_REF`. 0.4.0 is the first release with the
`workspace_read_only` flag the ReadOnly envelope needs; the 0.3.5 release
rejects the ReadOnly policy. Below Landlock ABI 9, only `main` after
[ROCm/axis#98](https://github.com/ROCm/axis/pull/98) keeps a call away from host
Unix sockets such as the D-Bus session bus and rootless podman. The gateway
refuses to start on an AXIS that does not load every envelope policy, or that
lets a call connect to a host Unix socket.

What each step of the install does, and how to set it up by hand, is in
[`stack/SETUP.md`](./stack/SETUP.md).

## Run it

Every command below assumes a shell that has sourced
`stack/platforms/halo/env.sh`, from the repo root (in a release, `gas-<version>`).

**Check the gateway end to end.** `smoke.sh` starts the unified gateway once
per setting, sends a governed `run` through AXIS and an inference call, and
checks the ledger rows they leave. A setting whose dependency is missing is
skipped, not failed; when every setting is skipped, nothing was tested and it
exits 2.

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

**Run the gateway yourself.** With the harness in the session microVM (the
default), from a release, or from a checkout after `npm ci` in `stack/` and
`install_microvm.sh`:

```bash
source stack/platforms/halo/env.sh
bash stack/platforms/halo/run_vm_gateway.sh                    # Claude Code on a terminal in the VM
bash stack/platforms/halo/run_vm_gateway.sh --prompt "<task>"  # one claude -p run: prints its answer and returns
```

It starts a sandbox helper of its own, sets the harness command, sends
Claude's model calls to the model Lemonade has loaded (`LEMON_MODEL` names
another), runs the gateway with `GAS_LAYOUT=user`, and prints the command that
attaches to the terminal. Ctrl-C stops it all. With `--prompt` it prints
claude's answer once it ends, and stops it all itself; it returns 0 even when
claude failed, so a script reads the answer, not the status. DefenseClaw judges each `run`
by default, so it first checks that the DefenseClaw at `DEFENSECLAW_URL`
takes `DEFENSECLAW_TOKEN_FILE` (`start_defenseclaw.sh` below), and stops if
not; `GAS_POLICY_ENGINES=amd` judges with the AMD rules only. Underneath it runs
`bash stack/gateway/run_unified.sh`, whose header lists every variable; the
gateway refuses to start if a policy does not match its committed pin. With
`HARNESS_IN_VM=0` instead, `run_unified.sh` alone serves a Claude Code on the
host, pointed at it as [`stack/scripts/halo_claude_unified_e2e.sh`](./stack/scripts/halo_claude_unified_e2e.sh) does,
with the gateway's token as `ANTHROPIC_AUTH_TOKEN`: with `GATEWAY_MODEL_AUTH=token`,
the default under `GAS_PROFILE=production` and so for the installed services,
a model call without it gets 401. With a session door, as the installed
services have, the token is the session's own, which
`session_door.mjs start` writes for the account that started it
(`--token-file`, else `$XDG_RUNTIME_DIR/gas-session-token`, else
`~/.gas-session-token`); `/etc/gas/mcp-token` opens nothing once the session
has started ([`stack/SETUP.md`](./stack/SETUP.md#1-reproduce-from-scratch)).
For `LEMON_ROUTER=on`, start the router first:
`bash stack/platforms/halo/start_router.sh` prints `SEMANTIC_ROUTER_URL`
(`--stop` to stop).

**DefenseClaw.** `bash stack/platforms/halo/start_defenseclaw.sh` prints
`DEFENSECLAW_URL` and `DEFENSECLAW_TOKEN_FILE`. With
`GAS_POLICY_ENGINES=defenseclaw,amd` (the default) it judges each `run` call, with the AMD rule
pack, beside the AMD rules in process, and the connector enforces the stricter verdict; with `CLAUDE_HOOK=log` the
Claude Code hook records its verdict next to each tool call (see the
[Claude Code test's README](./tests/agent_harness_integrations/claude_code/README.md#optional-the-pretooluse-hook)).
DefenseClaw refuses a data directory with a group- or other-writable parent,
`$HOME` included: `chmod go-w ~`, or set `DEFENSECLAW_HOME` elsewhere.
`install.sh` checks this, and skips DefenseClaw if it fails.
Keep `DEFENSECLAW_HOME` on local disk, not on a network filesystem such as an
NFS home: DefenseClaw keeps its audit store there, and when that is slow
DefenseClaw answers after GAS's limit (`DEFENSECLAW_TIMEOUT_MS`, 2000 ms), and
GAS refuses every command. `start_defenseclaw.sh` warns when it sees NFS or
SMB, and `run.sh`, `smoke.sh` and `install.sh --check` show that warning too,
even when DefenseClaw starts. If `$HOME` is on NFS and `/scratch` is group-writable, use a directory
under a root-owned local path that has the sticky bit, like `/var/tmp`. Make it
yourself first: `mkdir -m 700 /var/tmp/$USER-defenseclaw`, then
`DEFENSECLAW_HOME=/var/tmp/$USER-defenseclaw`. The name is easy to guess, so on
a shared machine someone else could create it before you; setup refuses a
directory it does not own. A writable parent passes the permission check only
when root owns it and it has the sticky bit, so nobody has to loosen a shared
directory.

**Session microVM.** `ARTIFACTS=$MICROVM_ARTIFACTS bash stack/isolation_sandbox/scripts/e2e-firecracker.sh`
boots sandboxes and times them; with a frontier key in `ANTHROPIC_BASE_URL` and
`ANTHROPIC_CUSTOM_HEADERS`, `ARTIFACTS=$MICROVM_ARTIFACTS bash stack/scripts/halo_claude_session_microvm_e2e.sh`
runs Claude Code with every tool call in one Firecracker VM per session
([`stack/isolation_sandbox/`](./stack/isolation_sandbox/README.md)).

**Push a change to GitHub.** The agent never holds a GitHub credential, and a
push goes out in two steps, from two different leases:

1. **Export, in a turn that can write.** After the agent has written the files
   (a Remediation turn, say), it runs `export <path> ...` through `run`. That is
   GAS's own command, not the shell's: the gateway syncs the turn's folder back
   from the session VM, scans the named files for credentials, and freezes a
   copy for a later push. Export after the writes, not as the turn's first
   call: until the turn has run something in the VM there is no folder to sync,
   and the export is refused.
2. **`git push`, from the Publish lease.** The push sends what was exported,
   only to the repository and ref the catalog's Publish row names (the argv's
   destination is checked against it, never followed), through the credential
   proxy's GitHub App token. It can come in the same turn as the export, when
   the turn's approval named Publish as well as Remediation, or in a later turn
   of the same session.

Publish is held for an approver in the shipped catalog. Under
`GAS_PROFILE=production` that is the approver service (`gas-approve`): the push
carries the name of whoever approved its lease there. In dev, `GATEWAY_APPROVER`
names one instead. A refused push says why: nothing was exported, no approver,
no destination, a lease that cannot push, no credential proxy.

Setting it up: a GitHub App with Contents read and write on the one
repository, and the repository's numeric id (GitHub's `GET /repos/{owner}/{repo}`
answers it as `id`). The shipped catalogs pin no `repository_id`, so the App's
three flags alone are refused; the three `--publish-*` flags pin the catalog's
Publish row to the repository, its id and the branch. The install command of
[`stack/SETUP.md`](./stack/SETUP.md#2-optional-pieces) (Protected services),
from the repository's root, with all six:

```bash
sudo NODE="$(command -v node)" bash stack/platforms/halo/install_service_accounts.sh \
  --desk-user "$USER" --ledger-key <dir> --witness-url <url> --witness-pubkey <file> \
  --authority-manifest <manifest.json> --authority-anchors <anchors.json> \
  --env AXIS_SELECTOR_MODEL=<the selector model> \
  --github-app-id <id> --github-app-installation <id> --github-app-key <pem> \
  --publish-repo <owner/name> --publish-repository-id <id> --publish-ref <branch>
```

Or give `--catalog <file>` whose Publish row already names the repository with
its `repository_id`; that row may also give `refs: "agent/*"`, so each task
pushes its own new branch under `agent/` instead of the one `ref`. Details in
[`stack/SETUP.md`](./stack/SETUP.md) (GitHub App publish).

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

Green means: Claude Code emitted `mcp__axis__run` under its turn's lease, which
started with the task's files, the edit came back to the checkout, the
`axis.toolcall` events are in the SQLite audit DB, and the graded FAIL_TO_PASS
test passes (`SOLVED=yes`). See
[`claude_code/README.md`](./tests/agent_harness_integrations/claude_code/README.md).
Claude Code's model calls go through the standalone inference proxy, which
classifies the turn and forwards them to the key's endpoint.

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
| [DefenseClaw](https://github.com/cisco-ai-defense/defenseclaw) | Optional admission engine, and tool-call verdicts for the Claude Code hook | Apache-2.0 |
| [Firecracker](https://github.com/firecracker-microvm/firecracker) | Optional session microVM | Apache-2.0 |
| [better-sqlite3](https://github.com/WiseLibs/better-sqlite3) | Synchronous SQLite bindings for Node.js — audit event sink | MIT |

[`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) lists everything else: the third-party content in
this repository, what the release archives carry (including the session microVM's Linux kernel and
Ubuntu root filesystem), the packages the installers fetch, and the tools used only to develop GAS.
[`SOURCE_MANIFEST.md`](./SOURCE_MANIFEST.md) maps every file and folder in the repository, every
binary in a release, and the origin of each image.

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
