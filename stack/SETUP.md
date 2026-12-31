<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# SETUP — running the deskside secure agent gateway on a Strix Halo deskside

Stands up both planes of the governance loop on a **Strix Halo** box — a single
**unprivileged** Ryzen AI Max+ 395 deskside (no lxc-exec, no `CAP_NET_ADMIN`, no
writable cgroups v2). Everything Halo-specific lives in [`platforms/halo/`](./platforms/halo/) so the
run is reproducible from the repo, not from a personal home directory.

## How the sandbox and audit are configured here

The unprivileged box shapes three choices, all baked into `platforms/halo/`:

| Aspect | Configuration on Halo |
|--------|-----------------------|
| AXIS backend | **`platforms/halo/axis-policy-native.yaml`** — `axis_native` (Landlock + seccomp + netns block); no privileged lxc-exec needed |
| Process limits | no writable cgroups → **userspace `ulimit -u`** cap (`AXIS_ULIMIT_NPROC`), sized above the live thread baseline; host AXIS only: in the session microVM the lease's call cgroup caps tasks |
| Audit | **fail-closed** (`AUDIT_REQUIRED=1`) by default — a tool call is refused if the SQLite audit DB is unwritable, or once a write to it has failed (until the connector restarts) |
| Toolchain | Go/Rust/AXIS built into `$HALO_TOOLS`, not committed |

## 0. Prerequisites (fresh Halo node)

`../install.sh` installs everything the gateway needs: Node 22 via nvm,
Claude Code 2.1.317, Go, Rust, AXIS, the npm deps, the semantic router,
DefenseClaw, the microVM artifacts and the device sampler user service (`--core` skips the last four; `--help` lists the options). The box needs the
system packages and Lemonade listed in the [README](../README.md#install).
The `sqlite3` command-line tool is optional, only to hand-query the audit DB
(`sudo apt-get install sqlite3`); the gateway uses better-sqlite3 from npm.

No `sudo`, no privileged sandbox: everything installs under `$HALO_TOOLS` and the
policy is the unprivileged `platforms/halo/axis-policy-native.yaml`. One
exception, for the microVM on Ubuntu 24.04: bubblewrap needs an AppArmor
profile, loaded once with `sudo bash platforms/halo/bwrap_userns.sh --install`.
`install.sh` skips the microVM and names that command when it is missing;
`install_service_accounts.sh` loads it itself.

## 1. Reproduce from scratch

```bash
./install.sh                                 # from the repo root; --help lists the options
source stack/platforms/halo/env.sh           # every new shell
bash stack/platforms/halo/smoke.sh           # the unified gateway, once per switch setting
bash stack/platforms/halo/run.sh             # functional loop; artifacts/SUMMARY.txt
RUN_CC=1 bash stack/platforms/halo/run.sh    # + best-effort Claude-Code-via-Lemonade stage
```

`platforms/halo/setup.sh` is the Go/Rust/AXIS/npm part of `install.sh`, for
a box that already has Node 22.

**Point Claude Code at a gateway.** This is for a Claude Code on the host: a
gateway you run yourself, or the installed services with `--harness host`.
Under the installed default, `--harness vm`, the gateway binds no TCP port and
the session microVM starts Claude Code already pointed at it (`--harness`,
below). A model call needs the gateway's token
whenever `GATEWAY_MODEL_AUTH=token`, which is the default under
`GAS_PROFILE=production`, and always behind a session door, so for the
installed services under either `--profile`. Without it the
call gets 401 and the ledger records `axis.model_auth_denied`; a placeholder
such as `ANTHROPIC_API_KEY=dummy-local` is not the token. On the installed
services every model call, with the token or without, gets 403
`session_not_started` until a desk user starts the session at the door
("Who the session is for", below). The token there is the session's own: the
start writes it to `$XDG_RUNTIME_DIR/gas-session-token` (0600), and from then
on no other token is one, so another desk user cannot call into the session.
Send the token as `ANTHROPIC_AUTH_TOKEN`:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:13400                    # GATEWAY_PORT, or the installer's --port
export ANTHROPIC_AUTH_TOKEN="$(cat "$XDG_RUNTIME_DIR/gas-session-token")"  # the installed services, after the start
# a gateway you run yourself without a session door: the GATEWAY_MCP_TOKEN you
# gave it, the file in GATEWAY_MCP_TOKEN_FILE, or the token it prints at start
```

The same token is the `/mcp` bearer token in the client's `mcp.json`.

## 2. Optional pieces

None of these is needed for the loop above, and each is off by default.

**Splunk.** The Splunk sink and the reader need a Splunk with these settings:
- a main index for the record (`SPLUNK_INDEX`, default `axis`);
- a HEC token allowed to write only that index, with indexer acknowledgement
  on, kept in a mode-600 file;
- for the Claude Code hook, a second index (`CLAUDE_HOOK_SPLUNK_INDEX`, default
  `axis_cc_hook`) with a HEC token of its own, allowed to write only that index
  and kept in its own mode-600 file;
- a management-port certificate valid for the host the reader uses; for a
  private CA, point `NODE_EXTRA_CA_CERTS` at it.

The reader's filters use Splunk's search-time JSON extraction, which is on by
default; if it was turned off, set `KV_MODE = json` for the `axis:*` sourcetypes.

With those, `node scripts/audit_read.mjs --store splunk` reads it, and
`SPLUNK_LIVE=1` runs `gateway/tool_plane/test/splunk_live.test.js` against it
(its header lists the variables).

`node splunk/ship_ledger.mjs`, with `AUDIT_DB`, `SPLUNK_HEC_URL`,
`SPLUNK_HEC_TOKEN_FILE` and `SPLUNK_HEC_ACK=1`, copies the ledger's new events
to the main index, and its authority log as its own stream (sourcetype
`axis:authority_log`, its hash chain checked before each page is sent;
TELEMETRY_CONTRACT §14). Nothing in this repository runs it: the orchestrator runs it
after each session, or a timer does. With the broker (`GAS_BROKER_SOCKET`), the
ledger is the broker's `/var/lib/gas-broker/audit.db`, which only the
`gas-broker` user can read: run the shipper as that user, with `AUDIT_DB` set
to it.

`node splunk/ship_otlp.mjs` sends the same rows to Splunk Agent Observability
as OpenTelemetry spans (TELEMETRY_CONTRACT §14): `SPLUNK_AO_CONSOLE_URL` (or
`SPLUNK_AO_OTLP_URL`, or `SPLUNK_AO_REALM` for Observability Cloud),
`SPLUNK_AO_API_KEY_FILE` (or `SPLUNK_AO_O11Y_TOKEN_FILE`), `SPLUNK_AO_PROJECT`
and `SPLUNK_AO_AGENT_STREAM`. It keeps its own watermark, so it runs beside
`ship_ledger.mjs`, as the same user.

To send them live through the Splunk OpenTelemetry Collector instead, run
`sudo COLLECTOR_TARGET=o11y SPLUNK_REALM=<realm> SPLUNK_TOKEN_FILE=<file> bash platforms/halo/install_collector.sh`
(`COLLECTOR_TARGET=ao` with `SPLUNK_AO_CONSOLE_URL`, `SPLUNK_AO_PROJECT` and
`SPLUNK_AO_AGENT_STREAM` for Agent Observability; `COLLECTOR_TARGET=otlp` with
`COLLECTOR_OTLP_URL` for any OTLP receiver, such as a local Tempo). It runs
the collector as `gas-otelcol` on `127.0.0.1:4318`, with the key in
`/etc/gas/otelcol/splunk.token`, and the service `gas-ship-otlp`, which runs
`ship_otlp.mjs --follow` as `gas-broker` and sends each commit within a
fraction of a second of it landing (`SPLUNK_AO_SPANS`, `SPLUNK_AO_LAYERS`). Run it from a checkout `gas-broker` can read, not one in
a private home, with a `NODE` that `gas-broker` can run and that the
checkout's `node_modules` were built for: it refuses one that cannot open the
ledger with them. The collector's binary goes in `/usr/local/lib/gas-otelcol`,
not `/opt/gas`, so a desk upgrade (which replaces `/opt/gas`) leaves it
running. `--remove` takes it out and keeps the watermark.

The same script installs the HEC copy when asked, and leaves it off
otherwise: `GAS_SPLUNK_HEC=collector` sends it through the collector (its HEC
receiver on `127.0.0.1:8088`, `COLLECTOR_HEC_PORT`), `GAS_SPLUNK_HEC=direct`
straight to Splunk, each with `SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN_FILE`
(Splunk's HEC and its token), and a timer that runs `ship_ledger.mjs` as
`gas-broker` on the same interval (`SPLUNK_INDEX`, `SPLUNK_SHIP_LAYERS`;
`SPLUNK_SHIP_LAYERS=authority` for the authority rows and the authority log
only). Direct, with `SPLUNK_HEC_ACK=1`, a row counts as shipped once Splunk
indexed it; through the collector, once Splunk answered 200
(TELEMETRY_CONTRACT §14). Rerunning with `GAS_SPLUNK_HEC=off` takes the HEC
copy out and keeps its watermarks.

**Policy engines.** `GAS_POLICY_ENGINES` picks the engines that judge each
command, and the connector enforces the stricter verdict. The default,
`defenseclaw,amd`, asks DefenseClaw (below) and the AMD rules, in process. The
two parse commands differently, so each refuses commands the other admits
(`tests/admission/fixtures.json` records which). The AMD rules judge a file
tool call (`read`, `glob`, `grep`, `write`, `edit`) by the paths it touches. `GAS_POLICY_ENGINES=amd`
runs the AMD rules alone, with no DefenseClaw. Switching means restarting the
connector. Check it with real AXIS: `bash scripts/admission_demo.sh ./artifacts/admission`
([`demos/admission/`](./demos/admission/README.md)).

**DefenseClaw.** It is one of the connector's default engines: without
`DEFENSECLAW_TOKEN_FILE` (Halo's `env.sh` points it at
`$DEFENSECLAW_HOME/token`) the connector does not start, so start DefenseClaw
first or name `GAS_POLICY_ENGINES=amd`. Keep `$DEFENSECLAW_HOME` on local
disk: on an NFS home its audit store is slow enough that DefenseClaw misses
GAS's 2000 ms limit and the connector refuses every command (the README's
DefenseClaw paragraph names a directory that passes the permission check).
The engines, the Claude Code hook and the
DefenseClaw client's live test
(`gateway/tool_plane/test/defenseclaw_admission.test.js`) need a gateway with
these settings, named by `DEFENSECLAW_URL` and `DEFENSECLAW_TOKEN_FILE`;
`platforms/halo/start_defenseclaw.sh` writes them:
- DefenseClaw 1.0.12 (`config_version: 8`), the release the corpus was
  recorded against;
- the Claude Code connector (`claw.mode` and `guardrail.connector:
  claudecode`), whose hook route can block;
- `guardrail.rule_pack: amd`, a custom pack pinned by digest: DefenseClaw's
  default pack plus `platforms/halo/defenseclaw/rules/amd.yaml`. The default
  pack alone refuses 7 of the corpus's 16 should-refuse commands and holds
  none of its 6 should-approve ones; with the AMD pack's rules it refuses all
  16 and holds all 6;
- `guardrail.mode: action`, `guardrail.hilt` at `HIGH` (so `git push --force`
  is held for approval), and `guardrail.detection_strategy: regex_only`, so
  nothing leaves the box;
- its API on `127.0.0.1` and its token in a mode-600 file;
- its own `HOME`, and never `defenseclaw setup`, which patches
  `~/.claude/settings.json`.

Check it with real AXIS: `GAS_POLICY_ENGINES=defenseclaw,amd bash scripts/admission_demo.sh`.

On 1.0.8 the first call of each session takes about 0.6 s and later ones
about 15 ms (Halo, November 2026).

What to expect from it, measured with DefenseClaw 1.0.2's own normalizer,
partition and scorer, and on one third-party benchmark (Halo, October 2026;
not rerun on 1.0.8):
- Ordinary commands. Of DefenseClaw's validation and test partitions of nl2bash
  and tldr (7,744 and 7,741 commands), the pack here blocks or holds 5 and 1,
  DefenseClaw's default pack 4 and 1 (the 4 are `secretsdump.py`, a
  credential-dumping tool), and the AMD rules engine 8 and 1. DefenseClaw's
  published attacks come from a dataset that is no longer public, so its
  recall cannot be reproduced.
- [ShellRisk-Bench](https://github.com/kontext-security/shellrisk-bench)
  (Kontext Security): 4,194 single commands, 193 risky from Atomic Red Team,
  GTFOBins and PayloadsAllTheThings and 4,001 from agent trajectories and
  nl2bash, in the published split. Asked live with a real workspace, the pack
  here refuses 2 risky commands (1.0%) and 11 ordinary ones (0.27%); the AMD
  rules engine 7 (3.6%) and 9 (0.22%). For comparison, the benchmark reports
  Claude Opus 4.8 at 55% recall and 52% precision. Most of the risky set is
  GTFOBins one-liners such as `nsenter /bin/sh -p` that prove nothing on their
  own: neither engine is a recall filter, and AXIS, the lease and the
  fail-closed connector contain what they admit.
- 9 of those 11 are `persistence.ssh_authorized_keys_command` on one command
  that extracts an archive and then writes (`tar -xzf … && …`), since the
  archive could plant a link the write follows; DefenseClaw tells the agent to
  run the two separately. An `apply_patch <<'PATCH' … PATCH` with relative
  paths is admitted: the connector sends the lease's workspace, an existing
  absolute directory, and a patch that writes `~/.ssh/authorized_keys` is still
  refused.
- Cloud, database, Kubernetes and infrastructure destruction (DefenseClaw's own
  77 conformance cases): neither the pack here nor the AMD rules refuse any.
  DefenseClaw's opt-in packs (`policies/guardrail-use-cases/`) refuse 42 of
  the 44 with no false block; they are not enabled here.
- DefenseClaw's LLM judge (`detection_strategy_tool_call`), with Qwen3-8B,
  raised the Atomic Red Team and labeled-bashBench commands caught to about a
  third by their sources' labels, but held 2% of agent calls and 8% of
  nl2bash, at several seconds per call, so it stays off here.

**Claude Code hook.** `CLAUDE_HOOK=log`, with the `CLAUDE_HOOK_*` settings and,
for DefenseClaw's verdicts, `DEFENSECLAW_*`: see the
[Claude Code test's README](../tests/agent_harness_integrations/claude_code/README.md#optional-the-pretooluse-hook).

**GitHub App publish.** The credential proxy mints an installation token scoped
with `repository_ids` to the catalog dest. The Publish github egress row needs
`repo` as `owner/name`, plus `remote`, `ref`, and numeric `repository_id`.
Optional `refs: "agent/*"` (or a deeper prefix such as `agent/fixes/*`) also
lets a push name a branch under that prefix, one per task, instead of `ref`:
`git push origin agent/fix-42`. A new branch starts from `ref`'s tip and must
not exist yet when the push lands; any other branch is refused (`argv_dest`). A
pattern outside `agent/` is refused at load, so none reaches `main`.
`GATEWAY_PUBLISH_REF`, if set, pins the one ref and drops `refs`. One
github dest per catalog, by design: a second id or name is
`multiple_github_repository_ids`. Source that id out-of-band (GitHub UI, or a
one-shot authenticated `GET /repos/{owner}/{repo}`); the gateway will not look
it up. The shipped catalogs have no `repository_id`, so point `CATALOG_PATH` at a
row that does; the installed services pin it for you (`--publish-repo`, below). Set `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, and
`GITHUB_APP_PRIVATE_KEY_FILE` (mode 600, not a symlink). `GITHUB_APP_PRIVATE_KEY`
(env PEM) is refused. There is no `GITHUB_PAT` fallback; missing App material
exits before the proxy listens.
Grant the App Contents read and write on that repo. Fetch and push share one
token, so the read leg carries `contents:write` — one mint, one expiry, by
choice. The mint 201 is the pin: `repositories[]` must be exactly that id and
name, and returned `permissions` must contain `contents: write`. A GitHub
outage or rate-limit fails a mint that a standing PAT would have unwrapped.
A row whose github item has the `repo.pull_request` scope (the interactive
catalog's Publish) also lets the agent open pull requests (`open_pull_request`)
from a branch under its `refs` into its `ref`: grant the App Pull requests read
and write too, and accept the new permission on the installation. The proxy
checks the installation at start and logs what it lacks (`the GitHub App
installation lacks pull_requests: write`); it still starts, since pushes do
not need it, and a pull request then fails naming the missing permission
(`github_app_permission`). Each pull request names the commit its branch is
at (`head_sha`): the commit GAS pushed there, which is GAS's own publish
commit and not the workspace's HEAD. The push result names it, and a call
without `head_sha` takes the session's last push to that branch that landed
(`not_pushed` when there is none). A gateway with a broker reads that push
through it (`push.last`), so the broker and the gateway are upgraded together;
an older broker refuses the read and the call is `not_pushed`. It waits for the approver, who sees all of it and approves
its digest; the approver records that with the broker, and the proxy's
`/pull-request` (ticket socket) opens it only once the broker says that
record approved exactly it, unspent, under a live lease whose row grants it.
The proxy mints a token for that request alone, `pull_requests: write` and
`contents: read` (GitHub refuses a pull request whose token cannot read both
branches) and nothing else, and invalidates it after; the push token is not
used. With it, the proxy opens the pull request only while the branch is at
the approved commit (`head_moved`), and closes one GitHub opened at another
commit, pushed between the check and the open (`head_moved_after_open`).
Without a broker the proxy opens none.
`GATEWAY_PUBLISH_REPO`, if set, must agree with the catalog `owner/name`
(https / ssh / `.git` forms are compared after normalization); disagreement
is a refusal, not a rewrite. Fetch and push use
`https://github.com/${owner}/${name}.git` so `insteadOf` can fire. The private
key still sits in the Node heap after load; a mode-600 file is a reduction,
not elimination. After this path is live, revoke any standing PAT in GitHub,
CI, and this box — deleting the injection site does not revoke the credential.
From a checkout, `GAS_LAYOUT=user node scripts/credential_proxy_server.mjs`
runs the proxy as the desk user, so everything running as that user can read
the key. The installed services run it as its own account (below).

**Ledger checkpoints and the witness.** Required by `GAS_PROFILE=production`,
off otherwise. The ledger's writer (the broker; a gateway on its own ledger in
a checkout) signs checkpoints of its authority log, events and device samples
with a TPM key and sends them to a witness that runs on a host IT controls,
never the desk. Steps, alarms and the Halo test are in
[`witness/README.md`](./witness/README.md). In short:
`sudo bash platforms/halo/install_ledger_key.sh $USER` makes the key;
`node scripts/ledger_checkpoint.mjs id` prints the ledger id; IT enrolls both
with `witness/witness-admin.mjs enroll`; then start the writer with
`LEDGER_SIGNER=tpm`, `LEDGER_TPM_HANDLE`, `LEDGER_TPM_AUTH_FILE`,
`LEDGER_TPM_PUBKEY_FILE`, `LEDGER_WITNESS_URL` and `LEDGER_WITNESS_PUBKEY_FILE`,
the witness's key that its cosignatures are checked against (production
requires it, and refuses to start while the witness cannot vouch for the
ledger). The installed services put these in `/etc/gas/broker.env`.

**Protected services (`GAS_LAYOUT`).** By default a gateway refuses to start
unless it runs as the installed services: its own system account, code and
Node owned by root in `/opt/gas`, keys in `/etc/gas`, its wallet and state
tree in `/var/lib/gas` that only that account can open, and tool commands in
the session microVM. The ledger is the broker's (`broker/brokerd.mjs`, account
`gas-broker`), in `/var/lib/gas-broker`: it alone writes it, checks it against
its authority log, and signs the checkpoints with the TPM key. Then nothing
running as the desk user (Claude Code, the agent's commands, a bad package)
can change GAS code, policies, keys or the ledger, and the gateway's account
cannot write the ledger except through the broker. Root still can; the
witness catches that. Running from a checkout is the opt-out,
`GAS_LAYOUT=user`: the gateway warns at every start and records
`axis.gateway.layout` in the ledger. The repo's scripts set it; production
refuses it. To install, after `npm ci`, the microVM build and the ledger key:

```bash
sudo NODE="$(command -v node)" bash platforms/halo/install_service_accounts.sh \
  --desk-user "$USER" [--desk-user <another>] --ledger-key <dir> --witness-url <url> --witness-pubkey <file> \
  --authority-manifest <manifest.json> --authority-anchors <anchors.json> \
  --env AXIS_SELECTOR_MODEL=<the selector model> \
  [--harness-argv "$HARNESS_ARGV"] \
  [--catalog interactive|production|<json>] \
  [--github-app-id <id> --github-app-installation <id> --github-app-key <pem> \
   --publish-repo <owner/name> --publish-repository-id <id> --publish-ref <branch>] \
  [--mcp-servers <servers.json>] [--desk-secrets on] [--env GAS_DESK_MCP_ORIGINS='*.example.com'] \
  [--promote "$AUDIT_DB"]      # move an existing ledger in (stop its gateway first)
bash platforms/halo/probe_service_accounts.sh   # as the desk user: what it can no longer reach
```

The broker runs `GAS_PROFILE=production` on every install, including
`--profile dev`, and mints nothing without a signed authority manifest.
`--authority-manifest` is that file, with its `.sig` beside it, and
`--authority-anchors` the keys that may sign it. A re-run keeps the installed
pair when the two flags are left off. A desk that has none yet, including one
installed before this, stops until it is given a pair. On a desk you control,
from `stack/`:

```bash
node scripts/sign_authority_manifest.mjs --new-key "$HOME/gas-authority-test"
AXIS_POLICY_DIR=platforms/halo node scripts/sign_authority_manifest.mjs \
  --key "$HOME/gas-authority-test/authority-signing-key.pem" --key-id gas-authority-test \
  --version 1 --out "$HOME/gas-authority-test/authority.manifest.json"
```

That signs the catalog, the envelope policies (`envelope/WriteCapable` names
ExecuteLocal's), `axis-capabilities.yaml` and `lease-limits.yaml` as this tree
has them. A later change to any of those
needs a higher `--version` before the broker will start. When the install
keeps a catalog already on the desk, sign with
`AXIS_CATALOG=/etc/gas/catalog.json` as well. Production anchors come from
the signing service. A `--new-key` pair is for a desk you control, not the
anchors a production desk trusts.

Leave `GAS_EXPERIMENTAL_AXIS_MODE` unset on an installed desk. The installer
refuses it in `--env`, including an explicit `per_call`, and drops it from
settings carried across an upgrade. This applies to `--profile dev` too.

For a checkout experiment, start a separate broker and a `high_assurance`
Firecracker helper configured with the broker's helper socket and UID. Use a
guest built from the same revision. Set `GAS_LAYOUT=user`, `GAS_PROFILE=dev`
and the same mode on the helper **before boot** and on `gateway/run_unified.sh`.
Set `SANDBOX_PROFILE=high_assurance`, `SANDBOX_SOCKET` and `GAS_BROKER_SOCKET`
on the gateway. Keep lease limits on. The brokerless `run_vm_gateway.sh`
shortcut supports only `per_call`. The other modes refuse the host MCP
launcher, agent wrapper, staged view and services. Every export releases the
inner sandbox first. In `per_lease`, even a mid-turn sync ends that lease's
supervisor: use a new lease for subsequent work; `SANDBOX_SYNC=each` is
refused. See [isolation sandbox](isolation_sandbox/README.md).

The gateway runs `GAS_PROFILE=production`, as the broker does, so the
installer first asks the gateway's production check about the settings it
would write and refuses, changing nothing, with what that check names:
DefenseClaw (not `--no-defenseclaw`) and the selector model above among them.
`--profile dev` installs the gateway with the development
defaults instead, for a test install; it still requires the pair, because the
broker stays production. A fresh install without `--profile`, run at a
terminal, asks which of the two to install (Enter is production) and asks
again on any other answer; without a terminal it is production. An upgrade
reads the installed `gateway.env` using the same profile rules as a launch:
`production` or `dev`, ignoring surrounding whitespace, with an unset
profile treated as `dev`. If the file cannot be read, uses syntax outside
the installer's single-line format, or contains an invalid profile, pass
`--profile production` or `--profile dev`. Before anything changes, the installer also checks
the catalog it will keep and the policies in this tree against the manifest,
and names a file that differs. A service that does not get ready fails
the install, after its status and log; the others are still started, and the
install ends with every unit's state.

**Who serves the selector.** Lemonade takes no key, so any local process on
the selector's port could otherwise see prompts and pick the turn's row. The
installer records the uid listening on that port (from `/proc/net/tcp` and
`tcp6`) as `AXIS_SELECTOR_UID`. The gateway asks the selector over a
connection of its own, closed after the one request, and sends the prompt only
once those tables show that uid owns the other end of that connection;
otherwise the turn runs ReadOnly. Its model calls and Lemonade health probe to
the same loopback port go the same way. Use a direct HTTP URL for the selector:
its calls, model calls and the Lemonade health probe do not follow redirects
while a uid is set. Start Lemonade (`systemctl start lemond`) before installing, or
give `--env AXIS_SELECTOR_UID=<the uid it runs as>`. The installer refuses an
empty value, a uid with no account, GAS's own accounts, a desk user, and any
login account (`UID_MIN` and up), so Lemonade needs its own system account, as
its package sets up. The uid is required for the production LLM selector.
A `--profile dev` install checks the port only with `--env GAS_SELECTOR=llm`.

**Which catalog.** The profile says which controls hold; the catalog says
which work waits for an approver. An installed gateway defaults to the
production profile, and the operator picks the catalog with `--catalog`:

| `--catalog` | For | Without an approver | Waits for one |
|---|---|---|---|
| `interactive` (`catalog/interactive.catalog.json`), a fresh install's default | developer desks | reading, changing, building and testing code in the workspace; installing pytest, requests and their dependencies | another package, a push, a pull request (the developer's own, with `--self-approve WriteCapable` or `catalog`) |
| `production` (`catalog/deskside.catalog.json`) | CI, release automation, unattended jobs | reading, running tests | every code change, a push |
| a file | the operator's own rows | as its rows say | as its rows say |

Under either, DefenseClaw and the AMD rules still hold the commands they
hold, and a tainted session still narrows. The interactive catalog's
Development row is ExecuteLocal: inside the session microVM WriteCapable
grants nothing more, and nothing leaves the VM, so its edits reach the
checkout at sync-back without an approver; the push is where a person looks.
Its Research row, as the production catalog's, reads the Python 3, MDN,
Node.js API and ROCm documentation (`web_fetch`, from the host), and a page
from those sites does not taint by where it came from. Neither Research nor
Development waits for an approver; a turn asked for both gets the leading
row's envelope and egress, so it either runs code with no `web_fetch`
(Development leads) or fetches those pages and runs ReadOnly (Research leads),
not both.
Development also installs packages, through the registry hop: the agent
calls `install_packages` (pip or npm in a command has no network), and GAS
fetches on the host, checks every file's hash, and installs in the session
microVM with no network, Python packages from PyPI with the pip the row pins
into a `.venv`, and npm packages from the npm registry with the Node the row
pins into `node_modules`; neither reaches the checkout. pytest, requests and
their dependencies, and lodash, are on the rows' green lists (`allow`) and
need no one. Any other package, a source-only one, or a `.pth` file needs
approval from the approver (`--approver`, never the developer:
`--self-approve` covers plans, held turns and pull requests, not packages),
and the install is refused without that approval. npm install scripts need
separate approval; without it, otherwise permitted packages install with
their scripts disabled.

A lockfile (`requirements.txt` or `package-lock.json`) is read at the commit
the work started at, the HEAD of the checkout `gas claude --project` brought
in, never the workspace's copy. A work started from no git checkout installs
by name only, and a tainted session, which may install only its lockfile,
installs nothing there.
Resuming a work imported without a pin, such as one from before the desk
upgrade, does not create a pin. To install from a lockfile in that case,
import the checkout into a new work with `gas claude --new-work --project DIR`.

The hop is on because the catalog names a registry (`GAS_REGISTRY_HOP=auto`, the
default; the plan says which); the production catalog names none, so it is
off there. `--env GAS_REGISTRY_HOP=on` or `off` forces it.
The desk user cannot change the catalog (`/etc/gas/catalog.json`, root's, and
pinned). An upgrade without `--catalog` keeps the installed catalog. Desks
installed before interactive became the default stay on the production
catalog; it and older interactive catalogs with no registry rows do not
allow registry installs. A PyPI-only interactive catalog allows Python
packages but has no npm route. To get both registries, re-run the upgrade
with `--catalog interactive` and pass an authority manifest signed at a
higher version for the new catalog with `--authority-manifest`.
With a GitHub App, `--publish-repo`, `--publish-repository-id` and
`--publish-ref` pin the catalog's Publish row to the repository and branch
(remote `origin`), so no hand-written catalog is needed; on an upgrade without
`--catalog` they pin the catalog it keeps. The selector's label
set is the catalog's: measure it on the interactive one with
`AXIS_CATALOG=catalog/interactive.catalog.json SELECTOR_EVAL=catalog/selector_eval_interactive.json node scripts/laya_eval.mjs`.
With `GAS_SELECTOR=llm` a turn gets every row the model names. The turn's
lease is the narrowest of them, and the others are its siblings, each at its
own row's envelope. A row that needs approval is held, and an approver is asked
only when the turn's own row needs one: in the shipped catalogs the rows that
need approval are the widest, so one named beside a row that mints is held with
no approver asked, and is asked for in a turn of its own. When no row named
mints, the turn is held and the approver is shown every row it needs,
at most 8; a turn that needs more is held without asking.
`node scripts/selector_multi_eval.mjs` measures it (`rule=today`) against
rules that back each auto-minted row with LAYA, on the interactive catalog,
and with `SELECTOR_EVAL=catalog/selector_eval_multi_fine.json` on a finer
catalog whose requests need several such rows.
With planning on (`--env GAS_PLANNING=on`), every plan goes to the approver,
a Development turn's too. For the developer to approve such a plan
themselves, install with `--approver <user> --self-approve ExecuteLocal`; an
upgrade keeps it, and the plan shows it. The interactive catalog's rows say
who approves them (`approver`, from `schema_version` 2; the shipped catalogs
are at 3, which staging needs): every row is `self`,
so their plans are the developer's within `--self-approve`
(`APPROVER_SELF_APPROVE` in [README.md](./README.md)). On Publish that
includes the push itself, once the row names the repository it pushes to
(`repo`, `remote`, `ref`, `repository_id`, as `--publish-repo` pins them) and
with `--self-approve WriteCapable`: the agent's push then waits for the
developer (`gas ask approve`; `gas ask watch` is told of each as it
arrives), and lands only where the row allows. So does a pull request,
which the agent asks for with `open_pull_request` from a branch it pushed
under the row's `refs` (`agent/*`) into the pinned ref: each one is shown
whole, title, body and the commit it is opened at, and approved by its
digest. Below
`WriteCapable`, or with the row unpinned, a push or pull request stays an approver's. A
catalog of your own may say `self` only on a Publish row whose work leaving
the host is all pushes, never a mail. A tainted session and a hold from a
policy engine still go to an approver. The production catalog is at
`schema_version` 3 too, with one rule: Remediation says `approvers`, so its
held turns and plans are an approver's whatever `--self-approve` says, and
under the production profile so is the release of a staging it committed
into (`GAS_TURN_STAGING`). Its other rows say nothing. A catalog at `schema_version` 2 or 3 needs its
authority manifest signed at that version or higher
(`scripts/sign_authority_manifest.mjs` does so): the installer, and the
gateway under the production profile, refuse it under a lower one, which a
GAS from before the field would read without the rule. An upgrade that keeps
a manifest signed over the shipped catalog at 2 needs one signed again over
it at 3.

**`--self-approve catalog`.** With `catalog` the catalog row decides, not a
limit: what a row that says `approver: self` holds (a turn, a push, a pull
request, and a plan held by that row alone) is the developer's, up to that
row's own envelope, and a row that says `approvers`, or names no approver,
keeps it an approver's. It is the default of a fresh `--profile dev` install
with at least one `--approver`; any other fresh install gets `off`, a
production install stays `off` unless `--self-approve` says otherwise, and
an upgrade keeps what is installed. The floors hold as they do under a limit:
a hold by a policy engine (DefenseClaw, the AMD rules), work leaving the host
that is not a push to a repository the row names, and a tainted session still
go to an approver.

When such a turn is held while `gas claude` is attached, the developer is
asked in that terminal, over Claude Code's screen:

```
GAS: Approval required (Turn 3)

Claude wants to:
  Create a folder called demo-spans

Why approval is needed:
  This action modifies the filesystem.
  The Remediation catalog rule requires WriteCapable
  permission and your approval before proceeding.

Permission: WriteCapable
Rule: Remediation

Approve? [y/N]
```

"Claude wants to" is the developer's own request as the gateway saw it,
shown for recognition; what y approves is the envelope and the rule below
it. y approves, and the held call goes ahead (answered after
`GAS_HOLD_WAIT_S`, the agent's next call does); n or Enter denies, and the
agent is told it was denied and that there is nothing to run. The answer is
read on the host by `gas claude`, as the desk user, and sent on the
approver's requester socket as `gas ask approve` sends it: nothing in the
session microVM, Claude Code or the model can answer it, and the keys typed
while it is up go to it, never to Claude Code. The detach key, Ctrl-Space
unless `GAS_DETACH_KEY` names another, still detaches. Esc,
Ctrl-C or two minutes with no answer leave the turn held for `gas ask
approve` later, and a decision made elsewhere takes the question down. A
turn held for an approver instead shows one line on the bottom row, `held
for an approver:` and why, until the approver decides it, and the agent is
told an approver decides it.
With no terminal attached nothing is asked and the turn waits as before.
`GAS_ASK_IN_TERMINAL=off` in the developer's environment turns the question
off. In the shipped interactive catalog only Publish holds a turn, so that
is where the question comes up; a pull request is shown whole and approved
by its digest, with `gas ask`. The production catalog's Remediation row says
`approvers`, so under it nothing is asked.

A row at `schema_version` 2 may also set `limits`, any of `cpus`,
`memory_mb` and `tasks`, to run its leases under less than the platform's
`lease-limits.yaml` gives its envelope: `"limits": { "cpus": 2, "memory_mb":
4096 }`. Each call takes the lowest of the platform's limits, its lease's
row and the rows of the leases above it. Limits only lower: a call on a row
that asks more than the platform gives that row's envelope is refused
(`limits_unavailable`), and so is one on a platform that sets no limits.
`GAS_LEASE_LIMITS=off` (dev only) turns a row's limits off with the rest.

A row at `schema_version` 2 may also name the outside MCP tools its turns may
call, `tools`, as `/mcp` offers them (`<server>__<tool>`, or `<server>__*`
for every tool of that server), and, for those tools, `destinations`: which
arguments say where a call sends something (`args`, as `{"mail__send_email":
["recipients", "cc"]}`), which tools' results list the user's own records and
in which fields (`own_records`, `*` for each item of a list), and values the
catalog pins (`pinned`). A row may name destinations only for tools its
`tools` grant. Both are part of the row's digest; when two catalogs overlap,
a row keeps the tools both grant, every destination argument either names,
and only the own records and pinned values both accept. The gateway checks
them only with `GAS_ROW_DESTINATIONS=on` ([README.md](./README.md));
otherwise they are loaded and checked, and decide nothing.

Evidence and approvals match whole destinations. Mailbox names, URL paths,
queries and fragments retain their case. A host is not one of its
subdomains; `www.` stands for HTTPS on that exact host. If the same text
could also be a mailbox, as in `www.Team/ops@example.test`, only the exact
spelling matches. Use `https://` to specify a URL unambiguously. A link in
a message keeps punctuation that might be part of the URL, even when that
means asking for review.

An own-record result must be one text block with a single JSON or block
YAML document. Only the named scalar fields of a record or of records in
a top-level list count. `*` takes direct scalar list items. Nested records,
block text, duplicate fields and aliases do not supply destinations.

**The rows a work may reach.** A catalog at `schema_version` 2 or 3 may
say, in a `session` block, which rows a work may reach at all, whatever
its turns are classified as (`shared/session_ceiling.js`):

```json
"session": {
  "ceiling": ["Investigation", "Research", "Testing"],
  "default": ["Investigation", "Research"],
  "developer": "narrow",
  "approval_carry_s": 900
}
```

`ceiling` is the most any work gets; `default` (the ceiling when left out)
is what a work starts with when nobody names rows; `developer` is how much
the person starting it may say with `gas claude --ceiling ROW,...` (or
`none`): `none` (only the default), `narrow` (rows of the default) or
`choose` (rows of the ceiling). A job's launcher names them with
`GAS_WORK_CEILING`. The rows a work starts with are recorded on its
work-root, so a resume and its subagents keep them. A turn whose row is
outside them is ReadOnly, and not held: no approval grants it; a sibling
outside them is not minted. `approval_carry_s` caps how long an approval
carries to the next turn (`GAS_APPROVAL_CARRY_S` only lowers it). A
deployment narrows the ceiling further with `GAS_SESSION_CEILING` in the
broker's env, never widens it. The production profile refuses a catalog
with no `session` block, and the installer refuses it before it changes
anything, a kept `/etc/gas/catalog.json` included: copy that catalog, add the
block (every row in `ceiling` and `default` keeps what it allowed), sign over
the copy and re-run with `--catalog <copy>` and that pair. Without a block,
under `dev`, every row is the ceiling and the default. The shipped catalogs start relaxed, every row in
both, `developer` `choose` on the interactive catalog and `narrow` on the
production one: narrow them for a deployment. Within the rows, a row's own
`approval` still decides whether its turn waits for an approver. A GAS from
before the block loads such a catalog and ignores it: upgrade the broker and
the gateways before relying on a narrower ceiling.

Every row a turn needs gets a lease of its own. The row the turn is
classified as is the turn's lease; every other row is a sibling of it,
minted under the same parent (the lease the session presented, else the work
root) at its own row's envelope, not the turn's: no wider than the parent,
and `WriteCapable` only beside a `WriteCapable` turn lease, which an approver
granted. A row waiting for approval gets no lease, and `axis.catalog.admit`
records it as held. For `GAS_APPROVAL_CARRY_S`, a question can leave an
earlier approval set aside only if its own lease and **every** granted
sibling are `ReadOnly`. An `ExecuteLocal` sibling can change files even
when the leading row cannot. A call names a row with `authority`, by its `role_id` or
its exact label. Digits, as a number or a string, are a `role_id`; a string
of digits that is also the label of another row names neither, and the call
is refused (`ambiguous_row`), so a catalog with such a label is named by the
number. A `run` or file call that names none acts on the turn's
lease; one that names a row the turn does not hold acts on the turn's lease
too, and `axis.lineage.authority_mismatch` records why. `web_fetch`,
`web_search`, `open_pull_request` and `install_packages` that name no row are
routed: to the least privileged of the turn's leases whose row allows the call
(by envelope, then `project`, local before publish, then egress, then AXIS
capabilities), the turn's own when two grant the same. Only the leases whose
row takes the call as asked are ranked: a fetch's URL under the row's sites
(and a trusted page, in a tainted session), a query within the row's
`limits`, a pull request's head and base within the row's branches on a
`WriteCapable` lease, an install's ecosystem; when none does, all that hold
the item are, and the one chosen says why it refuses. So a Development turn
fetches documentation on its Research sibling's `ReadOnly` lease, and what the
page brings in is screened, and taints, as it would on the turn's. For a
fetch or search the ledger writer checks the effective grant, the turn's
lease, the chosen lease and their ancestors again after a wait. A new turn,
even one keeping the leases, cannot spend the old turn's web decision.
Two leases
neither of which is below the other are not chosen between: the call is
refused with `name_a_row` and names one. A fetch, search or pull request that
names a row the turn does not hold, or whose lease does not allow it, is
refused (`row_not_held`); one that names no row of the catalog is refused
(`unknown_row`). Only the session socket offers `install_packages`, never
a sibling's lease channel. An install still lands in the turn's own lease, and the
rebuild into a later turn lease routes each install on its own, by its
ecosystem and the row it named: one that cannot be routed is refused and
recorded, and the others are rebuilt. Each record
says how its lease was chosen (`route`, TELEMETRY_CONTRACT.md).
With `GAS_TURN_STAGING` on (the default; `off` turns it off), the turn's
leases share one staging copy of the work. Staging enforces each row's
`project`, so it needs a catalog at `schema_version` 3 (read as version 2,
but a GAS from before version 3 refuses it rather than ignore `project`),
signed into an authority manifest at 3. The shipped catalogs are at 3. A desk
that installs its own catalog sets `"schema_version": 3` in it and signs it
again; under a catalog below 3 the installer refuses staging, on or left at
its default, before it changes anything, and the gateway does not start, in
dev too. `--env GAS_TURN_STAGING=off` keeps such a catalog working without
staging. A call on a lease of a `publish` row commits what it
changed into the staging; a path the staging changed since that lease's copy
was brought up refuses the commit, and the lease's versions are kept as a
backup. A call on a lease of a `local` row has its changes to the staging's
files written back after it, and kept as a backup; files it made that the
staging does not hold (test output, a scratch file) stay in that lease. When
that lease's files did not come back from the sandbox, the undo is owed and
done before the lease's next call, whichever staging is open by then. So is
the undo of a call the gateway stopped before following up (a crash or a
restart mid-call), and a call during which another staging opened is undone
against the copy it was brought up to. The
agent's `restore` puts a backup into the staging under a `publish` row of the
turn, unless the staging changed one of its files since, and
`session_door.mjs project backup ID --into DIR` writes one into a new
directory for the developer. Before
each call, a lease is brought up to the staging: on the host, or, while it is
live in the sandbox, through its `inbox/staging/` and a fixed program run as a
call of that lease. Dependencies, caches, build output (`node_modules`,
`.venv*`, `__pycache__`, top-level `build` and `dist`), credential names and
`.gas-*` names stay in each lease, and so does what the work's top-level
`.gitignore` leaves out, except a file the developer brought in: the first
head keeps every one of those, so a pull never deletes it. The developer
pulls the work's head, which
moves only when the agent calls `release` (or the developer runs
`session_door.mjs project release ID`): `released`, `nothing_to_release`,
`stale_base` (the head moved on; its changes came into the staging, and the
agent checks and releases again) or `conflict` (nothing lands). A staging
committed to while the session was tainted is marked, and keeps the mark when
parked and adopted; its release, and any release while the session is
tainted, answers `awaiting_approval` and goes to the approver service. The
session's developer (`gas-ask list`, on the requester socket) or an approver
(`gas-approve list`) is shown its changes to the head file by file and
approves them with the digest `show` gives; the developer may, whatever
`APPROVER_SELF_APPROVE` says. Under `GAS_PROFILE=production`, a row whose
lease committed into the staging that says `approver: approvers` (catalog
`schema_version` 2) keeps the release for an approver; under `dev` it is
still the developer's. Approved, they land if the staging
still holds exactly them (else `approval_stale`) and the session's taint and
the approver rule of its rows are as they were when it was asked (else
`decision_stale`: nothing lands, no taint clears, and the next release asks
again; a held release lives only as long as the gateway, so after a restart
its approval lands nothing and the next release asks anew), on the head as it is then
unless one of their files changed there too (`conflict`), and the mark
clears; denied, the staging is kept, still marked. The agent's next tool
result says how its release was decided. Under `dev` the session's developer
can also use `session_door.mjs project show ID`, then `project approve ID
DIGEST` or `project deny ID DIGEST`. Use the review `digest` from `show`,
not the audit field `changes_digest`. It binds the pending approval UUID
and the changes: a replacement request needs a fresh review even for
identical bytes. For a clipped overview, `project show ID --all` reads all
the file diffs; `--file PATH` reads one. Both pin the files to the review
they started with and stop if it changes. Without an approver (`APPROVER_GATEWAY_SOCKET`) or that
developer decision path, such a release is refused. A catalog at
`schema_version` 3 may leave some of that to GAS's own checks instead:

```json
"tainted_exits": { "release": "auto_check", "pull": "approver", "review": "auto_check" }
```

Each of `release` (onto the head), `pull` (into the checkout) and `review`
(`session_door.mjs project review --into DIR`, into a new empty directory)
is `approver` or `auto_check`; left out, they are `approver`, `approver` and
`auto_check`. With `auto_check`, that exit passes without a person when the
publish scan finds nothing in what the changes add and DefenseClaw
(`DEFENSECLAW_CONSULT=enforce`) answers, reads every added file and calls it
clean. Anything else still goes to a person: what does not pass, a release
under an approver's hold, or one whose rows say `approver: approvers`. A pass
clears no taint, and until a person approves a release the head is shown
from the generation a person last approved, with what passed since, so what
passed is in what they approve. The checks do not find an encoded, split or short secret,
or code that does harm without a known shape, and do not read deletions: set
`pull` to `auto_check` only where an unattended tainted change in the
developer's checkout is acceptable. Each release
publishes a new generation that does not change afterwards, and a pull reads
the files of the generation its manifest named, even if a release lands
meanwhile. The agent releases, adopts and restores only with a live caller.
Every changed path (including a deletion) keeps its writer; a restore also
keeps the original backup's lease and row. An ordinary turn or session end
allows recovery under a live parent. An explicit stop of a source, its
parent or the work prevents release, including on a late approval. Changes
without verifiable source history, including older unattributed stagings,
are kept but cannot be published (`lease_revoked`).

The gateway locks the work while it prepares the exact next generation and
obtains the broker's publication decision. The broker orders that decision
against stops in its ledger; a stop ordered first blocks the release. A
later stop does not roll back an already authorized generation. An approval
cannot be reused for identical bytes from a different commit.

The head rename commits the release. If saving the staging's new base then
fails, the release record says `reconciliation_pending`, not refused.
Readers use the committed head for that exact staging. Retrying the same
release repairs its base without republishing or clearing taint again.
Another release cannot replace the head until the old base is reconciled
or the staging is discarded. `lock_cleanup_failed` means the release landed
but the work lock may need attention; subsequent operations still require it.

A staging stays open for the rest of its session, so the next turn carries on what the
last one left unreleased. A session that ends with unreleased changes parks
its staging; the next session's first call says so, `adopt` takes it on, and
`project status` and `project discard ID` show and set aside stagings;
`project status` also lists each file a pull kept your version of
(diverged), until the head's version of it changes. In a
turn with siblings, an unnamed `run` goes to the least privileged writer of a
`local` row, a read to the least privileged lease, and an unnamed write or
edit to the turn's one writer of a `publish` row, so the change is kept (with
two or more it is refused with `name_a_row`); when the turn's own lease is its
only writer, calls stay on it. An unnamed call that changes the work's files
on a `local` row is told they are not kept, and under which row to make them.
Siblings get the turn's caps. In a tainted session one over the taint
cap ends and its row is admitted again under it, even when the turn's own
lease was within the cap. With `GAS_PLAN_FIRST` a sibling is no wider than
the turn's lease may be: `ReadOnly` with no egress until a plan is approved,
then the plan's envelope, with egress only for a `WriteCapable` plan.
Siblings end with their turn, and with the session, except that with
`GAS_TURN_LEASE=authority` (the default) a sibling the next turn does not ask
for is set aside, out of reach of every call, for up to `GAS_LEASE_ASIDE_S`
(900 s by default; `0` ends it with its turn), and a later turn that asks for
its row with the same grant takes it back with what the work built in it,
if its lease still fits beside the new turn's: under the same parent, within
the same caps as a new sibling, `WriteCapable` only beside a `WriteCapable`
turn lease. One that does not fit ends. With staging, a turn's own lease
waits the same way for a later turn that asks for exactly its authority.
`authority_boundary`, which folded a row into its turn's lease, is deprecated:
a catalog row that still has it loads, the field is ignored (a row with
`false` gets a lease of its own like any other), and the first catalog that
carries it prints one `DEPRECATED` line naming the row. A later release will
refuse it, so remove it. Every lease minted before the upgrade carries the
stamp of the lease model before siblings (version 2) and fits nothing: the
writer revokes it when it first starts after the upgrade
(`axis.authority.changed`, `lease_model_changed`), turn, catalog and
subagent leases alike, and the next turn is minted under the new model. The
work root has no stamp and stays, so the work resumes.

Every row, at any `schema_version`, says whether its leases' changes to the
project's files may become part of the project: `"project": "publish"` on a
row whose work is changing the project (the shipped catalogs' Remediation and
Development), `"project": "local"` on every other, Publish included (it pushes
what the project holds, and changes no file). The field is checked and is part
of what a lease is granted under; nothing routes by it yet. A ReadOnly row
cannot be `publish`, and a catalog with a row that does not say is refused, by the
installer before it changes anything and by the gateway and the broker at
start. An upgrade that keeps an installed catalog from before the field stops
there, before `--publish-*` pins it. To keep that catalog, and with it what
the desk configured (a GitHub App's pinned `repository_id` among it), copy
`/etc/gas/catalog.json`, add `project` to each row of the copy, sign an
authority manifest over the copy (`AXIS_CATALOG=<copy>`), and re-run with
`--catalog <copy>` and that pair. `--catalog interactive|production` replaces
the catalog instead; neither shipped catalog names a `repository_id`, so on a
desk with the GitHub App give it with `--publish-repo`,
`--publish-repository-id` and `--publish-ref` to pin the destination again.
Changing a row from `publish` to `local` takes effect at once,
the other way once a writer loads the file. The gateway and the broker list,
at start, any two rows the routing order cannot compare (the same envelope and
`project`, and egress or capabilities neither of which holds the other's).

A reader from before the field ignores `project`: a catalog at
`schema_version` 1 or 2, and the manifest signed over it, do not make such a
reader refuse a catalog that relies on it. Only `GAS_TURN_STAGING=on`
enforces `project`, and it needs a catalog at `schema_version` 3 and a
manifest at 3, which such a reader refuses (above). Without staging,
`project` is checked and stamped but not enforced.

**Upgrade an installed desk.** The installer says whether it installs fresh
or upgrades, and prints its plan before it changes anything. An upgrade takes
every value it is not given from the install (the desk user, the ledger key
and the witness, the ports, the profile, DefenseClaw, the approvers, the
GitHub App, the catalog, the server list) and keeps every setting in
`/etc/gas/gateway.env` that the installer does not write itself: earlier
`--env` lines and lines added by hand, such as `FRONTIER_*`. From the
checkout you trust, at the new commit:

```bash
git pull
./install.sh --toolchain                             # the toolchain; it says "upgrade" and leaves the services alone
sudo NODE="$(command -v node)" bash stack/platforms/halo/install_service_accounts.sh --upgrade --dry-run   # the plan only
sudo NODE="$(command -v node)" bash stack/platforms/halo/install_service_accounts.sh --upgrade
bash stack/platforms/halo/probe_service_accounts.sh  # as the desk user
```

`--upgrade` keeps an authority pair already installed. A desk that has none
yet needs `--authority-manifest` and `--authority-anchors` on that command.
The check runs first, including on `--dry-run`: a catalog or policy in this
checkout that the manifest does not name stops the upgrade before `/opt/gas`
changes, and names the file. Re-sign it from `stack/` at a higher
`--version` (with `AXIS_CATALOG=/etc/gas/catalog.json` when the desk keeps
its catalog) and pass that pair.

The plan names the commit `/opt/gas` moves from and to, where each value came
from (a flag, the install, or the default), the settings kept, set or dropped
(by name, not value), any of the installer's own settings whose value
changes, and the services restarted. Add `--env KEY=VALUE` to change a
setting and `--unset KEY` to drop one; the old file stays as
`/etc/gas/gateway.env.previous`. `--upgrade` refuses a desk with nothing
installed, and `--fresh` one with an install. `./install.sh --check` lists the
services and the commit `/opt/gas` was built from.

**SQL and mail appliers, when you run them.** The installer does not install
`scripts/sql_applier_server.mjs` or `scripts/mail_applier_server.mjs`. They
ask the broker right before each statement, before each mail hold is made,
and again before each mail is sent, so upgrade in this order:

1. Upgrade and restart the broker. One from before this check refuses the
   question (`op_not_allowed`): no SQL update runs, no mail hold is made, and
   a confirmed mail waits. A broker whose yes to a hold does not say it
   checked one (`stage` `hold`) counts as a no (`broker_too_old`), and a mail
   applier that does not send a hold's deadline has every send refused
   (`valid_until_missing`) until it is upgraded too.
2. Set `GAS_BROKER_PROXY_SOCKET` and `GAS_BROKER_UID` for each applier.
3. Restart the appliers.

With `GAS_PROFILE=production` an applier without them does not start
(`GAS_BROKER_PROXY_SOCKET unset`). With any other profile it starts without
the check and says so in its log. An applier's catalog must give each slot the
destination the broker's gives it, or the broker answers `dest_mismatch`:
restart the appliers after a catalog edit too.

On a desk with the installed service accounts, that socket is the credential
proxy's alone, and the broker refuses to start with a second account in its
group. An SQL or mail applier under an account of its own cannot be used there
until it has a socket of its own.

The operator running the upgrade need not be the desk user. Without
`--microvm` or `--defenseclaw`, the installer takes the microVM artifacts and
DefenseClaw from the desk user's `~/halo-toolchain`, then the operator's, and
then the copies `/opt/gas` already has; the plan's `microVM` and `DefenseClaw`
lines name the one it took. Run `install_microvm.sh` first if the new commit
needs new microVM artifacts.

Claude Code asks for `claude-*` models, which Lemonade does not serve, so the
installed gateway sends its local model calls to Lemonade as one Lemonade
model (`LEMON_TRANSLATE_LOCAL=1`): `--env LEMON_MODEL=<id>` if given, else the
selector model, else the model Lemonade has loaded when the installer runs.
The installer prints which. `--env LEMON_TRANSLATE_LOCAL=0` forwards the calls
as the harness names them, for an upstream that serves those names.

`--harness` says where the harness runs. Its default, `vm`, has the session
microVM start the harness as uid 10000 once a desk user starts the session:
the command `--harness-argv` names, a JSON array of strings. For Claude Code,
from the harness tree `install_microvm.sh` packs (it needs `claude` on `PATH`):

```bash
. scripts/tool_gating.env.sh
axis_guest_claude_argv "<the prompt>"    # sets HARNESS_ARGV
```

Without `--harness-argv` the installer writes a default: that claude's own
interface, on a terminal the desk user attaches to with `gas claude` (below),
and with it the launch record (`GAS_HARNESS_LAUNCH`) that `axis.session_start`
carries. Every harness but a `-p` run starts on a terminal: the installer writes
`HARNESS_TTY=1` and `GAS_UNGOVERNED_TOOLS=refuse` with it. Give
`--harness-argv` for the harness the developer needs; the installer does not
know what that launch opens, so it writes no record. A re-run keeps an argv you
gave, and writes the default again in place of one it wrote.
`--env GAS_HARNESS_TOOLS` changes the default's tools; the installer refuses
`planning` without `--env GAS_PLANNING=on` or `GAS_PLAN_FIRST=on`, since the
gateway serves the permission tool that launch asks only with planning on.

The argv cannot hold a single quote or a newline (gateway.env keeps it
single-quoted). The gateway then binds no TCP port: it serves
`/run/gas-channel/http.sock`, open to group `gas-channel-socket` (`gas` and
`gas-sandbox`), and the sandbox helper splices the guest's HTTP to it. The
installer copies `axis-channel`, `libaxis_channel.so` and the harness tree
into `/opt/gas` and gives the helper the tree as its read-only harness drive.
`--harness host` runs Claude Code on the desk as the desk user who started
the session instead, its tool calls in the session microVM
(`HARNESS_IN_VM=0`). A re-run keeps `host`.
Whatever `--profile`, the installer asks the
gateway's own start-up check about the harness settings first, and `--env`
cannot set `HARNESS_IN_VM`, `HARNESS_ARGV`, `HARNESS_TTY` or the channel's settings.

The header of `install_service_accounts.sh` lists the accounts, paths and units.
Each socket a service serves has a group of its own, holding that service and
its one client (`gas-helper-socket`, `gas-broker-gateway`, `gas-broker-helper`,
`gas-broker-proxy`, `gas-broker-approver`, `gas-ticket-socket`, `gas-channel-socket`): Node cannot see a unix-socket
caller's uid, so the group is the whole check, and the broker refuses to start
on a socket group with more in it. The sandbox helper and its Firecracker VMMs
run as `gas-sandbox`, which cannot open the ledger or the gateway's state
tree: the gateway packs and applies lease directories itself
(`SANDBOX_TREE_BIN`), and the helper redeems each exec's run receipt with the
broker, the start gate's policy probe calls included. With a GitHub App, the credential proxy runs as `gas-cred`. Its key
moves to `/etc/gas/github-app.pem`, which neither the desk user nor the
gateway's account can read, only the gateway can open its ticket socket, and
the broker checks each ticket's purpose. The proxy refuses to start as the
gateway's account, with a key or socket directory another account could
change, or with anyone but the gateway in the ticket socket's group. Without
an App, `sudo bash /opt/gas/stack/platforms/halo/probe_credential_proxy.sh`
checks the same separation with a made-up token and a pretend GitHub.

`--mcp-servers` installs the outside MCP server list (`GAS_MCP_SERVERS`) as
`/etc/gas/mcp-servers.json`, which the gateway and the credential proxy both
read. When it has an HTTP server with `"auth": "person"`, `gas-cred` runs
with or without an App and holds each person's tokens for it in
`/var/lib/gas-cred`. Each desk user signs in once per server, before the
session that uses it:

```bash
/opt/gas/bin/node /opt/gas/stack/scripts/gas_signin.mjs github   # a device code, or a URL and a pasted address
/opt/gas/bin/node /opt/gas/stack/scripts/gas_signin.mjs --status
```

The sign-in socket, `/run/gas-cred/signin.sock`, is open to group
`gas-signin` (`gas-cred` and the desk users), and the proxy reads who signs in
from the kernel, as the session door does.

**A desk user's own MCP servers.** The desk user adds an HTTPS server of
their own at the session door, without root and without restarting the
gateway, which would end the session (`gateway/desk_mcp.js`):

```bash
/opt/gas/bin/node /opt/gas/stack/scripts/gas_mcp.mjs add --name docs --url https://docs.example.com/mcp --header Authorization
/opt/gas/bin/node /opt/gas/stack/scripts/gas_mcp.mjs list
/opt/gas/bin/node /opt/gas/stack/scripts/gas_mcp.mjs remove --name docs
```

The gateway offers it on its tool list as `<name>__<tool>`; a harness that
already took its tool list takes it again on its next start. It is not a
catalog row: the catalog labels a turn's envelope and whether the turn is
held, and a desk server grants no envelope.

- **Who and what.** Only the uid that started the session, never root or
  another account. HTTPS only, and not this machine: every address the name
  resolves to is checked when it is added and again on every connection,
  which goes to the address checked. Loopback, link-local, unspecified,
  multicast and reserved addresses, IPv4 inside IPv6, and this host's own
  interface addresses are refused. A private address (10/8, 172.16/12,
  192.168/16, 100.64/10, fc00::/7) only for an origin on the allowlist. At
  most 16 servers per desk user, names unique against theirs and the
  operator's; a change is a remove and an add.
- **Untrusted.** It cannot be marked trusted, take a person's sign-in, or be
  a command: containing a command needs an account and a policy, which root
  writes, so a command stays an operator install. Its results are outside
  content, so they taint the session, and a tainted session's call to it is
  refused. After an approver clears the taint, calls to an admitted desk
  server go out again, as they do to an operator server that is not trusted.
  A call's arguments are screened for data that must not leave, and a match
  is refused with nothing sent; the call is not held for an approver.
- **Headers.** `--header` names a header; `gas_mcp.mjs` asks for its value
  without echo and gives it to the credential proxy on its sign-in socket,
  never on a command line. The proxy keeps it under the uid the kernel named,
  and gives the gateway the value for one request at a time, only for that
  URL, and only while the broker says the session's root lease is live and
  that uid's. The gateway's list holds names, URLs and header names, and
  DefenseClaw reads header names only. Values need `--desk-secrets on` at
  install; without it a desk server takes no header.
- **Before the session starts**, an added server is saved and connected when
  the session starts, its tools screened as an operator server's are.
- **Mid-session**, an add is allowed only while all of these hold, checked
  when it is asked and again just before its tools are offered:
  - the session was never tainted: "ever tainted in this session", a
    cleared taint included;
  - no network egress has occurred in this session: no lease it bound
    named egress;
  - the operator's allowlist, `GAS_DESK_MCP_ORIGINS` in `gateway.env`
    (`--env`), is set and the origin is on it;
  - DefenseClaw answered for the entry (name, host, header names) and for
    each tool's name, description and schema, and found nothing. No answer,
    a fail-open "unavailable", or no DefenseClaw at all refuses it.

  So an agent cannot chain an untrusted server's content into admitting
  another server: reading from one taints the session, and a tainted session
  admits none. The rule is the same in both profiles; a dev gateway without
  DefenseClaw or an allowlist takes desk servers for the next start only.
- **The allowlist.** Entries are `host`, `host:port` or `*.domain[:port]`,
  separated by commas or spaces. The scheme is always https and the port 443
  unless named. `*.example.com` matches one or more labels under
  `example.com` on label boundaries, not `example.com` itself, so
  `evil.example.com.evil.org` does not match; a wildcard needs at least two labels (`*.com` is refused). Hosts
  are compared lowercased, as punycode, without a trailing dot, and an IP
  address only when listed exactly.
- **What DefenseClaw certifies.** At the add: the entry and the tool
  definitions. At each call: the arguments, against the data rules; the
  result is screened as outside content before the model reads it. It does
  not certify that the server is honest, or what it does with what it is
  sent.
- **The ledger.** Every add, remove and refusal is an `axis.desk_mcp` row:
  the uid, the session, the server, origin, header names, the entry's digest,
  the decision and the reason (TELEMETRY_CONTRACT §3.9.0).

**An outside fetch server, trusted per site.** `trusted` is one flag per
server, and a tainted session may call only trusted servers. A contained
stdio server reaches only the `hosts` its entry names, through AXIS's proxy,
so trust per site is two entries of the same server: one trusted, whose
hosts are the documentation sites you trust, and one not, for the rest.
After an untrusted page the agent can still read the documentation; it can
no longer reach the other sites.

```json
[
  {
    "name": "docs",
    "command": "/opt/mcp/fetch/bin/mcp-server-fetch",
    "read": ["/opt/mcp/fetch"],
    "hosts": ["docs.python.org:443", "developer.mozilla.org:443", "nodejs.org:443", "rocm.docs.amd.com:443"],
    "trusted": true
  },
  {
    "name": "web",
    "command": "/opt/mcp/fetch/bin/mcp-server-fetch",
    "read": ["/opt/mcp/fetch"],
    "hosts": ["pypi.org:443", "github.com:443"]
  }
]
```

Trust here is by site, not by path, and a trusted server's answers are
passed on as it sent them. The gateway's own `web_fetch` (the catalog's
`web` items) trusts by path prefix and checks that what reaches the model is
the page it fetched; prefer it for documentation, and keep a fetch server for
what it does not cover. Outside production, a trusted entry with
`"contain": false` can read any site; the gateway says so when it starts it.
`--promote` uses `platforms/halo/promote_ledger.sh` (freeze §8.6), and so does
an install over one whose gateway still had the ledger: the ledger goes to
the broker, the wallet and state tree to the gateway, and the old path is left
with a tombstone that nothing reopens. Auditors in the `gas-audit` group read
`/var/lib/gas-audit/audit.db`, a snapshot the broker refreshes after
checkpoints, never the live ledger.

**Who the session is for.** The installed gateway runs as `gas`, so its own
account says nothing about the person. Its session starts only when a desk
user asks for it at the session door, `/run/gas-session/door.sock` (group
`gas-session`: `gas` and every `--desk-user`; log in again after the install
to join it):

```bash
gas claude
```

`gas claude` starts the session, or gets it again, and puts this terminal on
Claude Code in the session microVM, through the door: the broker checks the
attach against the work's lease and records it. Ctrl-Space detaches and
Claude Code goes on; `gas claude` attaches again. Ctrl-Space needs no AltGr
on any layout, and Claude Code has no use for it, as it has for Ctrl and
most letters and for Ctrl-]. `GAS_DETACH_KEY=ctrl-]`, say, names another
detach key; it never reaches Claude Code. `gas status` shows the services and
the session, and an approver decides held turns with `gas approve`. `gas
ask` is the desk user's side: it answers the agent's questions and decides
what the session may decide itself (`gas ask list`, `show`, `approve`,
`deny`, and `watch` to be told as they arrive). `gas log` tells your
sessions from the `gas-audit` snapshot: `gas log SESSION` (the start of its
id is enough, or `--last`) goes turn by turn through each command, page,
search, pull request, outside tool, package install, sub-agent and service
and how it ended, what was refused or held and why, the approvals, who
answered and whether an approval took effect, and what still waits, with the
command to type for it. It ends with how many other events it does not show.
The snapshot lags the
ledger by up to the broker's snapshot interval (15 minutes by default), and
its last line says when it was taken. `gas help` lists the commands. While
you are attached, the bottom row of Claude Code's screen says when a turn is
held and what the approver decided, and, once a turn, why a turn
runs ReadOnly when no catalog row made it so: the classifier did not answer
in time, had no text to read, or failed, the prompt check vetoed the request,
or no row matched what you asked. The
installer links `/usr/local/bin/gas` to `/opt/gas/bin/gas`
(`platforms/halo/gas.sh`), unless another `gas` is there. Without the
terminal, the door alone starts the session:

```bash
/opt/gas/bin/node /opt/gas/stack/scripts/session_door.mjs start --door /run/gas-session/door.sock
```

The gateway reads that caller's uid from the kernel (`SO_PEERCRED`, through
`/opt/gas/bin/gas-peercred`, which the installer builds from
`shared/peercred.c`), and the session's events and leases record that
account as verified (`identity.user_source=kernel`, `identity.uid`,
`principal_uid`). Until then it runs nothing. One gateway is one session: the
first desk user to start it owns it, and another account is refused and
recorded while that session is live, and so are root and `gas` itself.
The start gives its owner the session's token (`--token-file`, else
`$XDG_RUNTIME_DIR/gas-session-token` when that directory exists, else
`~/.gas-session-token`, mode 0600), and from then on `/mcp` and model
calls take that token alone: the installer's `/etc/gas/mcp-token` is root's,
and opens nothing once the session has started.
`/etc/gas/desk-users` names every account that may start it. The gateway reads
that file on every start (`GATEWAY_DESK_USERS_FILE`), so another desk user
does not take a re-install or a gateway restart:

```bash
sudo bash /opt/gas/stack/platforms/halo/install_service_accounts.sh --add-desk-user <user>
```

That account logs in again, so the session door's group applies. On an
upgrade, `--desk-user` adds to the accounts already installed.
`AXIS_USER` in `gateway.env` stays the first desk user.

To take a desk user away, delete that account's line from
`/etc/gas/desk-users` (root's; keep at least one name, since a list that
names nobody refuses every start, `desk_users_missing`) and take it out of
the groups `--add-desk-user` gave it: `sudo gpasswd -d <user> gas-session`,
and the same for `gas-audit` and `gas-signin`. Its next start is
refused (`user_mismatch`). A session it already started stays its own until
that gateway stops: `sudo systemctl restart gas-gateway` ends it.

Resume is explicit, and `gateway.env` cannot ask for new work (`AXIS_NEW_WORK`
is refused there as standing configuration). So while the ledger holds live
work of yours, a start binds none: the door's answer names that work
(`unbound`) and the session runs nothing. `gas work` lists it, the last
active first, with when each piece started, was last active and expires
(`gas status` and a start beside it show the five last active). Start new work from the door, or resume
one of the roots it named:

```bash
gas work
gas claude --new-work
gas claude --resume <root>
```

**Your checkout in and out of the session.** `--project` brings a checkout
into new work before its first turn, and keeps writing the agent's edits into
it while you are attached, so your editor and `git status` show each one:

```bash
gas claude --new-work --project ~/src/myproject
```

`gas claude --project ~/src/myproject` attaches again later and goes on
writing them, first the ones made while you were detached. `gas claude` takes
one `--project`, an existing directory, and refuses anything else before it
reaches the door. While you are detached nothing lands; to keep the edits
coming then, run the door's watcher in a terminal of its own, and stop it
(Ctrl-C) before you attach again, since two writers into one checkout can
report each other's files as conflicts:

```bash
/opt/gas/bin/node /opt/gas/stack/scripts/session_door.mjs project watch --project ~/src/myproject --door /run/gas-session/door.sock
```

Without a terminal, the door alone does the same (`start --new-work --project
DIR`, then `project watch`). Attaching needs a harness on a pty in the
session microVM (`HARNESS_TTY=1`), the install's default; with `--harness
host`, `gas claude` ends in `no_terminal`.

The door's client does the reading and writing, as you: the gateway's account
never opens your checkout, and you never open its state tree. The checkout
goes in, `.git` included, less what git ignores (the client asks git, as you,
in the checkout and in each repository nested in it) and names that commonly
hold credentials whatever git says (`.env` and `.env.*` but templates such as
`.env.example`, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `.pgpass`,
private keys, `.ssh/`, `.aws/`, `.gnupg/`). Of `.git/config` only its `[core]`
and `[extensions]` sections go; `.git/FETCH_HEAD` stays. Links, special files
and top-level `inbox/`, `tmp/` and `.axis-tmp/` stay behind too. `start`
lists everything it left out. A file the deny-list leaves out that git
tracks shows as deleted to git inside the work. What comes back is what the
agent changed in the work's latest turn, filtered as the sandbox's export
filters it: nothing under `.git` (commit or push the agent's changes
yourself, or through the governed publish), no editor or agent configs
(`.vscode`, `.cursor`, `.claude`, ...), no `.envrc` or `.mcp.json`. Nor is
anything written under the directory `core.hooksPath` names, into a hook
manager's files (`.husky/`, `lefthook.yml`, `.pre-commit-config.yaml`), or
over a git config file your config includes from the checkout: the watcher
reports those as conflicts. A new file git ignores, or with a credentials
name, stays in the work. Each name is judged as your filesystem may resolve
it (case, trailing dots and spaces, NTFS streams and short names, the code
points HFS+ ignores), and nothing is written into `.git` or the hooks
directory by any name, checked by device and inode. Each file is written
beside its target and renamed over it, so open editors and file watchers keep
working. A file you changed since the last pull is never overwritten or
deleted, even while the pull runs (it is checked again just before it is
replaced), and a file only you have is never touched: the watcher reports it
(`kept yours`), and with `start --interactive` so does the bottom row of
Claude Code's screen, once per file, beside the turn's hold as the door keeps
it (also in the window title while it waits for a decision). The agent is told
too, once per file, in the result of its next GAS tool call, so it does not say
those changes landed. That includes a deletion the first pull could not apply.
The agent is also told about a file it made that the sandbox never
brings back (a new `.envrc` or `.mcp.json`, a symlink), and the attached
terminal says it as `not in your checkout`. If a later pull finds a regular
replacement ready to copy, GAS drops the old skip notice and reports any
checkout conflict separately. A virtualenv, `node_modules`,
bytecode, `.git` and `.claude` stay in the session without a word, and so does
an edit to such a file the work already had. Edits arrive after each command with `SANDBOX_SYNC=each`;
without it a pull first syncs the turn's lease back from the sandbox, at most
every `GAS_PROJECT_SYNC_MS` (3000; 0 turns that off). While the sandbox has
files the host lacks, because that sync-back failed (`head_not_synced`) or the
sandbox is gone with them (`sandbox_lost`), a pull is refused and the watcher
reports it, instead of showing the host's older files as the agent's latest.
Resumed work keeps its
own files: `--project` with `--resume` (`gas claude --resume <root>
--project DIR`) only brings edits out, into the checkout that started the
work; another checkout is refused. `axis.project_in` and `axis.project_out` record
each transfer (counts and a digest, never content); after each pull that
changed something or found a new conflict, the client reports what landed,
recorded as `axis.project_landed` (counts and digests, marked as the client's
report).

When Claude Code exits while you are attached (`/exit`, Ctrl-D, or it ends on
its own), the session ends with it: the gateway syncs the work back, records
the session's end and exits, and systemd starts a new gateway, with a new
session (the unit's `Restart=always`, and `GAS_SESSION_ENDS_WITH_HARNESS=on`
with the install's harness on a terminal). The next `gas claude` waits briefly
if the gateway is still restarting. `gas claude --new-work` starts new work
and the `gas claude --resume <root>` command printed on exit goes back to the
work you left (`gas work` lists it); neither needs root. A harness that exits
while no terminal is attached does not end the session.

Once the session's work is stopped (`gas approve stop SESSION`), revoked or expired,
`gas claude` says so, and by whom for a stop. That gateway takes no other
work: restart it (`sudo systemctl restart gas-gateway`) for a new session.

Work is its owner's: a root minted for an account the kernel named, and every
lease under it, is resumed, completed or minted under only by a session acting
as that uid. Another account's root is refused (`principal_mismatch`) and the
refusal is recorded (`axis.lineage.principal_mismatch`). With `DEFENSECLAW_ROUTE=agent-gateway` the gateway passes that uid to
DefenseClaw as `acting_for`; DefenseClaw honours it only on a managed device
whose signed policy lists `gas` as a trusted connector, and selects that
person's profile (`DEFENSECLAW_HOOK_SOCKET`, README).

## Notes

- **`$HALO_TOOLS`** holds the built binaries — override it to install elsewhere.
  The repo only ships config + wrappers, never binaries.
- **Ports**: `platforms/halo/env.sh` sets the Lemonade upstream `13305` and proxy
  `13399`; override `LEMONADE_PORT`/`PROXY_PORT` if occupied on the shared box.
- **Results**: [`RESULTS.md`](./RESULTS.md).

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
