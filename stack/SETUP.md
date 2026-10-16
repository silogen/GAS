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
| Process limits | no writable cgroups → **userspace `ulimit -u`** cap (`AXIS_ULIMIT_NPROC`), sized above the live thread baseline |
| Audit | **fail-closed** (`AUDIT_REQUIRED=1`) by default — a tool call is refused if the SQLite audit DB is unwritable, or once a write to it has failed (until the connector restarts) |
| Toolchain | Go/Rust/AXIS built into `$HALO_TOOLS`, not committed |

## 0. Prerequisites (fresh Halo node)

`platforms/halo/setup.sh` builds Go, Rust and AXIS for you. You only need
these on the box first:

| Need | Why | Check / install |
|------|-----|-----------------|
| outbound internet | clone repos, download Go/Rust | `curl -sI https://github.com` |
| **Node 22 + npm via [nvm](https://github.com/nvm-sh/nvm)** — `setup.sh` does **not** install Node | connector + proxy + Claude Code | `nvm install 22 && nvm use 22`, then `node --version && npm --version` |
| nvm — only if you hit `npm: command not found` | provides Node + npm without sudo | `bash -c "$(curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh)"`, then re-open the shell |
| `git`, `curl`, `python3` | clone/build | `git --version` |
| `claude` (Claude Code CLI, **known-good 2.1.121**) — only for the `RUN_CC=1` Claude-Code-via-Lemonade stage | functional loop's optional agent stage | `claude --version` — newer builds defer MCP tool loading, which can break the `--allowedTools mcp__axis__run` gating |
| `sqlite3` **CLI** — optional, only to hand-query the audit DB | the Python `sqlite3` **module** ships with Python and is used automatically (no install); the **`sqlite3` command-line tool** is a **separate** package, **not** installed by default on Debian/Ubuntu | `sqlite3 --version` — if missing: `sudo apt-get install sqlite3` |

No `sudo`, no privileged sandbox: everything installs under `$HALO_TOOLS` and the
policy is the unprivileged `platforms/halo/axis-policy-native.yaml`.

## 1. Reproduce from scratch

```bash
cd deskside-secure-agent-gateway/stack

# a. deskside environment (native policy, ports, hardening). Self-locating.
source platforms/halo/env.sh

# b. one-time toolchain build: Go, Rust, AXIS from source, npm deps,
#    unit tests, AXIS smoke test. Idempotent; installs into $HALO_TOOLS.
bash platforms/halo/setup.sh

# c. functional loop (both planes). Baseline expects 15/0 in artifacts/SUMMARY.txt.
bash platforms/halo/run.sh
RUN_CC=1 bash platforms/halo/run.sh          # + best-effort Claude-Code-via-Lemonade stage
```

Steps a–c share one shell: `source platforms/halo/env.sh` once, then everything below
inherits `HALO_TOOLS`, PATH, `AXIS_POLICY` and the hardening flags.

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
to the main index. Nothing in this repository runs it: the orchestrator runs it
after each session, or a timer does.

**Admission engine.** `export ADMISSION_ENGINE=amd`, with `ADMISSION_MODE=observe`
to record its verdicts first and `enforce` once its false positives are known.
Check it with real AXIS: `bash scripts/admission_demo.sh ./artifacts/admission`
([`demos/admission/`](./demos/admission/README.md)).

**DefenseClaw.** The Claude Code hook and the DefenseClaw client's live test
(`gateway/tool_plane/test/defenseclaw_admission.test.js`) need a gateway with
these settings, named by `DEFENSECLAW_URL` and `DEFENSECLAW_TOKEN_FILE`:
- DefenseClaw 0.8.10 (`config_version: 8`), the release the corpus was
  recorded against;
- `guardrail.mode: observe` and `guardrail.detection_strategy: regex_only`, so
  nothing leaves the box;
- its API on `127.0.0.1` and its token in a mode-600 file;
- its own `HOME`, and never `defenseclaw setup`, which patches
  `~/.claude/settings.json`.

**Claude Code hook.** `CLAUDE_HOOK=log`, with the `CLAUDE_HOOK_*` settings and,
for DefenseClaw's verdicts, `DEFENSECLAW_*`: see the
[Claude Code test's README](../tests/agent_harness_integrations/claude_code/README.md#optional-the-pretooluse-hook).

**GitHub App publish.** The credential proxy mints an installation token scoped
with `repository_ids` to the catalog dest. The Publish github egress row needs
`repo` as `owner/name`, plus `remote`, `ref`, and numeric `repository_id`.
Source that id out-of-band (GitHub UI, or a one-shot authenticated
`GET /repos/{owner}/{repo}`); the gateway will not look it up. The shipped
catalog has no `repository_id`, so point `CATALOG_PATH` at a row that does.
Set `GITHUB_APP_ID`, `GITHUB_APP_INSTALLATION_ID`, and
`GITHUB_APP_PRIVATE_KEY_FILE` (mode 600, not a symlink). There is no
`GITHUB_PAT` fallback; missing App material exits before the proxy listens.
Grant the App Contents read and write on that repo. Fetch and push share one
token, so the read leg carries `contents:write` — one mint, one expiry, by
choice. The mint 201 is the pin: `repositories[]` must be exactly that id and
name, and returned `permissions` must contain `contents: write`. A GitHub
outage or rate-limit fails a mint that a standing PAT would have unwrapped.
`GATEWAY_PUBLISH_REPO`, if set, must agree with the catalog `owner/name`
(https / ssh / `.git` forms are compared after normalization); disagreement
is a refusal, not a rewrite. Fetch and push use
`https://github.com/${owner}/${name}.git` so `insteadOf` can fire. The private
key still sits in the Node heap after load; a mode-600 file is a reduction,
not elimination. After this path is live, revoke any standing PAT in GitHub,
CI, and this box — deleting the injection site does not revoke the credential.

## Notes

- **`$HALO_TOOLS`** holds the built binaries — override it to install elsewhere.
  The repo only ships config + wrappers, never binaries.
- **Ports**: `platforms/halo/env.sh` sets the Lemonade upstream `13305` and proxy
  `13399`; override `LEMONADE_PORT`/`PROXY_PORT` if occupied on the shared box.
- **Results**: [`RESULTS.md`](./RESULTS.md).

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
