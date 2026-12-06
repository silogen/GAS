<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Example traces

Short scenarios that each leave a ledger showing one governance
behaviour, and a packager that turns those ledgers into a shareable bundle
(ledger, per-table ndjson, per-trace view, the Splunk HEC view). This is for
telemetry integration and testing; the gateway does not need it.

`run.sh` runs four:

| Scenario | Shows | Needs |
|---|---|---|
| `s3` revoke mid-task | the next call refused with `lease_revoked` | frontier key |
| `s4` session microVM | tool calls in one Firecracker VM per session | frontier key, the session microVM |
| `s6` admission refused | enforce vs observe on a pipe-to-shell rule | |
| `s7` router mix and fallback | easy → local, hard → frontier; no key → local | Lemonade, the semantic router |

`s3` and `s4` run the Claude Code e2e scripts in `stack/scripts/`; `s6` runs
the admission demo; `s7` uses a scripted agent (`drive.mjs`, prompts and tool
calls in `turns/`) against the real gateway, models and AXIS. A scenario whose
dependency is missing is skipped.

`defenseclaw.sh` runs two more, each real Claude Code with the PreToolUse
hook on (`CLAUDE_HOOK=log`), a live DefenseClaw judging every call in observe
mode, the connector's AMD rules enforcing, and AXIS:

| Scenario | Shows | Needs |
|---|---|---|
| `d2` agree, refuse | pipe to shell, credential reads, reverse shell | |
| `d7` real model | nothing scripted | frontier key |

`d2` scripts the model (`shared/testing/fake_anthropic.js`, calls and
expected verdicts in `turns/d2.json`) and fails if a verdict differs. The hook
index is a local HEC endpoint. Both need DefenseClaw.

## Run

From the repo root, after `./install.sh`:

```bash
source stack/platforms/halo/env.sh
export FRONTIER_UPSTREAM=https://api.anthropic.com FRONTIER_AUTH_HEADER=x-api-key
read -rs FRONTIER_AUTH_KEY && export FRONTIER_AUTH_KEY      # optional: s3, s4, d7, s7's frontier session
bash stack/scripts/example_traces/run.sh ~/traces/out          # or name scenarios: ... out s6 s7
bash stack/scripts/example_traces/defenseclaw.sh ~/traces/out  # or: ... out d2
bash stack/scripts/example_traces/export.sh ~/traces/out ~/traces/pkg s7 s4 s6 s3 d2 d7
```

The frontier settings are the ones `smoke.sh` reads; for an
Anthropic-compatible gateway set `FRONTIER_UPSTREAM` and `FRONTIER_AUTH_HEADER`
to its values. `FRONTIER_MODEL` defaults to `claude-sonnet-4.6` here.
Identities default to `deskside-user` / `deskside-tenant` / `deskside-01`;
set `AXIS_USER`, `AXIS_TENANT`, `AXIS_DEVICE_ID` to change them.

## The package

`export.sh` packages the scenarios it is given in that order, numbered 1, 2,
3 (with none, every scenario in the out dir under its own name). It writes
`README.md` (from `scenarios/INDEX.md`), `TELEMETRY_CONTRACT.md`,
`MANIFEST.json` (the commit, `schema_version`, pinned versions, models and a
sha256 per file) and one directory per scenario with `ledger.db`,
`ledger/<table>.ndjson`, `events.ndjson`, `by_trace.md`, `splunk_view.ndjson`,
`run.log` and that scenario's `README.md` (from `scenarios/`). A DefenseClaw
scenario adds `hook_events.ndjson`, `hook_splunk_view.ndjson` and `joined.md`,
the tool calls beside DefenseClaw's verdicts (`dc_join.py`).

Before sharing it, read the scan at the end of `export.sh`: it fails if the
frontier key is anywhere in the package, and warns where this box's `$HOME`,
hostname or frontier host appear. `routing.upstream` records
`FRONTIER_UPSTREAM` as configured, and Claude Code may write absolute paths
into its commands. `TRACE_SCAN_EXTRA=<regex>` fails the scan on patterns of
your own. The ledger is hash-chained, so fix a finding by re-running with
different settings, not by editing the package.
