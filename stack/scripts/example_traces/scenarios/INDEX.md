<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Deskside example traces

These are example runs of the deskside stack, made with `stack/scripts/example_traces/run.sh` and `defenseclaw.sh`. Unless overridden, identities are neutral: device `deskside-01`, user `deskside-user`, tenant `deskside-tenant`. The table below lists the scenarios in this package.

The DefenseClaw scenarios (`dc` in the name) run real Claude Code with the PreToolUse hook on: every `run` call is judged by a live Cisco DefenseClaw 0.8.10 gateway (observe mode, regex rules) and recorded in the hook stream, while the connector's AMD rules enforce and AXIS runs what is admitted. Each scenario's README says whether the model is scripted (each call known in advance) or real. Claude Code's model requests go through the inference proxy, which mints the trace: each `llm.request`, `axis.toolcall` and hook record of one turn share a `trace_id`.

DefenseClaw's verdicts are not in the ledger. The hook runs in the agent's own process tree, so what it reports is not the record: it goes to a separate stream (`hook_events.ndjson`, Splunk index `axis_cc_hook`) and joins the ledger on `tool_use_id` and `trace_id`. In Splunk, `(index=axis OR index=axis_cc_hook) trace_id=<id> | sort time` shows one turn: the model requests, the connector's records and DefenseClaw's verdicts together. The hook is async, so a verdict can be timestamped after the command it judged has run.

| dir | what it shows |
|---|---|
| `d2-dc-agree-refuse` | both refuse: pipe to shell, credential reads, reverse shell |
| `d7-dc-frontier-model` | a real model; both engines refuse writing a README that mentions `curl \| sh`, until the model splits the string |
| `s3-revoke-midtask` | root lease revoked mid-task; the next call is refused with `lease_revoked` |
| `s4-session-microvm` | tool calls inside one Firecracker microVM per session; sync-back at release |
| `s6-admission-refused` | admission engine refuses a download piped into a shell (enforce) vs records it (observe) |
| `s7-router-mix-fallback` | semantic router: easy → local, hard → frontier; with no key, hard is served locally |

`MANIFEST.json` records the commit that produced the package, the events' `schema_version`, the pinned component versions, the models that served calls, and a sha256 for every file.

Every scenario directory has the same layout:

- `ledger.db`: the SQLite ledger as written by the gateway.
- `ledger/<table>.ndjson`: every table, one row per line (`data` parsed from JSON).
- `events.ndjson`: the `events.data` payloads in order. This is the event stream defined in `TELEMETRY_CONTRACT.md`.
- `by_trace.md`: events grouped as session → trace (one user turn) → model and tool calls.
- `splunk_view.ndjson`: exactly what the ledger shipper sends to Splunk HEC for this ledger (index `axis`), captured with a local HEC endpoint.
- `run.log`: the driver or e2e script output.
- `README.md`: what happens in that scenario.

A DefenseClaw scenario also has:

- `hook_events.ndjson`: the `claude_code.pretooluse` events (`TELEMETRY_CONTRACT.md` §15), the last version of each as a reader keeps it. DefenseClaw's verdict is the `engine` block.
- `hook_splunk_view.ndjson`: what the hook sent to the hook index (`axis_cc_hook`), captured with a local HEC endpoint. It can hold a provisional and a complete version of one event; readers keep the complete one.
- `joined.md`: each `axis.toolcall` beside its hook record, joined on `tool_use_id`: the AMD verdict, the connector's decision, what AXIS did, and DefenseClaw's verdict.

Notes:
- `llm.session_start` / `llm.session_end` carry their own session-level `trace_id`, so `by_trace.md` shows one empty trace per gateway session.
- `exit=1` with `decision=allow` on a write in a ReadOnly turn means it was admitted but AXIS denied the write at the kernel level (contained). A refused call has `decision=block` and a `block_reason`.
- Events are hash-chained through `prev_hash`.
- `routing.upstream` records the configured upstream URL verbatim. A `127.0.0.1` upstream is a local endpoint: the local model server, a scripted model, or a relay to the frontier.
