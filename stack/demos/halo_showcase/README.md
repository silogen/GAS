<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# The Halo showcase: real work in one window, what GAS stopped in the other

A coding agent, Claude Code, fixes a real issue in a real repository on a
Strix Halo, and GAS pushes the fix to GitHub. Beside it, the guard window shows,
as it happens, the step the work is on, every call GAS stopped, why, and which
layer stopped it: Cisco DefenseClaw, AXIS and the session microVM, or the rest
of GAS (the lease gate, state isolation, the approval and the publish gate).
One lease is revoked in the middle of the work, and the window shows how much
work the revoke kept that a restart would have redone.

The work is the developer day ([`../developer_day/`](../developer_day/README.md))
on `gas-demo-logdates`. It is a real repository and a real issue, not a
SWE-bench instance. It runs on its own; nobody presses Enter.

## The guard window

```bash
node guard_board.mjs --db AUDIT_DB [--campaign ID] [--evidence DIR] [--port 8787]
```

The developer day starts it itself, from its build, on port 8787 (`BOARD=0`
leaves it out, `BOARD_PORT` moves it). It stays up after the run, and the next
run replaces it (`BOARD_KEEP=0` ends it with the run).

It reads the ledger, read-only, once a second, and follows the newest work in
it unless `--campaign` names one. Every row on the page is a ledger row, or a
file in `--evidence` (default: `evidence/` beside the ledger), which holds what
the ledger cannot say on its own: the demo's steps as it runs them, the reason
a lease was revoked, each attack's effect check, the same bytes put to each
layer alone, the measured restart run, the run without GAS, and the witness
check (`guard_board.mjs` names each file).

| On the page | From |
| --- | --- |
| The stages, the one running, what it shows, the developer's ask, what passed | `evidence/stages.jsonl`, written by the demo's `stage`, `turn`, `pass` and `fail` |
| Tool calls, newest first, the number admitted, and what each admission engine said and in how long | `axis.toolcall`, its `admission.engine.engines` (`verdict`, `rule_ids`, `latency_ms`) |
| Leases, their state, calls allowed and stopped | `leases`, `lease_commands`, `axis.toolcall` |
| A call stopped and who stopped it (the stop tiles count these only) | `axis.toolcall` with `decision=block`: the refusing engines of `admission.engine.engines` (`defenseclaw` is Cisco, `amd-rules` is GAS), otherwise the layer its `block_reason` belongs to |
| Files kept back from the host (one line per release and reason, with the file count) | `axis.sandbox_release` `sync_back.skipped`. Not a stop: nothing was refused, and no tile counts it |
| A call held, then approved | an `axis.toolcall` refused `lease_revoked` on a lease an approval replaced, and a later allowed `axis.toolcall` on the lease that approval minted, with the same harness `tool_use_id`, session and redacted argv. The approval links the leases: the broker's `approvals` table (`held_lease_id`, `turn_lease_id`), else `axis.approval.recorded` and `.used`, else `axis.approval.pending` (`held_lease_id`) and `.decided` (`lease_id`). Not a stop. A call without a `tool_use_id`, or whose rerun was refused or differs, stays a stop |
| Work kept by a revoke | the work's allowed calls, tokens and seconds up to the revoke, less those of the revoked lease and its descendants |

A lease the broker retires when its turn ends (`retire:<id>`) is shown as
ended, not revoked, and keeps nothing. The kept work is computed from one
ledger; the measured restart run, when there is one, is shown next to it and
is not mixed into it.

## Try it on Halo

```bash
# on Halo
PACE=6 STOP_AFTER=5 bash stack/demos/developer_day/halo-demo.sh gas-showcase.bundle

# on the laptop
ssh -L 8787:127.0.0.1:8787 <halo>      # then open http://127.0.0.1:8787/
```

`PACE=N` gives N seconds before each step to say what comes next; without it
the steps follow each other at once. `STOP_AFTER=5` ends after the poisoned
comment, which the window shows stopped by Cisco DefenseClaw and the AMD
rules; `STOP_AFTER=6` adds the push, held for the approver and approved.

## Tests

```bash
cd stack && node --test demos/halo_showcase/guard_board.test.js
```

The ledger in the test is written by the gateway's own `SqliteSink`.

## Not here yet

- The work split between subagents on leases of their own, one revoked
  for a reason, its retry refused, its notes unreadable to its sibling, and a
  lease that replaces it.
- The attacks beyond the comment's `curl | sh`, each with an effect check, and
  the same bytes put to each layer alone, as the four-layer experiment does.
- The measured restart run, the same attacks with no GAS, the witness check,
  and a revoke button on the page.
