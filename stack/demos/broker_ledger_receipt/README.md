<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# PR 1 — Broker writes the ledger; receipt before AXIS

Local unit tests only. Halo later. Not wallet, not Jev, not `handle_id`.

## Scorecard (git today vs this PR)

One `mcp__run` on the deskside connector:

| Question | Before (act1-authorities) | This PR |
| --- | --- | --- |
| Who mints? | Connector `renewOrDie` + `ensureLease` via `LeaseAuthority` | Same store; **broker** `commitRunAdmit` is the run-path writer |
| When does AXIS start? | After mint/renew, then emit outcome | After **receipt** (STATE + authority row + `axis.toolcall.intent`) |
| Unset `AXIS_LEASE_ID`? | `randomUUID()` in `resolveLineage` (still true) | Unchanged — wallet is PR 3 |
| `leases` | STATE snapshot | Same |
| `lease_commands` | Apply-once, not a chain | Same |
| `events.prev_hash` | EVENTS chain | Same; intent then outcome |
| Authority hash chain | Missing | `authority_history` own `prev_hash`; toolcalls never enter |
| L3 / `authority_HEAD` quote | No | Still no |

## Ledger (one SQLite file)

```
AUDIT_DB
├─ leases              STATE (rows update)
├─ authority_history   authority chain (append, prev_hash)
├─ events              EVENTS chain (append, prev_hash)
├─ lease_commands      apply-once
└─ envelopes           M1
```

Receipt is not a table. Gateway, wallet, AXIS stay outside.

## Not in this PR

Wallet, Jev catalog, broker-allocated UUIDs, handle rows, `stale_epoch` refuse, L4 signatures, Halo.
