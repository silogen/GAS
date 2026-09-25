<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# PR 2 — Gateway wallet (pointer, not a grant)

Last-used lineage root for `(user × tenant × workspace)`, written beside `AUDIT_DB` as `*.wallet.json`.

Freeze §3.2: the wallet re-presents L101 after the process dies. Broker lookup still decides if that root may act. A wallet hit is not a grant. REVOKED lookup succeeds and resume refuses — no remint.

## What this PR changes

| Question | After PR 1 | This PR |
| --- | --- | --- |
| Unset `AXIS_LEASE_ID`, wallet empty | `randomUUID()` | Still UUID (S3 list / human pick is later) |
| Unset `AXIS_LEASE_ID`, wallet has L101 | New UUID | Re-inject L101 |
| `AXIS_LEASE_ID` set | Env wins | Env still wins |
| Revoked L-A still in wallet | Refuse if env set | Refuse on wallet hit too; do not mint a new root |
| Ledger / broker / receipt | Unchanged | Unchanged |

## Not in this PR

Jev, catalog, `handle_id`, epoch fence, L4 signatures, pushing to GitHub.
