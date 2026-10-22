<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# PR 2 — Gateway wallet (pointer, not a grant)

Last-N lineage roots for `(user × tenant × workspace)`, written beside `AUDIT_DB` as `*.wallet.json`. Discovery, not attachment.

Resume is explicit. Unset `AXIS_LEASE_ID` does not inherit. A live root for this identity in the ledger (or wallet last-N) is offered (`axis.lineage.resume_offer`) and refused as `resume_unresolved` until the caller names the root or sets `AXIS_NEW_WORK` on that invocation. A wallet hit is not a grant. Empty wallet on the same ledger still refuses. A different db mints.

## What this PR changes

| Question | After PR 1 | This PR |
| --- | --- | --- |
| Unset `AXIS_LEASE_ID`, wallet empty, live ledger root | `randomUUID()` | `resume_unresolved` — names the ledger root |
| Unset `AXIS_LEASE_ID`, wallet has live L101 | New UUID | `resume_unresolved` — names L101, does not mint |
| `AXIS_LEASE_ID` set | Env wins | Lookup / revalidate (env still wins) |
| `AXIS_NEW_WORK=1` this invocation | n/a | Mint a clean root (`parent_lease_id=null`, `campaign_id===lease_id`) |
| Standing `AXIS_NEW_WORK` in connector env | n/a | Refused at boot — not honored |
| Revoked L-A presented | Refuse | `lease_revoked`; revoked wallet ids are not candidates |
| Ledger / broker / receipt | Unchanged | Unchanged |

## Not in this PR

Jev, catalog, `handle_id`, epoch fence, L4 signatures, pushing to GitHub.
