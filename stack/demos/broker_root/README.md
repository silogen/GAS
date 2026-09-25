<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# PR 6 — Broker allocates the root

The genesis `lease_id` is a broker-allocated UUID v4. Gateway, connector, wallet, and Jev do not mint it.

| Path | Who | Result |
| --- | --- | --- |
| No presented id | Broker `commitLineageStart` | New root, `epoch=1`, `campaign_id` = that id |
| Presented id in STATE | Broker lookup | Same work. No `randomUUID()` |
| Presented id missing | Refuse `unknown_lease` | No upsert. Not `lease_revoked` |

`handle_id` was already broker-allocated. This PR does the same for the root.

Not in this PR: HTTP `POST /lineage/start`, SWE-bench one-lease, L4 signatures, catalog child mint changes.
