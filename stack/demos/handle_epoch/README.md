<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Handle + epoch fence

`handle_id` names one accepted run. `lease_id` names the work. Epoch is the
generation of authority on that node.

| Case | Reason | AXIS |
| --- | --- | --- |
| `expected_epoch` ≠ ledger epoch, lease still ACTIVE | `stale_epoch` | no |
| lease DRAINING / REVOKED / parent not live | `lease_revoked` | no |
| match + ACTIVE | admit + new handle | yes |

After `stale_epoch`, re-obtain a grant (lookup / resume), then submit under
that generation. Do not GET current epoch and echo it on the same submit.
Gateway must not mint `handle_id`.
