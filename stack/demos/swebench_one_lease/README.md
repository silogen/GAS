<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# PR 7 — SWE-bench is one lease

`pallets__flask-5014` is one work identity on the same broker path as Act I. It is not a catalog of `file.read` / `web.search`, and it is not Investigation+Testing+Remediation children.

| Question | Answer |
| --- | --- |
| Who allocates the root? | Broker (`commitLineageStart`). Runner does not set `AXIS_LEASE_ID`. |
| What is `instance_id`? | Task name. Not `lease_id`. |
| Jev / catalog? | Off. No catalog children. |
| Two `mcp__run`? | Same `lease_id`. New `handle_id` each run. |
| Other workspace? | Other work (other root). |

Not in this PR: running the bench, L4 signatures, Halo.
