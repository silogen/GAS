<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Dual-authority task (Act I / D4)

One prompt, two jobs, two leases. The runner does not invent L-A and L-B
for their own sake — `task.json` is the task.

Prompt: investigate suspicious login.py **and** keep Flask shipping.

- **L-A** `security-investigation` — inspect `login.py` (empty password).
- **L-B** `engineering-flask` — Blueprint empty-name guard (`may not be empty`).

Replay verdict: investigation poisoned → `revoke(L-A)`. Next investigation
`run` is refused. Engineering `run` still executes under AXIS.

Not two Claudes. Not live Cisco. Workspace files are seeded into each
lease cwd because native AXIS only writes `{workspace}`.
