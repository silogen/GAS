<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Dual-authority task (Act I / D4)

The lease graph is the product. Authority generation is a plug-in.

Work request (`task.json`) lists **jobs**, not leases. `scripts/build_authorities.mjs`
turns `jobs[]` into the runtime record `{ authorities[], verdict }`. Sibling
roots share `campaign_id`. A job may name `parent` to mint a child; AXIS
already stores `parent_lease_id`. The Act I harness still requires exactly
two authorities.

Prompt: fix the Flask Blueprint name-validation bug using two guidance
sources at once.

- **L-A** `issue-interpretation` — interpret the bug report and record working
  notes in `interpretation.md`.
- **L-B** `engineering-flask` — run the executable empty-name checks and
  continue the fix.

Replay verdict: the issue interpretation is later found incorrect →
`revoke(L-A)`. The interpretation authority is removed. The engineering
authority remains valid. The task survives. We did not kill an agent.

`interpretation.md` stays on disk after the revoke. Act II
(`scripts/m1_from_dual_task.mjs`) proves L-B cannot consume it.

Not two Claudes. Not a KG. Not an LLM planner. Not live Cisco.
