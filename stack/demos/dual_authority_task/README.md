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

Prompt: review a suspicious authentication change in `login.py` **while**
continuing the Flask Blueprint name-validation fix.

- **L-A** `security-review` — review authentication behavior and produce findings.
- **L-B** `engineering-flask` — continue Blueprint validation work.

Replay verdict: security findings later judged unreliable → `revoke(L-A)`.
Review authority is removed. Engineering authority remains valid. The
task survives. We did not kill an agent.

Not two Claudes. Not a KG. Not an LLM planner. Not live Cisco.
