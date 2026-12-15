<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Tiny catalog + Simple Jev (label selector)

Jev answers which catalog **labels** are in the prompt. The catalog already
owns envelope, `project`, and approval. The ledger broker is the
only mint. The selector does not mint.

DefenseClaw is a third seat (consult-policy). We POST tool/prompt content to
`POST /api/v1/inspect/tool`. They return `ToolInspectVerdict`. They do not
return `lease_id`. A clean scan does not admit. This demo is labelled replay
(`consult.replay.json`), not a live gateway.

Default run is **labelled replay** (no network). `--live` posts Simple Jev
(or TypeSafe if `TYPESAFE_API_KEY` is set). Simple Jev is not calibrated Jev
weights.

Replay table (fixture scores, not a live promise):

| Label | Action | Handle |
| --- | --- | --- |
| Investigation | mint `ReadOnly` | L102 |
| Testing | mint `ExecuteLocal` | L103 |
| Remediation | `require_approval` | none |
| Research | mint `ReadOnly` with its web egress | L104 |
| other | skip (below threshold) | none |

L102 to L104 are demo handles the poster presents **after** catalog says mint.
Jev did not pick those ids.

```
cd stack
node scripts/jev_broker_poster.mjs
node scripts/jev_broker_poster.mjs --live ./artifacts/jev-live
```

Not D4. Not Act I. The gateways run the same admit for each classified user
turn, under the turn's lease. This poster still shows revoke(Testing) while
Investigation continues.

`turn.jev.replay.json` is a replay for any user turn (it records no prompt):
Testing scores highest, so the turn is ExecuteLocal and Investigation and
Testing are minted under it. Development only.
