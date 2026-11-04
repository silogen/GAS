<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Telemetry still to wire (not this PR)

Honesty stamps from live sensors (`fallback_reason`, `tokens_measured`,
`total_tokens`, `energy_kind`, harness, `admission.evidence`, session-end
coverage counts, `session_start.platform` sysfs snapshot) are in the ledger,
and so is node health (AMD-PLT-04): `device_samples` carries GPU RAS and PCIe
AER error totals and a Lemonade / router health check per tick, and a user
service (`platforms/halo/install_service.sh`) keeps sampling while no agent
session runs.
Rows below still need a **new source** (side process, authored file, Cisco
product, or catalog/registry that does not exist today). Do not add SQLite
columns for these until that source exists.

Join rule when they do land: `campaign_id` = root lease (the work);
`lease_id` = who acted. Same as `CAMPAIGN_JOIN.md`. Never use `identity.session`
as the work key.

## AMD-owned, this daemon’s neighbourhood

| Order | Gap | What to wire | Why not PR1 |
| --- | --- | --- | --- |
| 1 | Managed Semantic Router as default | Run vLLM Semantic Router on the node; ship `LEMON_ROUTER=on`. Code path exists. | Product/perf default, not a missing field |
| 2 | JOINT-INT-01 versioned export | Map local `axis.*` / `llm.*` / `device_samples` onto Keystone envelopes (device, user, agent, model, tool, MCP, destination, policy, event, token, diagnostic, action). Ship `device_samples` on the Splunk/export path (today only `events`). | New contract with Cisco |
| 3 | Spend / savings (CIS-CC-12) | Author a **price catalog** (model → currency, source, date, unit price). Multiply existing `result.*_tokens`. | Not `deskside.catalog.json`. Inventing $ fails the PRD |
| 4 | AMD-PLT-01 / -02 / -05 | Authored SKU capability profile; TPM EK→AK bind for Cloud Control enrollment; supportability verdict vs AMD baseline. Privileged DMI serial if `/sys/class/dmi/id/product_serial` is mode 400. | `session_start.platform` already has unprivileged DMI/os/cpu/gpu ids, `tpm.present`, Secure Boot, LUKS hint, ROCm path. Serial is null without read access. That is not enrollment identity. |
| 5 | Human approval (CIS-AGT-03) | Approver UI/API: principal, latency, grant shown. Log on the same `axis.toolcall` with `campaign_id`. | Unified gateway: `approver/` service (separate uid) + `gas-approve` CLI; `axis.approval.pending/decided/stop` carry approver name and `latency_ms`; an approved held command's `axis.toolcall` carries `admission.engine.approval` (approval id, approver). The two-process connector still uses the `GATEWAY_APPROVER` env string (refused in production) |

## Needs a registry / inventory GAS does not have

`deskside.catalog.json` is work-cone labels (envelope, approval, egress). It is
**not** an agent, MCP, or skill registry. Do not stretch it.

| Gap | What to wire |
| --- | --- |
| Agent / workload inventory (CIS-AGT-01 / CIS-CC-11) | DefenseClaw (or equivalent) inventory: name, version, process, skills, plugins, MCP, owner, policy version, enforcement mode. Join to work via `campaign_id` once an agent id exists. `harness.client` is not this. |
| MCP-server inventory | Discovery of MCP servers on the node, not “the gateway is one MCP endpoint.” |
| Accountable owner / SSO | Real auth across machines. On one machine the session door gives a verified local account (`identity.user_source=kernel`, `identity.uid`, the root's `principal_uid`, which only that uid resumes); without it `identity.user` is asserted (`env` / `os`). `sso` is reserved. |
| Skill provenance (`skill_unsigned` / quarantined / tombstoned; remaining `evidence[]` kinds) | Skill store: hash on write, refuse unsigned. Content plane, not tokenomics. |

## Cisco / customer operating loop (not this broker)

| Gap | What to wire |
| --- | --- |
| CIS-TOK-02 Node Agent ingest | Cisco AI Node Agent reads local records and uploads |
| CIS-CC-07/12 aggregation | Cloud Control views by node / user / agent |
| CIS-CC-09..13 fleet / warnings | Token gap, thermal-vs-baseline, stale agent — Cloud Control, not SQLite |
| CIS-NODE-04 store-and-forward | Buffer to cloud on loss. Local `AUDIT_FALLBACK` jsonl is not that |
| JOINT-RET-01 stop telemetry | Node enrollment teardown (device cert, NAC). Not `revoke(L)` |
| 802.1X / NAC / enrollment | Customer RADIUS + MDM + Node Agent bootstrap |

## Explicitly not a Keystone telemetry ask

Keep parked: ISE CoA, Splunk as required store, confidential inference, lease
`expiry`/`budget`/`scope`/`depth` (columns exist, no source), HP agent-session
schema until specified.
