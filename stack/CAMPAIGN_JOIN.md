<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Campaign join

**Field meanings, event names, and privacy:** [`TELEMETRY_CONTRACT.md`](./TELEMETRY_CONTRACT.md) (especially §9.3 and §10). This file is how the ledger tables correlate.

Halo SQL that already passed: [`../artifacts/ledger-share/LEDGER_EXTRACT.md`](../artifacts/ledger-share/LEDGER_EXTRACT.md).

---

## What this correlation is

One piece of work on the desk is one **campaign**. Its id is the **root lease id**.

Every later lease (turn child, sub-agent, catalog child) hangs off that root via `parent_lease_id`. The stored join key `campaign_id` is that root, copied onto rows so you do not have to walk the tree on every query.

A sub-agent's session presents its own lease, and its turn and catalog children hang off that lease, not off the root, with no wider envelope and no egress or AXIS capability the sub-agent's lease lacks. A revoke of the sub-agent's lease, or of the turn it was minted under, reaches all of its work. A sub-agent the model starts with `delegate` (`GAS_DELEGATE=on`) hangs off the turn that called it; its start and end are `axis.subagent.*` rows on that turn's lease, naming its session and lease. Sub-agents nest: a sub-agent's own sub-agent hangs off the sub-agent's turn, and its lease's `subagent_depth` is one more. The broker counts every lease minted as a sub-agent's (by `delegate` or by `spawn_subagent_session.sh`) against `GAS_DELEGATE_DEPTH`, `GAS_DELEGATE_MAX_CHILDREN` and `GAS_DELEGATE_MAX_LIVE`.

```
leases (tree)                    events / STATE / GPU (rows)
─────────────                    ───────────────────────────
root L-ROOT  ← campaign_id       session_start.campaign_id = L-ROOT
  └─ L-CHILD                     toolcall.campaign_id      = L-ROOT
       └─ …                      llm.request.campaign_id   = L-ROOT
                                 device_samples.campaign_id = L-ROOT  (after bind)
```

`lease_id` on a row is **who acted**. `campaign_id` is **which piece of work** that action belonged to. Several leases share one campaign. `identity.session` is the conversation, not a capability — do not use session as the campaign join.

The lease graph is authority. `campaign_id` is a derived copy of the root. `AXIS_CAMPAIGN_ID` is a claim, not the join.

## How to read the whole ledger

Open `AUDIT_DB`. Pick a campaign (the root `lease_id`, or `SELECT DISTINCT campaign_id FROM leases`). Then the same filter reads every table:

```sql
-- 1. The tree (authority)
SELECT lease_id, parent_lease_id, campaign_id, state, lease_epoch
FROM leases WHERE campaign_id = :c;

-- 2. What happened (tool + inference)
SELECT time, event, lease_id, campaign_id, session
FROM events WHERE campaign_id = :c ORDER BY id;

-- 3. Apply-once commands and the authority chain
SELECT command_id, op, lease_id, campaign_id FROM lease_commands WHERE campaign_id = :c;
SELECT time, op, lease_id, campaign_id FROM authority_history WHERE campaign_id = :c ORDER BY id;

-- 4. Accepted runs, shares, publish
SELECT handle_id, lease_id, campaign_id FROM handles WHERE campaign_id = :c;
SELECT writer_lease_id, name, campaign_id FROM envelopes WHERE campaign_id = :c;
SELECT grant_id, lease_id, campaign_id FROM publish_grants WHERE campaign_id = :c;

-- 5. Device utilization attributed to this campaign (NULL = unbound / idle)
SELECT time, lease_id, campaign_id, user, gpu_busy_percent, cpu_busy_percent, gpu_power_w
FROM device_samples WHERE campaign_id = :c ORDER BY id;
```

One campaign, one `WHERE campaign_id = :c`. That is the correlation.

Finer grain, still under that campaign:

| Want | Filter |
|------|--------|
| One actor | `lease_id` (child of the root) |
| One apply-once action | `command_id` |
| One accepted run | `handle_id` |
| One conversation | `identity.session` / `events.session` |
| One user turn’s GPU energy | `events` where `event='llm.request'` and `campaign_id`, plus `attributes.axis.turn` |

Do not collapse these. A campaign outlives a session. Several leases share a session.

Device ticks before a lease is bound have `campaign_id` NULL. They are still in the file; they are not part of a campaign until bind. `user` may be set anyway.

Event integrity is `data` + `prev_hash`. Device sample integrity is that table’s `data` + `prev_hash`. The `campaign_id` **column** is the join, not the proof. Events and `device_samples` both put `campaign_id` in JSON `data` as well.

## Invariant

**`campaign_id` is the root lease id.**

It is derived by walking `parent_lease_id` to the root. It is never taken from `AXIS_CAMPAIGN_ID`, wallet claims, or any other caller-provided field.

A presented `lease_id` that is not in `leases` is `unknown_lease`: keep that id on the refused row, set `campaign_id` NULL. Do not store the claim and do not emit `campaign_mismatch` (there is no derived root). Every non-NULL `campaign_id` is graph-derived.

On the unified daemon the turn child is minted at classify, before inference. `llm.request`, device samples, and `axis.toolcall` then share that child. `campaign_id` is still the root. `run` mints only if this turn has no child yet.

The lease graph remains the source of authority and lineage. Join columns are not evidence. Attestation re-reads event `data` and/or walks `leases.parent_lease_id`. There is no separate campaign-verifier.

## Integrity controls

### Claim mismatch

If a caller provides `AXIS_CAMPAIGN_ID` and it disagrees with the derived lease root:

- the broker **stores the derived value**
- records `axis.lineage.campaign_mismatch` (claimed vs derived)
- that event is the audit evidence of the claim

Dedup is an **in-process** set keyed by `(lease_id, claimed_value)`, so a changing claim still shows up. It is not a SQLite unique constraint; a process restart can emit the same pair again.

### Campaign drift

When minting under a parent:

- walk to the root
- if the parent’s stored `campaign_id` disagrees with that walk, refuse **`campaign_drift`**
- a child never inherits a corrupted parent campaign column

## Where it is materialized

`leases.campaign_id` is written at mint as the root lease id and is never updated.

| Table | Role of the column |
|---|---|
| `events` | indexed copy; **also** in JSON `data` on new rows (`prev_hash` hashes `data`) |
| `lease_commands` | join copy from the acting lease |
| `authority_history` | join copy; new rows also put `campaign_id` in that table’s chained `data` |
| `handles` | acting lease’s root |
| `envelopes` | writer lease’s root |
| `publish_grants`, `publish_exports` | from the lease row, not the caller |
| `device_samples` | in hashed `data`, copied to columns |

The value always comes from the lease graph, never from `AXIS_CAMPAIGN_ID`.

GPU/NPU telemetry remains observational and outside the authority graph. It does not mint, bind, or attest a lease. A caller-supplied campaign id is ignored; the sink derives `campaign_id` from the lease row.

The **standalone** inference proxy (`inference_plane/server.js`) has no lease graph. `run.sh` Stage 5 `llm.request` with empty `campaign_id` is that path. The device sampler and `llm.request` campaign stamp run on the **unified** daemon after the work-root binds.

Historical hashed payloads are not rewritten. Open backfills NULL join columns from existing lease lineage (and, for events, from `json_extract(data, …)` once). Pre-lineage rows stay NULL.

## Halo (2026-10-08, Strix Halo, overlay only)

| Check | Result |
|---|---|
| Lineage/GPU unit subset | **85/85** |
| Full `gateway/**/*.test.js` | 546 pass / 5 fail (`amd_rules` corpus, two publish-freeze tests, flask-5014) — unrelated |
| `platforms/halo/run.sh` `RUN_CC=0` | **12/13** (the 1 fail is the full unit-suite check). Functional stages passed |

These two notes are from that overlay run, when samples still lived in `gpu_samples` and attribution was columns-only. Current schema is `device_samples` with `lease_id` / `campaign_id` / `user` in `data`.

**Tool plane** (`artifacts/audit.db`): `axis.session_start` and `axis.toolcall` share `41243473-0807-41dc-8b36-5da3babd5c18`. Stage 5 `llm.request` has no lease (standalone proxy). No device sampler on that path, so no sample rows.

**Unified daemon** (`artifacts/lineage-gpu.db`, 1s sampler): `axis.session_start` and `llm.request` share `229f5199-d7fd-4fc4-8cc0-84857d070fbc`. GPU: early ticks unbound (`user=test`); after bind, ticks carry that root; sample chain ok.

## Aggregation example

```sql
SELECT campaign_id, lease_id, user,
       AVG(gpu_busy_percent), AVG(cpu_busy_percent), SUM(gpu_power_w * interval_s)
FROM device_samples
WHERE campaign_id IS NOT NULL
GROUP BY 1, 2, 3;
```

## Not this document

GPU is not authority. There is no second authority store. Historical `data` is not rewritten. Hash-chain verification is unchanged.
