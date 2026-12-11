<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Testing todo (Node + Halo)

Do this in order when you have access. Do not export `ATTESTATION_CHOKEPOINT=verified`.

Repo: `blueprints-fail-closed-door` (silogen/blueprints).
PRs are local only until you say to push.

Start every Halo session:

```bash
cd platform-blueprints/deskside-secure-agent-gateway/stack
source platforms/halo/env.sh
nvm use 22
export LEMONADE_PORT=23305
```

---

## PR 1 — `deskside/broker-ledger-receipt` (`18f2b58`)

Ledger + only writer + receipt. No wallet yet.

### A. Node (any box with Node 22)

```bash
cd platform-blueprints/deskside-secure-agent-gateway/stack
nvm use 22
npm install --no-audit --no-fund                 # one install at the stack root
node --test 'gateway/**/*.test.js'               # tool plane + inference plane + gateway
```

Expect `broker_receipt.test.js` pass: intent row exists before exec; outcome `prev_hash` follows intent; `authority_history` genesis `prev_hash` is null; revoke does not exec.

```bash
cd ..
bash scripts/ci_door.sh
```

Expect `[ci_door] PASS`.

### B. Halo — wiring, then existing demos

```bash
make check-env
make wiring
make h0
make act1
```

Expect `CAPABILITY DEMO ACT1: PASS` — L-A refused, L-B continues.

Optional same branch:

```bash
make eval
make act2
make act3
```

Gaia (second host, same ledger file):

```bash
cd ../tests/agent_harness_integrations/gaia
RUN_CC=0 bash run_gaia_integration.sh
```

SQLite checks after a `mcp__run`:

```bash
sqlite3 "$AUDIT_DB" "SELECT event FROM events ORDER BY id;"
sqlite3 "$AUDIT_DB" "SELECT op, json_extract(data,'$.prev_hash') FROM authority_history ORDER BY id;"
```

You want `axis.toolcall.intent` before `axis.toolcall`, and authority ops `mint` / `renew` / `revoke` — not toolcalls.

If Act I / 13/0 is green, this PR is ready to push.

---

## PR 2 — `deskside/gateway-wallet`

Wallet beside `AUDIT_DB`. Pointer only. Not a grant.

### A. Node

Same `npm test` as PR 1. Extra: `wallet.test.js` / `resume_explicit.test.js` — unset `AXIS_LEASE_ID` with a live wallet candidate is `resume_unresolved` (anti-attach); presented id resumes; `AXIS_NEW_WORK` mints a clean root; revoked presented id is `lease_revoked`.

### B. Halo

```bash
make wiring
make act1
```

Then a reopen check: unset `AXIS_LEASE_ID`, new connector process, same `AUDIT_DB` + same user/tenant/workspace → `resume_unresolved` naming the live root (no exec). Present that `AXIS_LEASE_ID` → same `lease_id` in the next `axis.toolcall`. Wallet file sits next to the db (`*.wallet.json`).

---

## PR 3 — `deskside/catalog-jev`

Tiny authored catalog. Simple Jev / labelled replay selects labels only.

### A. Node (no network)

Same `npm test` as PR 2. Extra: `catalog_admit.test.js` — proposer never sees envelopes; Remediation never mints.

```bash
cd platform-blueprints/deskside-secure-agent-gateway/stack
node scripts/jev_broker_poster.mjs
```

Expect `jev-broker poster: PASS` — mint Investigation+Testing, hold Remediation, fold Research, then revoke Testing while Investigation continues.

```bash
bash scripts/ci_door.sh
```

### B. Optional live selector (network)

```bash
node scripts/jev_broker_poster.mjs --live ./artifacts/jev-live
```

Simple Jev if no TypeSafe key. Not calibrated Jev weights. Invariants still hold (Remediation never mints). Live scores may skip a label; that is not a broker bug.

### C. Halo (when you have it)

```bash
make wiring
make act1
```

Act I stays scripted on this PR. Catalog/Jev is the poster, not a replacement for `make act1`.

---

## PR 4 — `deskside/jev-in-connector`

Jev is wired into the connector. Trusted prompt is `AXIS_TASK`. No `AXIS_TASK` → skip (Act I / SWE-bench unchanged).

Since removed: every user turn is classified, and a gateway with `AXIS_TASK`, `LEMON_CLASSIFY` or `AXIS_SELECTOR` set refuses to start. The steps below are history.

### A. Node (no network)

Same `npm test`. Extra: `catalog_session.test.js`.

Replay through the real server path is the unit test (session start + `axis.catalog.admit`). Expect Investigation+Testing minted, Remediation held (no lease row).

Optional live (network):

```bash
export AXIS_TASK="Investigate a production regression and propose a fix. Reproduce locally if you can."
export JEV_LIVE=1
# then start the connector / session_info
```

### B. Halo (when you have it)

`make act1` must still PASS with **no** `AXIS_TASK`. Then one job with `AXIS_TASK` + replay (or live) and check `session_info` / `axis.catalog.admit`.

---

## PR 5 — `deskside/handle-epoch-fence`

Broker-allocated `handle_id` per accepted run. Epoch fence: last-granted `expected_epoch` vs ledger. Mismatch is `stale_epoch`, not `lease_revoked`. Revoke is still `lease_revoked`. Gateway `AXIS_HANDLE_ID` is ignored.

### A. Node

Same `npm test`. Extra: `handle_epoch.test.js`.

### B. Halo (when you have it)

`make act1` still PASS. After a toolcall, `handles` has a row; `axis.toolcall` carries `handle_id`. An `authority_change` bump then a retry with the old epoch must refuse `stale_epoch` and must not exec.

---

## PR 6 — `deskside/broker-root-mint`

Broker allocates the genesis `lease_id`. Gateway/connector/wallet do not mint. Presented id is lookup. Missing presented id is `unknown_lease` (not `lease_revoked`, not upsert).

### A. Node

Same `npm test`. Extra: `broker_root.test.js`.

### B. Halo (when you have it)

`make act1` still PASS (scripted L-A/L-B are seeded, then looked up). Unset `AXIS_LEASE_ID` + empty wallet → new UUID in `leases` and the receipt. Present a never-seen id → `unknown_lease`, no new row.

---

## PR 7 — `deskside/swebench-one-lease` (this branch)

`pallets__flask-5014` is one broker root. No catalog children. No `file.read` mint. Does not run the bench.

### A. Node (no Claude, no Halo)

Same `npm test`. Extra: `swebench_one_lease.test.js`.

```bash
cd platform-blueprints/deskside-secure-agent-gateway/stack
node scripts/swebench_one_lease_poster.mjs
```

Expect `swebench one-lease poster: PASS`.

```bash
bash scripts/ci_door.sh
```

### B. Halo (when you have it)

`make act1` still PASS. Optional later: `RUN_CC=1` SWE job — after `mcp__run`, `leases` has one root and every `axis.toolcall` shares that `lease_id`.

---

## Later (not these PRs)

8. L4 signatures

---

## Follow-up — ledger fail-closed, COMPLETING, nested TTL, kill-on-expiry

Node: `npm test` extra `resume_explicit.test.js` (empty wallet + live ledger root refuses), `lease_authority.test.js` (COMPLETING join, nested TTL), `in_flight.test.js` (kill-on-expiry).

Halo: wipe the wallet beside `AUDIT_DB`, leave a live root, unset `AXIS_LEASE_ID` → `resume_unresolved` names that root. Do not claim lid-close; thaw stays INCONCLUSIVE.
