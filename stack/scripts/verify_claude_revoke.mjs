#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_revoke_e2e.sh run: the child's pre-revoke call is
// admitted, its post-revoke call is refused (lease_revoked), and the refused
// call's side effect never happened.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const CHILD = process.env.E2E_CHILD;
const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const rows = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id')            AS l,
            json_extract(data,'$.decision')             AS dec,
            json_extract(data,'$.admission.decision')   AS adm,
            json_extract(data,'$.admission.reason')      AS reason,
            json_extract(data,'$.outcome')              AS o
       FROM events WHERE event='axis.toolcall'
        AND json_extract(data,'$.lease_id') = ? ORDER BY id`,
  )
  .all(CHILD);
db.close();

console.log("child toolcalls (in order):");
for (const r of rows) console.log(`  decision=${r.dec} admission=${r.adm} reason=${r.reason || "-"} outcome=${r.o}`);

const admitted = rows.filter((r) => r.dec === "allow");
const refused = rows.filter((r) => r.dec === "block" && r.reason === "lease_revoked");
const afterFile = existsSync(join(sr, CHILD, "after.txt"));
const beforeFile = existsSync(join(sr, CHILD, "before.txt"));

const fails = [];
const ck = (c, m) => { if (!c) fails.push(m); console.log(`  ${c ? "OK  " : "FAIL"} ${m}`); };
console.log("\nchecks:");
ck(admitted.length >= 1, "a pre-revoke governed call was admitted (allow)");
ck(beforeFile, "pre-revoke write (before.txt) succeeded");
ck(refused.length >= 1, "a post-revoke call was REFUSED with reason=lease_revoked");
ck(!afterFile, "post-revoke side effect (after.txt) did NOT happen");

if (fails.length) { console.log(`\nREVOKE E2E: FAIL (${fails.length})`); process.exit(1); }
console.log("\nREVOKE E2E: PASS — real agent: revoke stopped the next governed call, preserved the prior work");
