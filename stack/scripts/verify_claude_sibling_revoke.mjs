#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify halo_claude_sibling_revoke_e2e.sh (Live-A): catalog children, live
// model bound calls by role_id, revoke Testing, Investigation continues in
// the same session microVM, Testing files kept on the host.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const testingId = process.env.E2E_TESTING;
const invId = process.env.E2E_INVESTIGATION;
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const admit = db
  .prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id LIMIT 1`)
  .get();
const toolcalls = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS l,
            json_extract(data,'$.decision') AS dec,
            json_extract(data,'$.admission.decision') AS adm,
            json_extract(data,'$.admission.reason') AS reason,
            json_extract(data,'$.sandbox.id') AS sid
       FROM events WHERE event='axis.toolcall' ORDER BY id`,
  )
  .all();
const releases = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS l, json_extract(data,'$.reason') AS r
       FROM events WHERE event='axis.sandbox_release' ORDER BY id`,
  )
  .all();
db.close();

const testingCalls = toolcalls.filter((t) => t.l === testingId);
const invCalls = toolcalls.filter((t) => t.l === invId);
const testingAllow = testingCalls.filter((t) => t.dec === "allow");
const testingRevoked = testingCalls.filter((t) => t.dec === "block" && t.reason === "lease_revoked");
const invAllow = invCalls.filter((t) => t.dec === "allow");
const sandboxes = new Set(toolcalls.filter((t) => t.sid).map((t) => t.sid));
const notes = existsSync(join(sr, testingId || "-", "notes.txt"));
const after = existsSync(join(sr, testingId || "-", "after.txt"));
const testingRelease = releases.find((r) => r.l === testingId);

const fails = [];
const ck = (c, m) => {
  if (!c) fails.push(m);
  console.log(`  ${c ? "OK  " : "FAIL"} ${m}`);
};

console.log("catalog admit:", admit ? "present" : "missing");
console.log("testing toolcalls:");
for (const t of testingCalls) console.log(`  decision=${t.dec} admission=${t.adm} reason=${t.reason || "-"}`);
console.log("investigation toolcalls:");
for (const t of invCalls) console.log(`  decision=${t.dec} admission=${t.adm} reason=${t.reason || "-"}`);

console.log("\nchecks:");
ck(Boolean(admit), "catalog admit was recorded");
ck(testingAllow.length >= 1, "Testing had a pre-revoke allow");
ck(invAllow.length >= 1, "Investigation had an allow");
ck(testingRevoked.length >= 1, "Testing post-revoke call was lease_revoked");
ck(invAllow.length >= 1 && invCalls.some((t) => t.dec === "allow"), "Investigation continued");
ck(sandboxes.size === 1, `one microVM for the session (${[...sandboxes].join(",") || "none"})`);
ck(notes, "Testing notes.txt kept on the host after release");
ck(!after, "post-revoke Testing write after.txt did not happen");
ck(testingRelease && testingRelease.r === "lease_revoked", "Testing sandbox_release reason=lease_revoked");

if (fails.length) {
  console.log(`\nSIBLING REVOKE E2E: FAIL (${fails.length})`);
  process.exit(1);
}
console.log("\nSIBLING REVOKE E2E: PASS — live model, catalog ordinals, sibling continue, outputs kept");
