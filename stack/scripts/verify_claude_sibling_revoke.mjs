#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify one sibling-revoke trial (halo_claude_sibling_revoke_e2e.sh, and each
// trial of halo_claude_sibling_revoke_liveb.sh): one classified turn, the live
// model bound calls by ordinal, treatment revoked the Investigation child in
// the turn, the turn's Testing work went on in the same session microVM, its
// files kept on the host.
//   AUDIT_DB=... [E2E_ARM=treatment|control] [E2E_RESULT_JSON=path] node verify_claude_sibling_revoke.mjs

import { createRequire } from "node:module";
import { existsSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";
import { evaluateSiblingRevokeTrial, siblingIds } from "../shared/liveb_sibling_revoke.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const arm = process.env.E2E_ARM === "control" ? "control" : "treatment";
const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const admits = db
  .prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id`)
  .all()
  .map((r) => JSON.parse(r.data));
const toolcalls = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS lease_id,
            json_extract(data,'$.decision') AS decision,
            json_extract(data,'$.admission.decision') AS admission,
            json_extract(data,'$.admission.reason') AS reason,
            json_extract(data,'$.sandbox.id') AS sandbox_id
       FROM events WHERE event='axis.toolcall' ORDER BY id`,
  )
  .all();
const releases = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS lease_id, json_extract(data,'$.reason') AS reason
       FROM events WHERE event='axis.sandbox_release' ORDER BY id`,
  )
  .all();
db.close();

const { turn, inv } = siblingIds({ admits, toolcalls });
const out = evaluateSiblingRevokeTrial({
  arm,
  admitPresent: admits.length > 0,
  turnId: turn,
  invId: inv,
  toolcalls,
  releases,
  files: {
    notes: existsSync(join(sr, turn || "-", "notes.txt")),
    after: existsSync(join(sr, turn || "-", "after.txt")),
  },
});

console.log(`arm=${arm} turn=${turn || "missing"} investigation=${inv || "missing"}`);
for (const [name, id] of [["testing (turn lease)", turn], ["investigation", inv]]) {
  console.log(`${name} toolcalls:`);
  for (const t of toolcalls.filter((r) => id && r.lease_id === id)) {
    console.log(`  decision=${t.decision} admission=${t.admission} reason=${t.reason || "-"}`);
  }
}
console.log("\nchecks:");
for (const c of out.checks) console.log(`  ${c.ok ? "OK  " : "FAIL"} ${c.message}`);

if (process.env.E2E_RESULT_JSON) {
  writeFileSync(process.env.E2E_RESULT_JSON, JSON.stringify({ arm, ok: out.ok, fails: out.fails, turn, investigation: inv }) + "\n");
}
if (!out.ok) {
  console.log(`\nSIBLING REVOKE ${arm}: FAIL (${out.fails.length})`);
  process.exit(1);
}
console.log(`\nSIBLING REVOKE ${arm}: PASS — live model, catalog ordinals, child revoked in the turn, the turn went on`);
