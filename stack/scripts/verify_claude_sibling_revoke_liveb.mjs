#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify one Live-B trial (halo_claude_sibling_revoke_liveb.sh): one Claude
// conversation (--resume), catalog ordinals, treatment or control.

import { createRequire } from "node:module";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";
import {
  conversationIdFromClaudeJson,
  evaluateSiblingRevokeTrial,
} from "../shared/liveb_sibling_revoke.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const arm = process.env.E2E_ARM === "control" ? "control" : "treatment";
const testingId = process.env.E2E_TESTING;
const invId = process.env.E2E_INVESTIGATION;
const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const turn1Text = process.env.E2E_TURN1_JSON
  ? readFileSync(process.env.E2E_TURN1_JSON, "utf8")
  : "";
const turn2Text = process.env.E2E_TURN2_JSON
  ? readFileSync(process.env.E2E_TURN2_JSON, "utf8")
  : "";
const conversation = {
  turn1: conversationIdFromClaudeJson(turn1Text),
  turn2: conversationIdFromClaudeJson(turn2Text),
};

const db = new Database(process.env.AUDIT_DB, { readonly: true });
const admit = db
  .prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id LIMIT 1`)
  .get();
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
    `SELECT json_extract(data,'$.lease_id') AS lease_id,
            json_extract(data,'$.reason') AS reason
       FROM events WHERE event='axis.sandbox_release' ORDER BY id`,
  )
  .all();
db.close();

const out = evaluateSiblingRevokeTrial({
  arm,
  admitPresent: Boolean(admit),
  testingId,
  invId,
  toolcalls,
  releases,
  files: {
    notes: existsSync(join(sr, testingId || "-", "notes.txt")),
    after: existsSync(join(sr, testingId || "-", "after.txt")),
  },
  conversation,
});

console.log(`arm=${arm}`);
console.log(`claude conversation turn1=${conversation.turn1 || "missing"} turn2=${conversation.turn2 || "missing"}`);
console.log("testing toolcalls:");
for (const t of toolcalls.filter((r) => r.lease_id === testingId)) {
  console.log(`  decision=${t.decision} admission=${t.admission} reason=${t.reason || "-"}`);
}
console.log("investigation toolcalls:");
for (const t of toolcalls.filter((r) => r.lease_id === invId)) {
  console.log(`  decision=${t.decision} admission=${t.admission} reason=${t.reason || "-"}`);
}
console.log("\nchecks:");
for (const c of out.checks) console.log(`  ${c.ok ? "OK  " : "FAIL"} ${c.message}`);

const resultPath = process.env.E2E_RESULT_JSON;
if (resultPath) {
  writeFileSync(
    resultPath,
    JSON.stringify({
      arm,
      ok: out.ok,
      fails: out.fails,
      conversation,
    }) + "\n",
  );
}

if (!out.ok) {
  console.log(`\nLIVE-B ${arm}: FAIL (${out.fails.length})`);
  process.exit(1);
}
console.log(`\nLIVE-B ${arm}: PASS — one conversation, catalog ordinals`);
