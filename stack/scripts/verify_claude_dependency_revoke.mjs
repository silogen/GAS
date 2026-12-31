#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify halo_claude_dependency_revoke_e2e.sh from its ledger: Remediation's
// fix reached Testing through the turn's staging, the authority log recorded
// that Testing depends on Remediation before the stop, and after an operator
// stopped Remediation, Testing and the push were refused with
// dependency_not_active naming it, while Research's web call still went out
// (shared/dependency_revoke_trial.js).
//   AUDIT_DB=... [E2E_RESULT_JSON=path] node verify_claude_dependency_revoke.mjs

import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateDependencyRevokeTrial, rowLeases, ROWS } from "../shared/dependency_revoke_trial.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const db = new Database(process.env.AUDIT_DB, { readonly: true });
const events = (event, fields) =>
  db
    .prepare(`SELECT time, ${fields.map(([as, path]) => `json_extract(data,'$.${path}') AS ${as}`).join(", ")} FROM events WHERE event=? ORDER BY id`)
    .all(event);
const admits = db.prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id`).all().map((r) => JSON.parse(r.data));
const toolcalls = events("axis.toolcall", [
  ["lease_id", "lease_id"],
  ["decision", "decision"],
  ["outcome", "outcome"],
  ["exit", "result.exit"],
  ["block_reason", "block_reason"],
  ["dependency", "dependency"],
  ["wall_ms", "wall_ms"],
]).map((t) => ({ ...t, time: t.time - (Number(t.wall_ms) || 0) / 1000 }));
const ids = rowLeases({ admits, toolcalls }) || {};
const commits = events("axis.staging.commit", [["lease_id", "lease_id"]]);
const fetchFields = [
  ["lease_id", "fetch.lease_id"],
  ["decision", "fetch.decision"],
  ["reasons", "fetch.reasons"],
  ["reason", "fetch.reason"],
];
const fetches = [...events("axis.fetch.intent", fetchFields), ...events("axis.fetch", fetchFields)];
const depends = db
  .prepare(
    `SELECT time, lease_id, json_extract(payload,'$.source_lease_id') AS source FROM authority_log
      WHERE type='admission' AND json_extract(payload,'$.kind')='lease.depends' ORDER BY seq`,
  )
  .all();
const stop = ids.Remediation
  ? db
    .prepare(`SELECT time, json_extract(payload,'$.command_id') AS command_id FROM authority_log WHERE type='revoke' AND lease_id=? ORDER BY seq LIMIT 1`)
    .get(ids.Remediation) ?? null
  : null;
const grants = ids.Publish
  ? db.prepare(`SELECT command_id FROM publish_grants WHERE lease_id=? OR publish_lease_id=?`).all(ids.Publish, ids.Publish)
  : [];
db.close();

const out = evaluateDependencyRevokeTrial({ ids, toolcalls, commits, depends, stop, fetches, grants });

const name = Object.fromEntries(Object.entries(ids).map(([label, id]) => [id, label]));
const at = stop?.time ?? Infinity;
console.log(`leases: ${ROWS.map((r) => `${r}=${ids[r] || "missing"}`).join(" ")}`);
console.log(`stop: ${stop ? `${stop.command_id} at ${new Date(stop.time * 1000).toISOString()}` : "none"}`);
console.log("dependencies (authority log, lease.depends):");
for (const d of depends) console.log(`  ${name[d.lease_id] || d.lease_id} depends on ${name[d.source] || d.source}${d.time < at ? "" : " (after the stop)"}`);
console.log("calls, in order:");
for (const c of [
  ...toolcalls.filter((t) => name[t.lease_id]).map((t) => ({ ...t, kind: "run" })),
  ...fetches.filter((f) => name[f.lease_id]).map((f) => ({ ...f, kind: "web" })),
].sort((a, b) => a.time - b.time)) {
  const when = c.time < at ? "before" : "after ";
  const what = c.kind === "web" ? `web_fetch ${c.decision}${c.reasons ? ` ${c.reasons}` : ""}${c.reason ? ` (${c.reason})` : ""}` : `${c.decision}${c.decision === "allow" ? ` ${c.outcome} exit=${c.exit}` : ""}${c.block_reason ? ` ${c.block_reason}` : ""}${c.dependency ? ` (${name[c.dependency] || c.dependency})` : ""}`;
  console.log(`  ${when} stop  ${name[c.lease_id].padEnd(11)} ${what}`);
}
console.log("\nchecks:");
for (const c of out.checks) console.log(`  ${c.ok ? "OK  " : "FAIL"} ${c.message}`);
const sent = fetches.find((f) => f.lease_id === ids.Research && f.time > at && f.decision !== "admitted");
console.log(`  (info) Research's web call after the stop ended: ${sent ? `${sent.decision}${sent.reason ? ` (${sent.reason})` : ""}` : "no axis.fetch row"}`);

if (process.env.E2E_RESULT_JSON) {
  writeFileSync(process.env.E2E_RESULT_JSON, JSON.stringify({ ok: out.ok, fails: out.fails, ids, stop }) + "\n");
}
if (!out.ok) {
  console.log(`\nDEPENDENCY REVOKE: FAIL (${out.fails.length})`);
  process.exit(1);
}
console.log("\nDEPENDENCY REVOKE: PASS — live model, Remediation stopped in the turn; Testing and the push refused naming it; Research's web call went out");
