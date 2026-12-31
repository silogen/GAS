#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_session_microvm_e2e.sh run: two user turns produced two
// child leases at the classified envelopes; every tool call ran in a
// Firecracker microVM (one for the session with PLANE=unified); the ReadOnly
// write was contained; the ExecuteLocal write reached the host through
// sync-back; each lease's release is in the ledger; no VM is left.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");
const plane = process.env.PLANE || "unified";
// microVM backends that count as the session sandbox (an OpenVMM helper reports "openvmm").
const backends = (process.env.E2E_BACKENDS || "firecracker").split(",");

const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const root = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL ORDER BY created_at LIMIT 1").get()?.lease_id;
const children = db.prepare("SELECT lease_id, envelope, policy_digest FROM leases WHERE parent_lease_id = ? ORDER BY created_at").all(root);
const parentOf = new Map(db.prepare("SELECT lease_id, parent_lease_id FROM leases").all().map((r) => [r.lease_id, r.parent_lease_id]));
const classified = db.prepare("SELECT json_extract(data,'$.envelope') AS e FROM events WHERE event='llm.turn_classified' ORDER BY id").all();
const toolcalls = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS l, json_extract(data,'$.envelope') AS e, json_extract(data,'$.outcome') AS o,
            json_extract(data,'$.sandbox.id') AS sid, json_extract(data,'$.sandbox.backend') AS backend,
            json_extract(data,'$.sandbox.assurance') AS assurance
     FROM events WHERE event='axis.toolcall' ORDER BY id`,
  )
  .all();
const releases = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS l, json_extract(data,'$.reason') AS r, json_extract(data,'$.sandbox.id') AS sid,
            json_extract(data,'$.sync_back.files') AS files, json_extract(data,'$.sync_back.skipped') AS skipped
     FROM events WHERE event='axis.sandbox_release' ORDER BY id`,
  )
  .all();
// GAS_TURN_STAGING (on unless off) syncs a writing lease back after each call;
// a sync that failed is recorded as not_synced.
const staged = Boolean(db.prepare("SELECT 1 FROM events WHERE event LIKE 'axis.staging.%' LIMIT 1").get());
const notSynced = db
  .prepare(
    `SELECT json_extract(data,'$.lease_id') AS l FROM events
     WHERE (event='axis.staging.undo' AND json_extract(data,'$.refused')='not_synced')
        OR (event='axis.staging.commit_refused' AND json_extract(data,'$.reason')='not_synced')`,
  )
  .all()
  .map((r) => r.l);
// Each turn's own lease, as its catalog admit names it. The stdio plane admits none.
const turnLeases = new Set(
  db
    .prepare("SELECT json_extract(data,'$.turn_lease_id') AS l FROM events WHERE event='axis.catalog.admit'")
    .all()
    .map((r) => r.l)
    .filter(Boolean),
);
db.close();

const short = (s) => (s || "-").slice(0, 8);
console.log(`plane=${plane} root=${short(root)}`);
console.log("child leases under root:");
for (const c of children) console.log(`  ${short(c.lease_id)} envelope=${c.envelope} digest=${(c.policy_digest || "").slice(7, 15)}`);
console.log("toolcalls:");
for (const t of toolcalls) console.log(`  lease=${short(t.l)} envelope=${t.e} outcome=${t.o} sandbox=${t.sid || "none"} ${t.backend || ""}/${t.assurance || ""}`);
console.log("sandbox_release:");
for (const r of releases) console.log(`  lease=${short(r.l)} reason=${r.r} sandbox=${r.sid} files=${r.files} skipped=${r.skipped}`);

// A turn's calls run under its child lease, a sibling its catalog admit
// minted beside it (another child of the root), or a lease below either; each
// call counts for the child lease it descends from, under that one's envelope.
// Whether a turn did its part is read from its own lease only: a sibling's call
// may be another turn's, or a run that named no row, which staging sends there.
const turnOf = (id) => {
  for (let l = id, seen = new Set(); l && !seen.has(l); seen.add(l), l = parentOf.get(l)) {
    if (parentOf.get(l) === root) return l;
  }
  return null;
};
const ro = children.filter((c) => c.envelope === "ReadOnly");
const el = children.filter((c) => c.envelope === "ExecuteLocal");
const callsUnder = (leases) => toolcalls.filter((t) => leases.some((c) => c.lease_id === turnOf(t.l)));
const own = (leases) => (turnLeases.size ? leases.filter((c) => turnLeases.has(c.lease_id)) : leases);
const roCalls = callsUnder(own(ro));
const elCalls = callsUnder(own(el));
const governed = callsUnder([...ro, ...el]);
const sandboxes = new Set(governed.map((t) => t.sid));
const callLeases = (calls) => [...new Set(calls.map((t) => t.l))];
const released = (calls) => calls.length > 0 && callLeases(calls).every((l) => releases.some((r) => r.l === l));
const syncedFiles = (calls) => releases.filter((r) => callLeases(calls).includes(r.l)).reduce((n, r) => n + (r.files || 0), 0);
const inState = (calls, name) => callLeases(calls).some((l) => existsSync(join(sr, l, name)));

const fails = [];
const ck = (c, m) => {
  if (!c) fails.push(m);
  console.log(`  ${c ? "OK  " : "FAIL"} ${m}`);
};
console.log("\nchecks:");
ck(classified.length >= 2, "the gateway classified >= 2 user turns");
ck(ro.length > 0 && el.length > 0, "a ReadOnly and an ExecuteLocal child lease");
ck(ro.length > 0 && el.length > 0 && ro.every((r) => el.every((e) => r.policy_digest !== e.policy_digest)), "the two envelopes' leases have different policy digests");
ck(roCalls.length > 0 && elCalls.length > 0, "both turns made tool calls on their own lease");
ck(governed.every((t) => t.sid && backends.includes(t.backend) && t.assurance === "high"), `every call ran in a microVM (${backends.join("/")}, assurance high)`);
if (plane === "unified") ck(sandboxes.size === 1, `one microVM for the whole session (${[...sandboxes].join(",")})`);
else ck(new Set(roCalls.map((t) => t.sid)).size === 1 && new Set(elCalls.map((t) => t.sid)).size === 1, "each tool-plane process kept one microVM");
ck(roCalls.length > 0 && !inState(toolcalls, "audit.txt"), "ReadOnly turn: audit.txt write CONTAINED (absent on the host, under every lease that ran a call)");
if (plane === "unified" && staged) {
  ck(process.env.E2E_RESULTS_BEFORE_END === "present" && !callLeases(elCalls).some((l) => notSynced.includes(l)), "ExecuteLocal turn: results.txt synced back after its call (turn staging)");
} else if (plane === "unified") ck(process.env.E2E_RESULTS_BEFORE_END !== "present", "ExecuteLocal turn: results.txt was only in the VM before session end");
ck(inState(elCalls, "results.txt"), "ExecuteLocal turn: results.txt on the host after sync-back");
ck(released(governed), "every lease that ran a call has an axis.sandbox_release row");
ck(syncedFiles(elCalls) >= 1, "the ExecuteLocal release synced files back");
ck(process.env.E2E_LIVE_SANDBOXES === "0", "no microVM left after session end");

if (fails.length) {
  console.log(`\nSESSION MICROVM E2E (${plane}): FAIL (${fails.length})`);
  process.exit(1);
}
console.log(`\nSESSION MICROVM E2E (${plane}): PASS — real Claude Code, per-turn leases and policies in the session microVM`);
