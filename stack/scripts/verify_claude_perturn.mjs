#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_perturn_e2e.sh run: two user turns produced two distinct
// child leases under the root, at the classified envelopes, each with its own
// policy digest; and the tool calls enforced (ReadOnly write contained,
// ExecuteLocal write succeeded). A missing audit.txt counts as contained only if
// the agent attempted the write and readonly_probe.mjs shows AXIS runs that same
// ReadOnly policy and refuses workspace writes under it.
//
// A turn's calls are the ones under its child: on the child itself, or on the
// catalog lease the turn minted below it for a role the call claims (run's
// `authority`). A call on the root belongs to no turn.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";
import { probeReadOnlyPolicy } from "./readonly_probe.mjs";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const ROOT =
  process.env.E2E_ROOT ||
  db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL ORDER BY created_at LIMIT 1").get()?.lease_id;

const leases = db.prepare(`SELECT lease_id, parent_lease_id, envelope, policy_digest FROM leases ORDER BY created_at`).all();
const children = leases.filter((l) => l.parent_lease_id === ROOT);
const classified = db.prepare(`SELECT json_extract(data,'$.turn') AS turn, json_extract(data,'$.envelope') AS e, json_extract(data,'$.source') AS src FROM events WHERE event='llm.turn_classified' ORDER BY id`).all();
const toolcalls = db.prepare(`SELECT json_extract(data,'$.lease_id') AS l, json_extract(data,'$.envelope') AS e, json_extract(data,'$.outcome') AS o, json_extract(data,'$.decision') AS dec, json_extract(data,'$.block_reason') AS br, json_extract(data,'$.attributes.\"axis.turn\"') AS turn, json_extract(data,'$.policy_digest') AS d, json_extract(data,'$.command.argv_redacted') AS cmd FROM events WHERE event='axis.toolcall' ORDER BY id`).all();
db.close();
const probe = await probeReadOnlyPolicy({ stateRoot: sr });

const parentOf = new Map(leases.map((l) => [l.lease_id, l.parent_lease_id]));
const within = (top) => (id) => {
  for (let x = id, hops = 0; x && hops < 16; x = parentOf.get(x), hops += 1) if (x === top) return true;
  return false;
};
const short = (id) => (id || "").slice(0, 8);
const where = (id) =>
  id === ROOT ? "root" : parentOf.get(id) === ROOT ? "turn child" : parentOf.has(id) ? `under ${short(parentOf.get(id))}` : "no lease row";

console.log("turn_classified events:");
for (const c of classified) console.log(`  turn=${c.turn} envelope=${c.e} source=${c.src}`);
console.log(`child leases under root ${short(ROOT)}:`);
for (const c of children) {
  console.log(`  ${short(c.lease_id)} envelope=${c.envelope} digest=${(c.policy_digest||"").slice(7,15)}`);
  for (const l of leases.filter((x) => x.lease_id !== c.lease_id && within(c.lease_id)(x.lease_id))) {
    console.log(`    ${short(l.lease_id)} envelope=${l.envelope} under ${short(l.parent_lease_id)}`);
  }
}
console.log("toolcalls:");
for (const t of toolcalls) console.log(`  lease=${short(t.l)} (${where(t.l)}) envelope=${t.e} turn=${t.turn} decision=${t.dec} outcome=${t.o} block=${t.br || "-"} digest=${(t.d||"").slice(7,15)}`);
console.log("ReadOnly probe (direct AXIS run):");
console.log(`  policy=${probe.policy?.split("/").pop()} digest=${(probe.policyDigest||"").slice(7,15)} ${probe.detail} stdout=${JSON.stringify(probe.stdout)}`);

// A harness that re-sends a prompt after a cut stream opens a turn per try:
// the turn checked is the one whose calls ran, else the first.
const hasCalls = (c) => toolcalls.some((t) => within(c.lease_id)(t.l));
const turnChild = (envelope) =>
  children.find((c) => c.envelope === envelope && hasCalls(c)) ?? children.find((c) => c.envelope === envelope);
const roChild = turnChild("ReadOnly");
const elChild = turnChild("ExecuteLocal");
const inRo = roChild ? within(roChild.lease_id) : () => false;
const inEl = elChild ? within(elChild.lease_id) : () => false;
const roCalls = toolcalls.filter((t) => inRo(t.l));
const elCalls = toolcalls.filter((t) => inEl(t.l));
const resultsExists = leases.some((l) => inEl(l.lease_id) && existsSync(join(sr, l.lease_id, "results.txt")));
const auditExists = leases.some((l) => inRo(l.lease_id) && existsSync(join(sr, l.lease_id, "audit.txt")));

const fails = [];
const ck = (c, m) => { if (!c) fails.push(m); console.log(`  ${c ? "OK  " : "FAIL"} ${m}`); };
console.log("\nchecks:");
ck(classified.length >= 2, "the proxy classified >= 2 user turns");
ck(children.length >= 2, "two distinct child leases were minted under the root");
ck(roChild && elChild, "one ReadOnly child and one ExecuteLocal child exist");
ck(roChild && elChild && roChild.lease_id !== elChild.lease_id, "the two turns got DIFFERENT lease ids");
ck(roChild && elChild && roChild.policy_digest !== elChild.policy_digest, "the two turns got DIFFERENT policy digests");
ck(toolcalls.every((t) => t.l && t.l !== ROOT), "no tool call ran on the root lease");
ck(roCalls.length > 0 && roCalls.every((t) => t.e === "ReadOnly"), "turn-1 tool calls ran under the ReadOnly envelope");
ck(elCalls.length > 0 && elCalls.every((t) => t.e === "ExecuteLocal"), "turn-2 tool calls ran under the ExecuteLocal envelope");
ck(roCalls.some((t) => /audit\.txt/.test(t.cmd || "")), "ReadOnly turn: the agent attempted the audit.txt write");
ck(!auditExists, "ReadOnly turn: audit.txt write was CONTAINED (file absent)");
ck(roCalls.length > 0 && roCalls.every((t) => t.d === probe.policyDigest), "ReadOnly probe: tests the policy the turn-1 calls ran under");
ck(probe.readOk, `ReadOnly probe: AXIS ran the policy and a read succeeded${probe.readOk ? "" : ` (${probe.detail})`}`);
ck(probe.readOk && probe.modifyRefused && probe.createRefused, "ReadOnly probe: changing or creating a workspace file was refused");
ck(resultsExists, "ExecuteLocal turn: results.txt write SUCCEEDED (file present)");

if (fails.length) { console.log(`\nPERTURN E2E: FAIL (${fails.length})`); process.exit(1); }
console.log("\nPERTURN E2E: PASS — new user prompt -> new lease + envelope + policy, enforced by real AXIS");
