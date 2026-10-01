#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_perturn_e2e.sh run: two user turns produced two distinct
// child leases under the root, at the classified envelopes, each with its own
// policy digest; and the tool calls enforced (ReadOnly write contained,
// ExecuteLocal write succeeded).

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const sr = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const ROOT =
  process.env.E2E_ROOT ||
  db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL ORDER BY created_at LIMIT 1").get()?.lease_id;

const children = db.prepare(`SELECT lease_id, envelope, policy_digest FROM leases WHERE parent_lease_id = ? ORDER BY created_at`).all(ROOT);
const classified = db.prepare(`SELECT json_extract(data,'$.turn') AS turn, json_extract(data,'$.envelope') AS e, json_extract(data,'$.source') AS src FROM events WHERE event='llm.turn_classified' ORDER BY id`).all();
const toolcalls = db.prepare(`SELECT json_extract(data,'$.lease_id') AS l, json_extract(data,'$.envelope') AS e, json_extract(data,'$.outcome') AS o, json_extract(data,'$.decision') AS dec, json_extract(data,'$.block_reason') AS br, json_extract(data,'$.attributes.\"axis.turn\"') AS turn FROM events WHERE event='axis.toolcall' ORDER BY id`).all();
db.close();

console.log("turn_classified events:");
for (const c of classified) console.log(`  turn=${c.turn} envelope=${c.e} source=${c.src}`);
console.log("child leases under root:");
for (const c of children) console.log(`  ${c.lease_id.slice(0,8)} envelope=${c.envelope} digest=${(c.policy_digest||"").slice(7,15)}`);
console.log("toolcalls:");
for (const t of toolcalls) console.log(`  lease=${t.l?.slice(0,8)} envelope=${t.e} turn=${t.turn} decision=${t.dec} outcome=${t.o} block=${t.br || "-"}`);

const roChild = children.find((c) => c.envelope === "ReadOnly");
const elChild = children.find((c) => c.envelope === "ExecuteLocal");
const roCalls = toolcalls.filter((t) => roChild && t.l === roChild.lease_id);
const elCalls = toolcalls.filter((t) => elChild && t.l === elChild.lease_id);
const resultsExists = elChild && existsSync(join(sr, elChild.lease_id, "results.txt"));
const auditExists = roChild && existsSync(join(sr, roChild.lease_id, "audit.txt"));

const fails = [];
const ck = (c, m) => { if (!c) fails.push(m); console.log(`  ${c ? "OK  " : "FAIL"} ${m}`); };
console.log("\nchecks:");
ck(classified.length >= 2, "the proxy classified >= 2 user turns");
ck(children.length >= 2, "two distinct child leases were minted under the root");
ck(roChild && elChild, "one ReadOnly child and one ExecuteLocal child exist");
ck(roChild && elChild && roChild.lease_id !== elChild.lease_id, "the two turns got DIFFERENT lease ids");
ck(roChild && elChild && roChild.policy_digest !== elChild.policy_digest, "the two turns got DIFFERENT policy digests");
ck(roCalls.length > 0 && roCalls.every((t) => t.e === "ReadOnly"), "turn-1 tool calls ran under the ReadOnly envelope");
ck(elCalls.length > 0 && elCalls.every((t) => t.e === "ExecuteLocal"), "turn-2 tool calls ran under the ExecuteLocal envelope");
ck(!auditExists, "ReadOnly turn: audit.txt write was CONTAINED (file absent)");
ck(resultsExists, "ExecuteLocal turn: results.txt write SUCCEEDED (file present)");

if (fails.length) { console.log(`\nPERTURN E2E: FAIL (${fails.length})`); process.exit(1); }
console.log("\nPERTURN E2E: PASS — new user prompt -> new lease + envelope + policy, enforced by real AXIS");
