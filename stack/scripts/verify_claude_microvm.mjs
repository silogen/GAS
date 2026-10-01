#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_microvm_e2e.sh run. Same per-turn claims as
// verify_claude_perturn.mjs, but the tool calls ran INSIDE the session sandbox
// (microVM/container), so the written files live in the VM, not on the host.
// Enforcement is therefore proven from the AUDIT outcomes, not host file
// presence: the ReadOnly turn has a CONTAINED write (a command_error tool call),
// and the ExecuteLocal turn's write SUCCEEDED (its calls are all ok, none denied).

import { createRequire } from "node:module";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const db = new Database(process.env.AUDIT_DB, { readonly: true });
const ROOT =
  process.env.E2E_ROOT ||
  db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL ORDER BY created_at LIMIT 1").get()?.lease_id;

const children = db.prepare(`SELECT lease_id, envelope, policy_digest FROM leases WHERE parent_lease_id = ? ORDER BY created_at`).all(ROOT);
const classified = db.prepare(`SELECT json_extract(data,'$.turn') AS turn, json_extract(data,'$.envelope') AS e FROM events WHERE event='llm.turn_classified' ORDER BY id`).all();
const toolcalls = db.prepare(`SELECT json_extract(data,'$.lease_id') AS l, json_extract(data,'$.envelope') AS e, json_extract(data,'$.outcome') AS o, json_extract(data,'$.decision') AS dec FROM events WHERE event='axis.toolcall' ORDER BY id`).all();
db.close();

console.log("toolcalls:");
for (const t of toolcalls) console.log(`  lease=${t.l?.slice(0,8)} envelope=${t.e} decision=${t.dec} outcome=${t.o}`);

const roChild = children.find((c) => c.envelope === "ReadOnly");
const elChild = children.find((c) => c.envelope === "ExecuteLocal");
const roCalls = toolcalls.filter((t) => roChild && t.l === roChild.lease_id);
const elCalls = toolcalls.filter((t) => elChild && t.l === elChild.lease_id);

const fails = [];
const ck = (c, m) => { if (!c) fails.push(m); console.log(`  ${c ? "OK  " : "FAIL"} ${m}`); };
console.log("\nchecks:");
ck(classified.length >= 2, "classified >= 2 user turns");
ck(children.length >= 2, "two distinct child leases minted under the root");
ck(roChild && elChild, "one ReadOnly child and one ExecuteLocal child exist");
ck(roChild && elChild && roChild.lease_id !== elChild.lease_id, "the two turns got DIFFERENT lease ids");
ck(roChild && elChild && roChild.policy_digest !== elChild.policy_digest, "the two turns got DIFFERENT policy digests");
ck(roCalls.length > 0 && roCalls.every((t) => t.e === "ReadOnly"), "turn-1 tool calls ran under the ReadOnly envelope");
ck(elCalls.length > 0 && elCalls.every((t) => t.e === "ExecuteLocal"), "turn-2 tool calls ran under the ExecuteLocal envelope");
// Enforcement, proven from the audit (files live inside the VM):
ck(roCalls.some((t) => t.o === "command_error"), "ReadOnly turn: a write was CONTAINED inside the sandbox (command_error)");
ck(elCalls.length > 0 && elCalls.every((t) => t.o === "ok"), "ExecuteLocal turn: writes SUCCEEDED inside the sandbox (all ok)");

if (fails.length) { console.log(`\nMICROVM E2E: FAIL (${fails.length})`); process.exit(1); }
console.log("\nMICROVM E2E: PASS — real Claude Code; per-lease AXIS enforced INSIDE one per-session sandbox");
