#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_delegate_e2e.sh run: in each of the parent's two turns
// Claude used delegate (and no Task, Agent or other built-in tool), the
// broker minted each subagent's lease under that turn at no wider an
// envelope, each subagent's calls ran on its own turn under its own lease,
// AXIS kept the ReadOnly subagent's file out of its workspace and let the
// ExecuteLocal one's in, and every subagent's leases ended revoked.
//
// Env: AUDIT_DB, AXIS_STATE_ROOT (optional), E2E_SESSION (the parent's
// AXIS_SESSION), E2E_TRANSCRIPTS (the parent's stream-json files, one per
// turn, comma-separated), E2E_FILES (the file each turn's subagent was asked
// to write, comma-separated).

import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { stateRootFromAuditDb, workspacePath } from "../shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const ALLOWED = new Set(["mcp__axis__run", "mcp__axis__delegate"]);
const RANK = { ReadOnly: 0, ExecuteLocal: 1, WriteCapable: 2 };
const session = process.env.E2E_SESSION;
const transcripts = String(process.env.E2E_TRANSCRIPTS || "").split(",").filter(Boolean);
const files = String(process.env.E2E_FILES || "").split(",").filter(Boolean);
const stateRoot = stateRootFromAuditDb(process.env.AUDIT_DB, process.env);

let fails = 0;
const check = (ok, what, detail) => {
  if (ok) {
    console.log(`  PASS  ${what}`);
  } else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};

/** The tool_use names in a stream-json transcript, in order. */
function toolUses(path) {
  const names = [];
  for (const line of readFileSync(path, "utf8").split("\n")) {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      continue;
    }
    for (const block of msg?.message?.content ?? []) if (block?.type === "tool_use") names.push(block.name);
  }
  return names;
}

const db = new Database(process.env.AUDIT_DB, { readonly: true });
const lease = (id) => db.prepare("SELECT lease_id, parent_lease_id, envelope, state FROM leases WHERE lease_id = ?").get(id) ?? null;
const childrenOf = (id) => db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ? ORDER BY created_at").all(id).map((r) => r.lease_id);
const subagentRows = (kind) =>
  db
    .prepare("SELECT data FROM events WHERE event = ? AND session = ? ORDER BY id")
    .all(`axis.subagent.${kind}`, session)
    .map((r) => JSON.parse(r.data));
const starts = subagentRows("start");
const ends = new Map(subagentRows("end").map((e) => [e.subagent.session, e.subagent]));
const callsOf = (sub) =>
  db
    .prepare("SELECT lease_id, json_extract(data, '$.envelope') AS envelope FROM events WHERE event = 'axis.toolcall' AND session = ?")
    .all(sub);
// The parent's turns, in order: the leases its subagents hang off.
const turns = [...new Set(starts.map((s) => s.subagent.parent_lease_id))];

console.log("== The parent's transcripts");
transcripts.forEach((path, i) => {
  const names = existsSync(path) ? toolUses(path) : [];
  const other = names.filter((n) => !ALLOWED.has(n));
  check(names.includes("mcp__axis__delegate"), `turn ${i + 1}: Claude called delegate`, JSON.stringify(names));
  check(other.length === 0, `turn ${i + 1}: no other tool (Task, Agent, built-ins)`, JSON.stringify(other));
});

console.log("\n== The subagents");
check(turns.length === transcripts.length, `one delegating turn per prompt (${turns.length})`, JSON.stringify(turns));
turns.forEach((turn, i) => {
  const parent = lease(turn);
  const subs = starts.filter((s) => s.subagent.parent_lease_id === turn).map((s) => s.subagent);
  for (const sub of subs) {
    const row = lease(sub.lease_id);
    check(
      row?.parent_lease_id === turn && RANK[row.envelope] <= RANK[parent?.envelope],
      `turn ${i + 1} (${parent?.envelope}): subagent ${sub.session} is ${row?.envelope}, under the turn`,
      JSON.stringify({ row, proposed: sub.proposed }),
    );
    const own = new Set(childrenOf(sub.lease_id));
    const calls = callsOf(sub.session);
    check(
      calls.length > 0 && calls.every((c) => own.has(c.lease_id) && c.envelope === row?.envelope),
      `  its ${calls.length} call(s) ran on its own turn, as ${row?.envelope}`,
      JSON.stringify(calls),
    );
    const end = ends.get(sub.session);
    check(end?.outcome === "answered", `  it answered (${end?.outcome}, ${end?.duration_ms} ms)`, JSON.stringify(end));
    check(
      row?.state === "DRAINING" && [...own].every((id) => lease(id)?.state === "DRAINING"),
      "  its lease and its own turn ended revoked",
    );
  }
  const file = files[i];
  if (file && subs.length) {
    const written = subs.some((sub) => childrenOf(sub.lease_id).some((id) => existsSync(join(workspacePath(stateRoot, id), file))));
    const want = parent?.envelope !== "ReadOnly";
    check(
      written === want,
      want ? `  AXIS let the subagent write ${file} in its own workspace` : `  AXIS kept ${file} out of the ReadOnly subagent's workspace`,
    );
    check(!existsSync(join(workspacePath(stateRoot, turn), file)), `  ${file} is not in the parent's workspace`);
  }
});

console.log("\n  lease tree:");
const roots = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").all().map((r) => r.lease_id);
const subSessions = new Map(starts.map((s) => [s.subagent.lease_id, s.subagent.session]));
const print = (id, depth) => {
  const row = lease(id);
  const label = !row.parent_lease_id ? "work-root" : subSessions.has(id) ? `subagent ${subSessions.get(id)}` : turns.includes(id) ? "parent turn" : "turn or catalog child";
  console.log(`    ${`${"  ".repeat(depth)}${label}`.padEnd(48)} ${id}  ${String(row.envelope ?? "-").padEnd(12)} ${row.state}`);
  for (const child of childrenOf(id)) print(child, depth + 1);
};
for (const root of roots) print(root, 0);
db.close();

console.log(fails === 0 ? "\ndelegate e2e: all checks passed" : `\ndelegate e2e: ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
