#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_claude_delegate_e2e.sh run: in each of the parent's turns
// Claude used delegate (and no Task, Agent or other built-in tool); the broker
// minted each subagent's lease under the turn that delegated, at no wider an
// envelope, at every level; each subagent's calls ran on its own turns or
// their catalog children, no wider than its lease; AXIS kept the ReadOnly
// subagent's file out of its workspace and let the ExecuteLocal ones' in, and
// those files came back in the turn's inbox/; in the nested turn a subagent
// delegated in turn and the file came back up both levels; and every
// subagent's leases ended revoked.
//
// Env: AUDIT_DB, AXIS_STATE_ROOT (optional), E2E_SESSION (the parent's
// AXIS_SESSION), E2E_TRANSCRIPTS (the parent's stream-json files, one per
// turn, comma-separated), E2E_FILES (the file each turn's subagent was asked
// to write, comma-separated), E2E_NESTED_TURN (the turn, from 1, whose
// subagent was asked to delegate in turn).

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
const nestedTurn = Number(process.env.E2E_NESTED_TURN || 0);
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
const lease = (id) =>
  db.prepare("SELECT lease_id, parent_lease_id, envelope, state, subagent_depth FROM leases WHERE lease_id = ?").get(id) ?? null;
const childrenOf = (id) => db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ? ORDER BY created_at").all(id).map((r) => r.lease_id);
const subagentRows = (kind) =>
  db
    .prepare("SELECT data FROM events WHERE event = ? ORDER BY id")
    .all(`axis.subagent.${kind}`)
    .map((r) => JSON.parse(r.data).subagent)
    .filter((s) => s.root_session === session || s.session?.startsWith(`${session}.`));
// Every level's, recorded by the gateway that delegated.
const starts = subagentRows("start");
const ends = new Map(subagentRows("end").map((s) => [s.session, s]));
const callsOf = (sub) =>
  db
    .prepare("SELECT lease_id, json_extract(data, '$.envelope') AS envelope FROM events WHERE event = 'axis.toolcall' AND session = ?")
    .all(sub);
/** The subagents a subagent delegated to: their leases hang off its own turns. */
const below = (sub) => {
  const own = new Set(childrenOf(sub.lease_id));
  return starts.filter((s) => own.has(s.parent_lease_id));
};
const subagentLeases = new Set(starts.map((s) => s.lease_id));
/** A subagent's own leases: its turns and their catalog children (a run with
 *  an authority), not the subagents it delegated to. */
const ownLeases = (sub) => {
  const out = [];
  const walk = (id) => {
    for (const child of childrenOf(id)) {
      if (subagentLeases.has(child)) continue;
      out.push(child);
      walk(child);
    }
  };
  walk(sub.lease_id);
  return out;
};
const level1 = starts.filter((s) => s.depth === 1);
const inTurn = (turn, ...rel) => join(workspacePath(stateRoot, turn), ...rel);
const uses = transcripts.map((path) => (existsSync(path) ? toolUses(path) : []));
// Each of the parent's turns with the subagents its delegate calls started, in
// order. A turn that asks for the same authority as the one before keeps that
// turn's lease (GAS_TURN_LEASE), so turns are told apart by their calls, not
// by the lease their subagents hang off.
const delegateCalls = uses.map((names) => names.filter((n) => n === "mcp__axis__delegate").length);
let started = 0;
const perTurn = delegateCalls.map((n) => level1.slice(started, (started += n)));
const turns = perTurn.map((subs) => subs[0]?.parent_lease_id ?? null);

console.log("== The parent's transcripts");
uses.forEach((names, i) => {
  const other = names.filter((n) => !ALLOWED.has(n));
  check(names.includes("mcp__axis__delegate"), `turn ${i + 1}: Claude called delegate`, JSON.stringify(names));
  check(other.length === 0, `turn ${i + 1}: no other tool (Task, Agent, built-ins)`, JSON.stringify(other));
});

function checkSubagent(sub, above, indent) {
  const row = lease(sub.lease_id);
  check(
    row?.parent_lease_id === above?.lease_id && row?.subagent_depth === sub.depth && RANK[row.envelope] <= RANK[above?.envelope],
    `${indent}subagent ${sub.session} (level ${sub.depth}) is ${row?.envelope}, under ${sub.depth === 1 ? "the turn" : "its parent's own turn"}`,
    JSON.stringify({ row, above: above?.envelope, proposed: sub.proposed }),
  );
  const own = new Set(ownLeases(sub));
  const calls = callsOf(sub.session);
  const deeper = below(sub);
  check(
    (calls.length > 0 || deeper.length > 0) &&
      calls.every((c) => own.has(c.lease_id) && c.envelope in RANK && RANK[c.envelope] <= RANK[row?.envelope]),
    `${indent}  its ${calls.length} call(s) ran on its own turns, at most ${row?.envelope}`,
    JSON.stringify(calls),
  );
  const end = ends.get(sub.session);
  check(end?.outcome === "answered", `${indent}  it answered (${end?.outcome}, ${end?.duration_ms} ms)`, JSON.stringify(end));
  check(
    row?.state === "DRAINING" && [...own].every((id) => lease(id)?.state === "DRAINING"),
    `${indent}  its lease and its own turns ended revoked`,
  );
  for (const d of deeper) checkSubagent(d, lease(d.parent_lease_id), `${indent}  `);
}

console.log("\n== The subagents");
check(
  level1.length === started,
  `one level-1 subagent per delegate call (${level1.length} for ${started})`,
  JSON.stringify({ delegateCalls, subagents: level1.map((s) => s.session) }),
);
turns.forEach((turn, i) => {
  const parent = lease(turn);
  const subs = perTurn[i];
  check(subs.length > 0 && subs.every((s) => s.parent_lease_id === turn), `turn ${i + 1}: its subagents hang off one turn lease`, JSON.stringify(subs));
  const kept = turns.indexOf(turn);
  console.log(`  turn ${i + 1} (${parent?.envelope}${kept < i ? `, keeps turn ${kept + 1}'s lease` : ""}):`);
  for (const sub of subs) checkSubagent(sub, parent, "  ");
  const file = files[i];
  if (!file || !subs.length) return;
  const want = parent?.envelope !== "ReadOnly";
  const writers = i + 1 === nestedTurn ? subs.flatMap(below) : subs;
  if (i + 1 === nestedTurn) check(writers.length > 0, "    a subagent delegated in turn", JSON.stringify(subs.map((s) => s.session)));
  const written = writers.some((sub) => ownLeases(sub).some((id) => existsSync(inTurn(id, file))));
  check(
    written === want,
    want ? `    AXIS let the subagent write ${file} in its own workspace` : `    AXIS kept ${file} out of the ReadOnly subagent's workspace`,
  );
  check(!existsSync(inTurn(turn, file)), `    ${file} is not in the parent's files`);
  if (want) {
    const back = subs.some((sub) => {
      const delivered = ends.get(sub.session)?.changes?.delivered;
      return delivered && existsSync(inTurn(turn, delivered, "files", file));
    });
    check(back, `    ${file} came back in the turn's inbox/`, JSON.stringify(subs.map((s) => ends.get(s.session)?.changes ?? null)));
  }
});

console.log("\n  lease tree:");
const roots = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").all().map((r) => r.lease_id);
const subSessions = new Map(starts.map((s) => [s.lease_id, s.session]));
const print = (id, depth) => {
  const row = lease(id);
  const label = !row.parent_lease_id
    ? "work-root"
    : subSessions.has(id)
      ? `subagent L${row.subagent_depth} ${subSessions.get(id)}`
      : turns.includes(id)
        ? "parent turn"
        : "turn or catalog child";
  console.log(`    ${`${"  ".repeat(depth)}${label}`.padEnd(64)} ${id}  ${String(row.envelope ?? "-").padEnd(12)} ${row.state}`);
  for (const child of childrenOf(id)) print(child, depth + 1);
};
for (const root of roots) print(root, 0);
db.close();

console.log(fails === 0 ? "\ndelegate e2e: all checks passed" : `\ndelegate e2e: ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
