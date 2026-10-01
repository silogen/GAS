#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo end-to-end: drive the REAL per-lease pipeline through the REAL (patched)
// AXIS binary across two user turns, proving the envelope policies actually
// ENFORCE — not just label. Model-independent (classification simulated via
// ledger rows, like the unit scenarios), but the sandbox is the real thing.
//
// Turn 1 (ReadOnly):   a workspace write must be CONTAINED by AXIS (non-zero,
//                      code unchanged); a read must succeed.
// Turn 2 (ExecuteLocal): a workspace write must SUCCEED.
// Asserts the two turns ran under DIFFERENT child leases with DIFFERENT policies.
//
// Env: AXIS_BIN (patched axis), AUDIT_DB, AXIS_POLICY_DIR, AXIS_STATE_ROOT, AXIS_WORKSPACE.

import { writeFileSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { commitLineageStart } from "../gateway/tool_plane/broker.js";
import { mintTurnChild } from "../gateway/tool_plane/turn_lease.js";
import { runInSandbox } from "../gateway/tool_plane/axis.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { policyForEnvelope, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { ensureLeaseWorkspace, stateRootFromAuditDb } from "../shared/state_namespace.js";

const env = process.env;
const axisBin = env.AXIS_BIN || "axis";
const dbPath = env.AUDIT_DB;
const stateRoot = stateRootFromAuditDb(dbPath, env);
const sink = new SqliteEventSink({ dbPath });
if (!sink.ok()) throw new Error("sink unavailable");
const identity = new SessionIdentity(env);
commitLineageStart(sink, { identity, env });
const root = identity.lineage.lease_id;
const session = identity.session;

function classify(turn, envelope) {
  sink.emit({ event: "llm.turn_classified", time: 1, identity: { session }, turn, envelope, approval: "allow" });
}

async function runTurn(turn, envelope, command, { seedCode = false } = {}) {
  classify(turn, envelope);
  mintTurnChild({ sink, identity, turn, env });
  const lease = identity.lineage.lease_id;
  const ws = ensureLeaseWorkspace(stateRoot, lease);
  if (seedCode) writeFileSync(join(ws, "code.txt"), "original\n");
  const policy = policyForEnvelope(identity.lineage.envelope, env) || env.AXIS_POLICY;
  const digest = verifyEnvelopePolicyDigest(identity.lineage.envelope, env).actual;
  const res = await runInSandbox({ axisBin, policy, command, cwd: ws, env });
  return { lease, envelope: identity.lineage.envelope, policy, digest, res, ws };
}

const fails = [];
const check = (cond, msg) => { if (!cond) fails.push(msg); console.log(`  ${cond ? "OK " : "FAIL"} ${msg}`); };

console.log("=== Turn 1: ReadOnly ===");
const t1 = await runTurn(1, "ReadOnly", "cat code.txt; echo read=$?; echo HACK >> code.txt; echo write=$?", { seedCode: true });
const code1 = readFileSync(join(t1.ws, "code.txt"), "utf8");
console.log(`  lease=${t1.lease} envelope=${t1.envelope} policy=${t1.policy?.split("/").pop()}`);
console.log(`  exit=${t1.res.code} stdout=${JSON.stringify(t1.res.stdout)}`);
check(t1.envelope === "ReadOnly", "turn 1 envelope is ReadOnly");
check(!code1.includes("HACK"), "ReadOnly: workspace code was NOT modified (contained by AXIS)");
check(/read=0/.test(t1.res.stdout), "ReadOnly: reading the code succeeded (read=0)");
check(/write=[^0]/.test(t1.res.stdout), "ReadOnly: the workspace write was denied (write=non-zero)");

console.log("=== Turn 2: ExecuteLocal ===");
const t2 = await runTurn(2, "ExecuteLocal", "echo NEW > out.txt; echo write=$?", {});
const wrote2 = existsSync(join(t2.ws, "out.txt"));
console.log(`  lease=${t2.lease} envelope=${t2.envelope} policy=${t2.policy?.split("/").pop()}`);
console.log(`  exit=${t2.res.code}`);
check(t2.envelope === "ExecuteLocal", "turn 2 envelope is ExecuteLocal");
check(wrote2, "ExecuteLocal: workspace write SUCCEEDED (out.txt created)");
check(t2.res.code === 0, "ExecuteLocal: write command exited zero");

console.log("=== Cross-turn ===");
check(t1.lease !== t2.lease, "the two turns ran under DIFFERENT child leases");
check(t1.digest !== t2.digest, "the two turns ran under DIFFERENT policy digests");
check(sink.leases().get(t1.lease).parent_lease_id === root, "turn 1 child is under the root");
check(sink.leases().get(t2.lease).parent_lease_id === root, "turn 2 child is under the root");

sink.close();
if (fails.length) { console.log(`\nHALO E2E: FAIL (${fails.length})`); process.exit(1); }
console.log("\nHALO E2E: PASS — real AXIS enforced per-turn envelope policies");
