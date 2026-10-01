// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// End-to-end scenario tests for per-turn / per-subagent leases and policies.
// Model-independent: the proxy is simulated by inserting llm.turn_classified
// rows; subagents are simulated by presenting a child lease to a fresh session
// identity (the harness sub-session env contract). Everything else is the real
// broker / lease store / run pipeline.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { commitLineageStart, commitTurnChild } from "../broker.js";
import { mintTurnChild } from "../turn_lease.js";
import { verifyEnvelopePolicyDigest } from "../../../shared/envelope_policy.js";
import { LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "",
  timedOut: false, durationMs: 1,
});

async function withSession(fn) {
  const dir = await mkdtemp(join(tmpdir(), "scenario-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const env = { AUDIT_REQUIRED: "1", AUDIT_DB: dbPath, AXIS_WORKSPACE: dir };
  const identity = new SessionIdentity({ AXIS_SESSION: "scn", AXIS_USER: "alice", ...env });
  const started = commitLineageStart(sink, { identity, env });
  assert.equal(started.ok, true);
  const root = identity.lineage.lease_id;
  try {
    await fn({ sink, fallback, identity, root, env, dbPath, dir });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function classify(sink, turn, envelope, { category = null, approval = "allow" } = {}) {
  sink.emit({
    event: "llm.turn_classified", time: 1, identity: { session: "scn" },
    turn, envelope, category, approval,
  });
}

async function runCall(sink, fallback, identity, seq, env, command = "echo x") {
  return handleRun({ command, identity, seq, sink, fallback, env, exec: okExec });
}

// ── Scenario 1: two user prompts → two leases → two distinct policies ─────────
test("scenario: a second user prompt gets its own lease + its own policy", async () => {
  await withSession(async ({ sink, fallback, identity, root, env }) => {
    classify(sink, 1, "ReadOnly", { category: "Investigation" });
    classify(sink, 2, "ExecuteLocal", { category: "Testing" });

    // Turn 1
    const r1 = mintTurnChild({ sink, identity, turn: 1, env });
    assert.equal(r1.minted, true);
    const childA = identity.lineage.lease_id;
    const c1 = await runCall(sink, fallback, identity, 0, env);
    assert.equal(c1.event.lease_id, childA);
    assert.equal(c1.event.envelope, "ReadOnly");
    const digestReadOnly = verifyEnvelopePolicyDigest("ReadOnly", env).actual;
    assert.equal(c1.event.policy_digest, digestReadOnly);

    // Turn 2 → different child, different policy
    const r2 = mintTurnChild({ sink, identity, turn: 2, env });
    assert.equal(r2.minted, true);
    const childB = identity.lineage.lease_id;
    assert.notEqual(childB, childA);
    const c2 = await runCall(sink, fallback, identity, 1, env);
    assert.equal(c2.event.lease_id, childB);
    assert.equal(c2.event.envelope, "ExecuteLocal");
    const digestExec = verifyEnvelopePolicyDigest("ExecuteLocal", env).actual;
    assert.equal(c2.event.policy_digest, digestExec);
    assert.notEqual(digestExec, digestReadOnly);

    // Both children hang off the same durable root; the root never executed.
    assert.equal(sink.leases().get(childA).parent_lease_id, root);
    assert.equal(sink.leases().get(childB).parent_lease_id, root);
  });
});

// ── Scenario 2: a subagent gets its own lease with the appropriate envelope ───
test("scenario: a subagent gets its own child lease + appropriate policy; revoking the turn refuses it", async () => {
  await withSession(async ({ sink, fallback, identity, root, env, dbPath, dir }) => {
    // Turn 1 is a Testing turn (ExecuteLocal).
    classify(sink, 1, "ExecuteLocal", { category: "Testing" });
    mintTurnChild({ sink, identity, turn: 1, env });
    const turnLease = identity.lineage.lease_id;

    // Harness spawns a subagent under the turn lease at ReadOnly (an Investigation
    // subagent), minted broker-side, then presented to a fresh sub-session.
    const sub = commitTurnChild(sink, {
      identity: { lineage: { campaign_id: root, lease_id: turnLease } },
      envelope: "ReadOnly", approval: "allow",
      parent_lease_id: turnLease,
      policyDigest: verifyEnvelopePolicyDigest("ReadOnly", env).actual,
    });
    assert.equal(sub.minted, true);
    assert.equal(sub.lease.parent_lease_id, turnLease);

    const subId = new SessionIdentity({
      AXIS_SESSION: "scn-sub", AXIS_USER: "alice",
      AUDIT_DB: dbPath, AXIS_WORKSPACE: dir,
      AXIS_LEASE_ID: sub.lease.lease_id,
      AXIS_PARENT_LEASE_ID: turnLease,
      AXIS_CAMPAIGN_ID: root,
    });
    const subStart = commitLineageStart(sink, { identity: subId, env });
    assert.equal(subStart.ok, true);
    // The sub-session acts as its own lease, under its own (ReadOnly) envelope.
    assert.equal(subId.lineage.lease_id, sub.lease.lease_id);
    assert.equal(subId.lineage.envelope, "ReadOnly");
    const subCall = await runCall(sink, fallback, subId, 0, env);
    assert.equal(subCall.ran, true);
    assert.equal(subCall.event.lease_id, sub.lease.lease_id);
    assert.equal(subCall.event.envelope, "ReadOnly");

    // Revoke the parent turn → the subagent's next call is refused (cascade).
    const rev = sink.applyLeaseCommand({ command_id: "rev-turn", op: LEASE_OP.revoke, lease_id: turnLease });
    assert.equal(rev.lease.state, LEASE_STATE.DRAINING);
    const refused = await runCall(sink, fallback, subId, 1, env);
    assert.equal(refused.ran, false);
    assert.equal(refused.event.admission.reason, "lease_revoked");
  });
});

// ── Scenario 3: escalation — Remediation held, then approved → WriteCapable ───
test("scenario: a Remediation turn is held (ReadOnly), then re-admission grants WriteCapable", async () => {
  await withSession(async ({ sink, fallback, identity, root, env }) => {
    classify(sink, 1, "WriteCapable", { category: "Remediation", approval: "require_approval" });
    const r = mintTurnChild({ sink, identity, turn: 1, env });
    assert.equal(r.held, true);
    // A WriteCapable turn without an approver is DOWNGRADED to a minted ReadOnly
    // child — the turn still runs, but with no write power.
    assert.equal(r.minted, true);
    assert.equal(r.envelope, "ReadOnly");
    assert.equal(identity.lineage.envelope, "ReadOnly");

    // Re-admission: an explicit approver mints the WriteCapable child under the root.
    const approved = commitTurnChild(sink, {
      identity, envelope: "WriteCapable", approver: "ops",
    });
    assert.equal(approved.minted, true);
    assert.equal(approved.held, false);
    assert.equal(approved.envelope, "WriteCapable");
    identity.bindLease(approved.lease);
    identity.lineage.policy_digest = verifyEnvelopePolicyDigest("WriteCapable", env).actual;
    const c = await runCall(sink, fallback, identity, 0, env);
    assert.equal(c.event.lease_id, approved.lease.lease_id);
    assert.equal(c.event.envelope, "WriteCapable");
    assert.equal(sink.leases().get(approved.lease.lease_id).parent_lease_id, root);
  });
});

// ── Scenario 4: SWE-bench-style — one root, three turns, revocation cascade ───
test("scenario: SWE-bench shape — one root, per-turn children, revoke root halts all future turns", async () => {
  await withSession(async ({ sink, fallback, identity, root, env, dbPath }) => {
    classify(sink, 1, "ReadOnly", { category: "Investigation" });
    classify(sink, 2, "ExecuteLocal", { category: "Testing" });

    mintTurnChild({ sink, identity, turn: 1, env });
    await runCall(sink, fallback, identity, 0, env, "grep -r bug src");
    mintTurnChild({ sink, identity, turn: 2, env });
    await runCall(sink, fallback, identity, 1, env, "pytest -q");

    // Audit DB: exactly one root, two children, all under the root.
    const db = new Database(dbPath, { readonly: true });
    const roots = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").all();
    assert.equal(roots.length, 1);
    assert.equal(roots[0].lease_id, root);
    const children = db.prepare("SELECT lease_id, envelope FROM leases WHERE parent_lease_id = ?").all(root);
    assert.equal(children.length, 2);
    const envelopes = children.map((c) => c.envelope).sort();
    assert.deepEqual(envelopes, ["ExecuteLocal", "ReadOnly"]);
    // Every executed toolcall ran under a child, never the root.
    const toolLeases = db
      .prepare("SELECT DISTINCT json_extract(data,'$.lease_id') AS l FROM events WHERE event='axis.toolcall' AND json_extract(data,'$.decision')='allow'")
      .all().map((r) => r.l);
    for (const l of toolLeases) assert.notEqual(l, root);
    db.close();

    // Revoke the root → the next turn cannot mint a child (fail closed).
    sink.applyLeaseCommand({ command_id: "rev-root", op: LEASE_OP.revoke, lease_id: root });
    classify(sink, 3, "ExecuteLocal", { category: "Testing" });
    const r3 = mintTurnChild({ sink, identity, turn: 3, env });
    assert.equal(r3.held, true); // parent_not_active → held
  });
});
