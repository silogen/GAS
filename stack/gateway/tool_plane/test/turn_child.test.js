// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-turn child lease over the ledger seam: the proxy proposes an envelope for
// a turn (an llm.turn_classified row), the connector's broker mints a child
// under the work-root (a subagent's under its own lease) at that envelope, and
// the acting lease switches to it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { appendFile, copyFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { commitCatalogChildren, commitLineageStart, commitTurnChild, retireLeaseCone, siblingCap, siblingFits } from "../broker.js";
import { mintTurnChild } from "../turn_lease.js";
import { LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";
import { selectPolicyForLease, verifyEnvelopePolicyDigest } from "../../../shared/envelope_policy.js";

const digestOf = (envelope) => verifyEnvelopePolicyDigest(envelope, {}).actual;
const HALO = fileURLToPath(new URL("../../../platforms/halo/", import.meta.url));

async function withRoot(fn) {
  const dir = await mkdtemp(join(tmpdir(), "turn-child-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const identity = new SessionIdentity({ AXIS_SESSION: "turn-sess", AXIS_USER: "alice" });
  const started = commitLineageStart(sink, { identity, env: {} });
  assert.equal(started.ok, true);
  assert.ok(identity.lineage.lease_id, "root minted");
  const root = identity.lineage.lease_id;
  try {
    await fn({ sink, fallback, identity, root, dir });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function classify(sink, { session, turn, envelope, category, approval, egress }) {
  sink.emit({
    event: "llm.turn_classified",
    time: 1,
    identity: { session },
    turn,
    envelope,
    category: category ?? null,
    approval: approval ?? "allow",
    ...(egress ? { egress } : {}),
  });
}

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "",
  timedOut: false, durationMs: 1,
});

test("proxy classification is read back from the ledger by (session, turn)", async () => {
  await withRoot(({ sink }) => {
    classify(sink, { session: "turn-sess", turn: 1, envelope: "ReadOnly", category: "Investigation" });
    classify(sink, { session: "turn-sess", turn: 2, envelope: "WriteCapable", category: "Remediation", approval: "require_approval" });
    assert.deepEqual(sink.latestTurnEnvelope("turn-sess", 1), {
      envelope: "ReadOnly", category: "Investigation", approval: "allow", egress: [],
    });
    assert.equal(sink.latestTurnEnvelope("turn-sess", 2).envelope, "WriteCapable");
    assert.equal(sink.latestTurnEnvelope("turn-sess", 99), null);
  });
});

test("a catalog child carries its decision's AXIS capabilities and the composed policy digest", async () => {
  await withRoot(({ sink, root, dir }) => {
    const env = { AUDIT_DB: join(dir, "audit.db") };
    const [rocm, plain] = commitCatalogChildren(sink, {
      parent_lease_id: root,
      decisions: [
        { label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: ["rocm"] },
        { label: "Investigation", mint: true, envelope: "ReadOnly", egress: [], axis: [] },
      ],
      env,
    });
    const lease = sink.leases().get(rocm.lease_id);
    assert.deepEqual(lease.axis, ["rocm"]);
    assert.equal(lease.policy_digest, selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["rocm"] }, env).policyDigest);
    assert.notEqual(lease.policy_digest, digestOf("ExecuteLocal"));
    assert.deepEqual(sink.leases().get(plain.lease_id).axis, []);
    assert.equal(sink.leases().get(plain.lease_id).policy_digest, digestOf("ReadOnly"));
  });
});

test("a sibling stands under the turn lease's parent at its own row's envelope; WriteCapable only beside a WriteCapable turn lease", async () => {
  await withRoot(({ sink, identity, root }) => {
    const turn = commitTurnChild(sink, { identity, envelope: "ReadOnly", approval: "allow" });
    assert.equal(turn.minted, true);
    const turnLease = turn.lease.lease_id;
    const [testing, remediation] = commitCatalogChildren(sink, {
      parent_lease_id: root,
      turn_lease_id: turnLease,
      decisions: [
        { label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: [] },
        { label: "Remediation", mint: true, envelope: "WriteCapable", egress: [], axis: [] },
      ],
      env: {},
    });
    assert.equal(testing.mint, true);
    const lease = sink.leases().get(testing.lease_id);
    assert.equal(lease.parent_lease_id, root, "beside the turn lease, not under it");
    assert.equal(lease.envelope, "ExecuteLocal", "wider than the ReadOnly turn lease");
    assert.equal(remediation.mint && sink.leases().get(remediation.lease_id)?.envelope === "WriteCapable", false, "WriteCapable needs a WriteCapable turn lease");

    const [stranger] = commitCatalogChildren(sink, {
      parent_lease_id: turnLease,
      turn_lease_id: turnLease,
      decisions: [{ label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: [] }],
      env: {},
    });
    assert.equal(stranger.mint, false);
    assert.equal(stranger.reason, "not_a_sibling", "a sibling's parent is the turn lease's parent");
  });
});

for (const [parent, limit, wider] of [
  ["WriteCapable", "ExecuteLocal", "WriteCapable"],
  ["ReadOnly", "ReadOnly", "ExecuteLocal"],
]) {
  test(`C3: fresh and retained siblings under ${parent} beside ReadOnly are capped at ${limit}`, async () => {
    await withRoot(({ sink, identity }) => {
      const parent_lease_id = commitTurnChild(sink, { identity, envelope: parent, approver: "ops" }).lease.lease_id;
      const turn = commitTurnChild(sink, { identity, parent_lease_id, envelope: "ReadOnly" });
      const beside = { parent_lease_id, turn_lease_id: turn.lease.lease_id };
      const decisions = [limit, wider].map((envelope) => ({ label: envelope, envelope, mint: true, axis: [], egress: [] }));
      const [fits, exceeds] = commitCatalogChildren(sink, { ...beside, decisions, env: {} });
      const store = sink.leases();
      const kept = store.get(fits.lease_id);
      assert.equal(kept.envelope, limit);
      assert.deepEqual({
        ceiling: siblingCap(store, beside),
        fresh: [fits.mint, exceeds.mint, exceeds.reason],
        retained: [siblingFits(store, kept, beside), siblingFits(store, { ...kept, envelope: wider }, beside)],
      }, { ceiling: limit, fresh: [true, false, "exceeds_turn_envelope"], retained: [true, false] });
      assert.equal(exceeds.lease_id, null);
    });
  });
}

test("a sibling kept from an earlier turn fits beside a turn lease only as a new one would: same parent, within siblingCap and the turn's cap", async () => {
  await withRoot(({ sink, identity, root }) => {
    const writeTurn = commitTurnChild(sink, { identity, envelope: "WriteCapable", approver: "ops" });
    assert.equal(writeTurn.envelope, "WriteCapable");
    const [remediation, testing] = commitCatalogChildren(sink, {
      parent_lease_id: root,
      turn_lease_id: writeTurn.lease.lease_id,
      decisions: [
        { label: "Remediation", mint: true, envelope: "WriteCapable", egress: [], axis: [] },
        { label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: [] },
      ],
      env: {},
    });
    const store = sink.leases();
    const write = store.get(remediation.lease_id);
    const exec = store.get(testing.lease_id);
    assert.equal(write.envelope, "WriteCapable");
    const beside = (turn, extra = {}) => ({ parent_lease_id: root, turn_lease_id: turn, ...extra });
    assert.equal(siblingFits(store, write, beside(writeTurn.lease.lease_id)), true);

    const readTurn = commitTurnChild(sink, { identity, envelope: "ReadOnly", approval: "allow" });
    assert.equal(siblingFits(store, write, beside(readTurn.lease.lease_id)), false, "WriteCapable only beside a WriteCapable turn lease");
    assert.equal(siblingFits(store, exec, beside(readTurn.lease.lease_id)), true);
    assert.equal(siblingFits(store, exec, beside(readTurn.lease.lease_id, { maxEnvelope: "ReadOnly" })), false, "the turn's cap (plan first)");
    assert.equal(siblingFits(store, exec, { parent_lease_id: readTurn.lease.lease_id, turn_lease_id: readTurn.lease.lease_id }), false, "another parent");
    assert.equal(siblingFits(store, exec, beside(readTurn.lease.lease_id, { presented_lease_id: readTurn.lease.lease_id })), false, "wider than the presented lease");
    assert.equal(siblingFits(store, exec, beside(readTurn.lease.lease_id, { presented_lease_id: "no-such-lease" })), false);
    retireLeaseCone(sink, testing.lease_id);
    assert.equal(siblingFits(store, store.get(testing.lease_id), beside(readTurn.lease.lease_id)), false, "no longer ACTIVE");
  });
});

test("a classified turn's egress is read back from the ledger and lands on the minted child", async () => {
  const github = [{ audience: "github", scopes: ["repo.push"] }];
  await withRoot(({ sink, identity }) => {
    classify(sink, { session: "turn-sess", turn: 1, envelope: "WriteCapable", category: "Publish", approval: "require_approval", egress: github });
    assert.deepEqual(sink.latestTurnEnvelope("turn-sess", 1).egress, github);
    const r = mintTurnChild({ sink, identity, turn: 1, env: {}, approver: "ops" });
    assert.equal(r.minted, true);
    assert.equal(r.envelope, "WriteCapable");
    assert.deepEqual(r.lease.egress, github);
    assert.deepEqual(identity.lineage.egress, github);
  });
});

test("granted envelope mints an ACTIVE child under the root; the broker computes the verified digest", async () => {
  await withRoot(({ sink, identity, root }) => {
    const res = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", approval: "allow" });
    assert.equal(res.minted, true);
    assert.equal(res.held, false);
    assert.equal(res.lease.parent_lease_id, root);
    assert.equal(res.lease.envelope, "ExecuteLocal");
    // the broker computes the H0-verified digest for the effective envelope
    assert.equal(res.lease.policy_digest, digestOf("ExecuteLocal"));
    assert.equal(res.lease.state, LEASE_STATE.ACTIVE);
    identity.bindLease(res.lease);
    assert.equal(identity.lineage.envelope, "ExecuteLocal");
    assert.notEqual(res.lease.lease_id, root);
  });
});

test("WriteCapable WITHOUT an approver is DOWNGRADED to a minted ReadOnly child (broker derives the hold)", async () => {
  await withRoot(({ sink, identity }) => {
    // The proxy proposes WriteCapable + approval:"allow" (forged/compromised);
    // the broker ignores that and downgrades to ReadOnly because no approver.
    const res = commitTurnChild(sink, { identity, envelope: "WriteCapable", approval: "allow" });
    assert.equal(res.held, true);
    assert.equal(res.minted, true);
    assert.equal(res.envelope, "ReadOnly");
    assert.equal(res.lease.envelope, "ReadOnly");
    assert.equal(res.lease.policy_digest, digestOf("ReadOnly"));
  });
});

test("WriteCapable WITH an explicit approver mints the WriteCapable child", async () => {
  await withRoot(({ sink, identity }) => {
    const res = commitTurnChild(sink, { identity, envelope: "WriteCapable", approver: "ops" });
    assert.equal(res.minted, true);
    assert.equal(res.held, false);
    assert.equal(res.envelope, "WriteCapable");
    assert.equal(res.lease.policy_digest, digestOf("WriteCapable"));
  });
});

test("a child is never wider than the lease it is minted under; under the work-root a turn keeps its envelope", async () => {
  await withRoot(({ sink, identity }) => {
    const turn = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", approval: "allow" });
    assert.equal(turn.capped, false);
    assert.equal(turn.lease.envelope, "ExecuteLocal");
    const parent_lease_id = turn.lease.lease_id;

    const github = [{ audience: "github", scopes: ["repo.push"] }];
    const wider = commitTurnChild(sink, { identity, envelope: "WriteCapable", approver: "ops", parent_lease_id, egress: github });
    assert.equal(wider.minted, true);
    assert.equal(wider.capped, true);
    assert.equal(wider.envelope, "ExecuteLocal");
    assert.equal(wider.lease.parent_lease_id, parent_lease_id);
    assert.equal(wider.lease.envelope, "ExecuteLocal");
    assert.equal(wider.lease.policy_digest, digestOf("ExecuteLocal"));
    assert.deepEqual(wider.lease.egress, [], "egress asked for a wider lease is not granted");

    const narrower = commitTurnChild(sink, { identity, envelope: "ReadOnly", parent_lease_id });
    assert.equal(narrower.capped, false);
    assert.equal(narrower.lease.envelope, "ReadOnly");
  });
});

test("a subagent's turns are minted under its own lease: never wider than it, and revoked with its parent turn", async () => {
  await withRoot(async ({ sink, fallback, identity, root }) => {
    classify(sink, { session: "turn-sess", turn: 1, envelope: "ExecuteLocal", category: "Testing" });
    const parentTurn = mintTurnChild({ sink, identity, turn: 1, env: {} }).lease;
    assert.equal(parentTurn.parent_lease_id, root, "a top-level session's turn is under its work-root");
    const subagent = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", parent_lease_id: parentTurn.lease_id }).lease;
    const sub = new SessionIdentity({
      AXIS_SESSION: "sub-sess",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: subagent.lease_id,
      AXIS_PARENT_LEASE_ID: parentTurn.lease_id,
      AXIS_CAMPAIGN_ID: root,
    });
    assert.equal(commitLineageStart(sink, { identity: sub, env: {} }).ok, true);

    classify(sink, { session: "sub-sess", turn: 1, envelope: "ReadOnly", category: "Investigation" });
    const narrower = mintTurnChild({ sink, identity: sub, turn: 1, env: {} });
    assert.equal(narrower.lease.parent_lease_id, subagent.lease_id);
    assert.equal(narrower.envelope, "ReadOnly");

    const github = [{ audience: "github", scopes: ["repo.push"] }];
    classify(sink, {
      session: "sub-sess", turn: 2, envelope: "WriteCapable", category: "Remediation", approval: "require_approval", egress: github,
    });
    const wider = mintTurnChild({ sink, identity: sub, turn: 2, env: {}, approver: "ops" });
    assert.equal(wider.lease.parent_lease_id, subagent.lease_id, "under the subagent's lease, not its previous turn");
    assert.equal(wider.envelope, "ExecuteLocal");
    assert.deepEqual(wider.lease.egress, []);
    assert.equal(sub.lineage.envelope, "ExecuteLocal");
    assert.equal(sub.lineage.campaign_id, root);

    assert.ok(retireLeaseCone(sink, parentTurn.lease_id).includes(wider.lease.lease_id));
    const out = await handleRun({
      command: "echo hi", identity: sub.forCall(), seq: 0, sink, fallback, env: { AUDIT_REQUIRED: "1" }, exec: okExec,
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.admission.reason, "lease_revoked");
  });
});

test("a revoked root holds the turn (parent_not_active cascade)", async () => {
  await withRoot(({ sink, identity, root }) => {
    const revoked = sink.applyLeaseCommand({ command_id: "rev", op: LEASE_OP.revoke, lease_id: root });
    assert.equal(revoked.lease.state, LEASE_STATE.DRAINING);
    const res = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", approval: "allow" });
    assert.equal(res.minted, false);
    assert.equal(res.held, true);
  });
});

test("a revoked root holds a subagent minted under its still-ACTIVE turn, and that subagent's own turn", async () => {
  await withRoot(({ sink, identity, root }) => {
    const turn = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", approval: "allow" }).lease;
    const subagent = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", parent_lease_id: turn.lease_id, subagent: true }).lease;
    sink.applyLeaseCommand({ command_id: "rev", op: LEASE_OP.revoke, lease_id: root });
    assert.equal(sink.leases().get(turn.lease_id).state, LEASE_STATE.ACTIVE, "the revoke marks only the root");

    const late = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", parent_lease_id: turn.lease_id, subagent: true });
    assert.equal(late.minted, false);
    assert.equal(late.reason, "parent_not_active");
    const subTurn = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", parent_lease_id: subagent.lease_id });
    assert.equal(subTurn.minted, false);
    assert.equal(subTurn.reason, "parent_not_active");
  });
});

test("tool calls after binding the child carry the child lease_id + envelope on the event", async () => {
  await withRoot(async ({ sink, fallback, identity, root }) => {
    const res = commitTurnChild(sink, {
      identity, envelope: "WriteCapable", approver: "ops",
    });
    identity.bindLease(res.lease);
    const out = await handleRun({
      command: "echo hi", identity, seq: 0, sink, fallback,
      env: { AUDIT_REQUIRED: "1" }, exec: okExec,
    });
    assert.equal(out.ran, true);
    assert.equal(out.event.lease_id, res.lease.lease_id);
    assert.notEqual(out.event.lease_id, root);
    assert.equal(out.event.envelope, "WriteCapable");
    assert.equal(out.event.policy_digest, digestOf("WriteCapable"));
  });
});

test("a turn whose envelope's policy fails its pin gets a ReadOnly child, and its calls say why", async () => {
  const policies = await mkdtemp(join(tmpdir(), "turn-child-pins-"));
  try {
    for (const f of ["readonly", "execlocal"]) {
      await copyFile(join(HALO, `axis-policy-${f}.yaml`), join(policies, `axis-policy-${f}.yaml`));
      await copyFile(join(HALO, `axis-policy-${f}.digest`), join(policies, `axis-policy-${f}.digest`));
    }
    await appendFile(join(policies, "axis-policy-execlocal.yaml"), "# edited\n");
    const env = { AXIS_POLICY_DIR: policies };
    await withRoot(async ({ sink, fallback, identity, root }) => {
      classify(sink, { session: "turn-sess", turn: 1, envelope: "ExecuteLocal", category: "Testing" });
      const r = mintTurnChild({ sink, identity, turn: 1, env });
      assert.equal(r.minted, true);
      assert.equal(r.lease.envelope, "ReadOnly");
      assert.equal(identity.lineage.policy_digest_reason, "mismatch");
      const out = await handleRun({
        command: "echo hi", identity: identity.forCall(), seq: 0, sink, fallback, env: {}, exec: okExec,
      });
      assert.equal(out.event.envelope, "ReadOnly");
      assert.equal(out.event.policy_digest, verifyEnvelopePolicyDigest("ReadOnly", env).actual);
      assert.equal(out.event.policy_digest_reason, "mismatch");

      // Binding another lease does not carry the reason over.
      identity.bindLease(sink.leases().get(root));
      assert.equal(identity.lineage.policy_digest_reason, null);
    });
  } finally {
    await rm(policies, { recursive: true, force: true });
  }
});
