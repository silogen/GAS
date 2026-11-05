// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A subagent's session holds no more than the lease it was handed: its turns
// and catalog children get no wider an envelope, and no egress or AXIS
// capability that lease lacks, whatever the catalog row or its own approver
// would give. A session that resumes its work-root is not capped.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { commitLineageStart, commitTurnChild } from "../broker.js";
import { commitTurnCatalogAdmit } from "../catalog_session.js";
import { mintTurnChild } from "../turn_lease.js";
import { defaultCatalogPath, loadCatalogFile } from "../../../shared/catalog.js";

const CATALOG = loadCatalogFile(defaultCatalogPath());
const GITHUB = [{ audience: "github", scopes: ["repo.push"] }];
const TESTING = { label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: ["rocm"] };
const INVESTIGATION = { label: "Investigation", mint: true, envelope: "ReadOnly", egress: [], axis: [] };

/** A work-root and its session, as the parent agent's gateway holds them. */
async function withWork(fn) {
  const dir = await mkdtemp(join(tmpdir(), "delegated-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  const parent = new SessionIdentity({ AXIS_SESSION: "parent", AXIS_USER: "alice" });
  assert.equal(commitLineageStart(sink, { identity: parent, env: {} }).ok, true);
  try {
    await fn({ sink, parent, root: parent.lineage.lease_id });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

/** A turn of `identity` at `envelope`, as mintTurnChild mints it from a classification. */
function turnOf(sink, identity, envelope, { category = null, egress = [], approver = null } = {}) {
  return mintTurnChild({
    sink, identity, turn: 1, env: {}, approver, catalog: CATALOG,
    envelopeSource: () => ({ envelope, category, approval: "allow", egress }),
  });
}

/** What mint_child_lease.mjs asks the broker for: a child of `under`. */
function subagentLease(sink, under, envelope, extra = {}) {
  const r = commitTurnChild(sink, {
    identity: { lineage: { lease_id: under } }, envelope, approval: "allow", parent_lease_id: under, env: {}, ...extra,
  });
  assert.equal(r.minted, true);
  return r.lease;
}

/** A session presenting `lease`: a subagent's sub-session, or a resumed work-root. */
function presenting(sink, lease, session = "subagent") {
  const identity = new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "alice", AXIS_LEASE_ID: lease });
  assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  return identity;
}

test("a subagent's turns get only the AXIS capabilities and egress its lease holds", async () => {
  await withWork(({ sink, parent }) => {
    const turn = turnOf(sink, parent, "ExecuteLocal", { category: "Testing" }).lease;
    assert.deepEqual(turn.axis, ["rocm"]);

    // Handed without the Testing row, the subagent holds no rocm, and neither do its Testing turns.
    const plain = subagentLease(sink, turn.lease_id, "ExecuteLocal");
    assert.deepEqual(plain.axis, []);
    const plainTurn = turnOf(sink, presenting(sink, plain.lease_id), "ExecuteLocal", { category: "Testing" });
    assert.equal(plainTurn.envelope, "ExecuteLocal");
    assert.deepEqual(plainTurn.lease.axis, []);

    // Handed as Testing, it holds the turn's rocm and so do its turns.
    const testing = subagentLease(sink, turn.lease_id, "ExecuteLocal", { catalog: CATALOG, category: "Testing" });
    assert.deepEqual(testing.axis, ["rocm"]);
    const testingTurn = turnOf(sink, presenting(sink, testing.lease_id), "ExecuteLocal", { category: "Testing" });
    assert.deepEqual(testingTurn.lease.axis, ["rocm"]);
  });

  await withWork(({ sink, parent }) => {
    const turn = turnOf(sink, parent, "WriteCapable", { category: "Publish", egress: GITHUB, approver: "ops" }).lease;
    assert.deepEqual(turn.egress, GITHUB);
    const lease = subagentLease(sink, turn.lease_id, "WriteCapable", { approver: "ops" });
    assert.deepEqual(lease.egress, []);
    const own = turnOf(sink, presenting(sink, lease.lease_id), "WriteCapable", { category: "Publish", egress: GITHUB, approver: "ops" });
    assert.equal(own.envelope, "WriteCapable");
    assert.deepEqual(own.lease.egress, [], "an approver in the sub-session cannot add egress its lease lacks");
  });
});

test("a subagent's catalog children hold no more than its lease", async () => {
  await withWork(({ sink, parent }) => {
    const turn = turnOf(sink, parent, "ExecuteLocal", { category: "Testing" }).lease;

    const readOnly = presenting(sink, subagentLease(sink, turn.lease_id, "ReadOnly").lease_id);
    const roTurn = turnOf(sink, readOnly, "ReadOnly").lease;
    const [roTesting, roInvestigation] = commitTurnCatalogAdmit({
      sink, identity: readOnly, decisions: [TESTING, INVESTIGATION], parent_lease_id: roTurn.lease_id, env: {},
    }).authorities;
    assert.equal(roTesting.lease_id, null);
    assert.equal(roTesting.reason, "exceeds_subagent_lease");
    assert.equal(sink.leases().get(roInvestigation.lease_id).parent_lease_id, roTurn.lease_id);

    const exec = presenting(sink, subagentLease(sink, turn.lease_id, "ExecuteLocal").lease_id);
    const execTurn = turnOf(sink, exec, "ExecuteLocal");
    const [execTesting] = commitTurnCatalogAdmit({
      sink, identity: exec, decisions: [TESTING], parent_lease_id: execTurn.lease.lease_id, maxEnvelope: execTurn.envelope, env: {},
    }).authorities;
    assert.ok(execTesting.lease_id);
    assert.deepEqual(sink.leases().get(execTesting.lease_id).axis, [], "no rocm: the subagent's lease does not hold it");
  });
});

test("a subagent of a turn held to the taint cap is held to it too, whatever its own session asks", async () => {
  await withWork(({ sink, parent }) => {
    // What a tainted session's turn is minted as: at most ExecuteLocal, no egress.
    const turn = turnOf(sink, parent, "ExecuteLocal").lease;
    const lease = subagentLease(sink, turn.lease_id, "WriteCapable", { approver: "ops", egress: GITHUB });
    assert.equal(lease.envelope, "ExecuteLocal");
    assert.deepEqual(lease.egress, []);
    const sub = presenting(sink, lease.lease_id);
    const publish = turnOf(sink, sub, "WriteCapable", { category: "Publish", egress: GITHUB, approver: "ops" });
    assert.equal(publish.envelope, "ExecuteLocal");
    assert.deepEqual(publish.lease.egress, []);
    // A turn within the envelope that would reach out (a package mirror) gets no egress either.
    const fetch = turnOf(sink, sub, "ExecuteLocal", { egress: [{ audience: "pypi", scopes: [] }] });
    assert.equal(fetch.envelope, "ExecuteLocal");
    assert.deepEqual(fetch.lease.egress, [], "egress the tainted turn does not hold");
  });
});

test("a session that resumes its work-root is not capped: its turns and catalog children keep their rows' grants", async () => {
  await withWork(({ sink, root }) => {
    const resumed = presenting(sink, root, "resumed");
    const own = turnOf(sink, resumed, "ExecuteLocal", { category: "Testing" });
    assert.equal(own.lease.parent_lease_id, root);
    assert.deepEqual(own.lease.axis, ["rocm"]);
    const [testing] = commitTurnCatalogAdmit({
      sink, identity: resumed, decisions: [TESTING], parent_lease_id: own.lease.lease_id, maxEnvelope: own.envelope, env: {},
    }).authorities;
    assert.deepEqual(sink.leases().get(testing.lease_id).axis, ["rocm"]);
  });
});

test("a session presenting a lease the ledger does not have mints no catalog children", async () => {
  await withWork(({ sink, parent }) => {
    const turn = turnOf(sink, parent, "ExecuteLocal", { category: "Testing" }).lease;
    const stray = new SessionIdentity({ AXIS_SESSION: "stray", AXIS_USER: "alice", AXIS_LEASE_ID: "L-not-in-the-ledger" });
    const [child] = commitTurnCatalogAdmit({
      sink, identity: stray, decisions: [INVESTIGATION], parent_lease_id: turn.lease_id, env: {},
    }).authorities;
    assert.equal(child.lease_id, null);
    assert.equal(child.reason, "unknown_presented_lease");
  });
});
