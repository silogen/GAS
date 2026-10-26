// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway (option 3) reads the turn envelope from memory instead of
// the ledger. Prove the in-memory source is a drop-in for the ledger source:
// mintTurnChild produces the same lease/envelope regardless of which is used.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { commitLineageStart } from "../broker.js";
import { mintTurnChild } from "../turn_lease.js";
import { TurnEnvelopeState } from "../../../shared/turn_envelope_state.js";

async function withRoot(fn) {
  const dir = await mkdtemp(join(tmpdir(), "env-src-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  const identity = new SessionIdentity({ AXIS_SESSION: "u", AXIS_USER: "alice" });
  commitLineageStart(sink, { identity, env: {} });
  try {
    await fn({ sink, identity, root: identity.lineage.lease_id });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("TurnEnvelopeState matches the SqliteSink.latestTurnEnvelope shape", () => {
  const st = new TurnEnvelopeState();
  assert.equal(st.latestTurnEnvelope("s", 1), null);
  st.set("s", 1, { envelope: "ExecuteLocal", category: "Testing", approval: "allow" });
  assert.deepEqual(st.latestTurnEnvelope("s", 1), {
    envelope: "ExecuteLocal", category: "Testing", approval: "allow", egress: [],
  });
  assert.equal(st.latestTurnEnvelope("s", 2), null);
  assert.equal(st.source()("s", 1).envelope, "ExecuteLocal");
});

test("mintTurnChild with an in-memory source mints the same as the ledger source (with approver)", async () => {
  await withRoot(({ sink, identity, root }) => {
    const mem = new TurnEnvelopeState();
    mem.set("u", 1, { envelope: "WriteCapable", category: "Remediation", approval: "allow" });
    // WriteCapable requires an explicit approver; otherwise the broker downgrades.
    const r = mintTurnChild({ sink, identity, turn: 1, envelopeSource: mem.source(), approver: "ops" });
    assert.equal(r.minted, true);
    assert.equal(r.envelope, "WriteCapable");
    assert.equal(r.lease.parent_lease_id, root);
    assert.equal(identity.lineage.lease_id, r.lease.lease_id);
    assert.equal(identity.lineage.envelope, "WriteCapable");
  });
});

test("a classified Publish turn keeps the catalog row's egress on its lease; held, it gets none", async () => {
  const github = [{ audience: "github", scopes: ["repo.push"] }];
  for (const approver of ["ops", null]) {
    await withRoot(({ sink, identity }) => {
      const mem = new TurnEnvelopeState();
      mem.set("u", 1, { envelope: "WriteCapable", category: "Publish", approval: "require_approval", egress: github });
      const r = mintTurnChild({ sink, identity, turn: 1, envelopeSource: mem.source(), approver });
      assert.equal(r.minted, true);
      assert.equal(r.held, approver === null);
      assert.equal(r.envelope, approver ? "WriteCapable" : "ReadOnly");
      assert.deepEqual(r.lease.egress, approver ? github : []);
      assert.deepEqual(identity.lineage.egress, approver ? github : []);
    });
  }
});

test("in-memory source: WriteCapable without an approver is downgraded to a minted ReadOnly child", async () => {
  await withRoot(({ sink, identity, root }) => {
    const mem = new TurnEnvelopeState();
    mem.set("u", 1, { envelope: "WriteCapable", approval: "require_approval" });
    const r = mintTurnChild({ sink, identity, turn: 1, envelopeSource: mem.source() });
    assert.equal(r.held, true);
    assert.equal(r.minted, true);
    assert.equal(r.envelope, "ReadOnly");
    assert.equal(r.lease.parent_lease_id, root);
  });
});
