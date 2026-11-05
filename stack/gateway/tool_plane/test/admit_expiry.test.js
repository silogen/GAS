// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Only an admitted call slides a lease's expiry, and its axis.toolcall.intent
// carries the result: that is what lets the ledger check accept the new expiry.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { SessionIdentity } from "../identity.js";
import { BLOCK_REASON } from "../disposition.js";
import { commitLineageStart, commitRunAdmit, commitTurnChild } from "../broker.js";
import { ENVELOPE } from "../../../shared/envelope_policy.js";

async function withSink(fn) {
  let now = 1_000;
  const dir = await mkdtemp(join(tmpdir(), "admit-expiry-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath, clock: () => now, ttlSec: 10 });
  try {
    await fn({ sink, dbPath, at: (t) => (now = t) });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const identityFor = (session) => new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "dev", AXIS_TENANT: "t1" });

const admit = (sink, identity, seq, extra = {}) =>
  commitRunAdmit(sink, { identity, seq, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [], ...extra });

function intents(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db
      .prepare("SELECT data FROM events WHERE event = 'axis.toolcall.intent' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

test("an admitted call slides the root's expiry, and its intent carries it", async () => {
  await withSink(({ sink, dbPath, at }) => {
    const identity = identityFor("s-slide");
    assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
    const root = identity.lineage.lease_id;
    assert.equal(sink.leases().get(root).expiry, 1_010);
    at(1_008);
    assert.equal(admit(sink, identity, 0).admission.run, true);
    assert.equal(sink.leases().get(root).expiry, 1_018);
    const [intent] = intents(dbPath);
    assert.equal(intent.expiry.root_lease_id, root);
    assert.equal(intent.expiry.root, 1_018);
    at(1_015);
    assert.equal(admit(sink, identity, 1).admission.run, true, "inside the slid window");
    assert.equal(sink.leases().integrityReport().ok, true);
  });
});

test("a turn child's admitted call slides the root and the child, under the root's expiry", async () => {
  await withSink(({ sink, dbPath, at }) => {
    const identity = identityFor("s-child");
    commitLineageStart(sink, { identity, env: {} });
    const root = identity.lineage.lease_id;
    at(1_004);
    const child = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], env: {} }).lease;
    assert.equal(child.expiry, 1_010);
    const asChild = identity.forCall();
    asChild.bindLease(child);
    at(1_008);
    assert.equal(admit(sink, asChild, 0).admission.run, true);
    assert.equal(sink.leases().get(root).expiry, 1_018);
    assert.equal(sink.leases().get(child.lease_id).expiry, 1_018);
    const [intent] = intents(dbPath);
    assert.deepEqual(
      [intent.lease_id, intent.expiry.root_lease_id, intent.expiry.lease],
      [child.lease_id, root, 1_018],
    );
    assert.equal(sink.leases().integrityReport().ok, true);
  });
});

test("a refused call moves no expiry, and an expiry edited outside the broker blocks the next call", async () => {
  await withSink(({ sink, dbPath, at }) => {
    const identity = identityFor("s-refuse");
    commitLineageStart(sink, { identity, env: {} });
    const root = identity.lineage.lease_id;
    at(1_008);
    const refused = admit(sink, identity, 0, { policyWouldDeny: true });
    assert.equal(refused.admission.run, false);
    assert.equal(sink.leases().get(root).expiry, 1_010);
    assert.equal(intents(dbPath).length, 0);

    const db = new Database(dbPath);
    db.prepare("UPDATE leases SET expiry = ? WHERE lease_id = ?").run(9_999, root);
    db.close();
    const blocked = admit(sink, identity, 1);
    assert.equal(blocked.admission.run, false);
    assert.equal(blocked.admission.block_reason, BLOCK_REASON.ledger_state_mismatch);
  });
});
