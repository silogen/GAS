// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import {
  L4_TYPE,
  encodeRecord,
  l4TypeForLeaseOp,
  recordHead,
  sha256hex,
  verifyAuthorityRows,
} from "./authority_log.js";
import { LEASE_CODE, LEASE_OP, LeaseAuthority, migrateLeaseAuthority } from "./lease_authority.js";
import { SqliteSink } from "./sqlite_sink.js";
import { APPLY_STATUS } from "./effect_grant.js";

async function withDb(fn) {
  const dir = await mkdtemp(join(tmpdir(), "l4-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    await fn(db, dir);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const mint = (store, id, parent = null, extra = {}) =>
  store.apply({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, parent_lease_id: parent, ...extra });

const logRows = (db) => db.prepare("SELECT * FROM authority_log ORDER BY seq").all();

test("record bytes and heads match the committed vectors", async () => {
  const { vectors } = JSON.parse(await readFile(new URL("./authority_log.vectors.json", import.meta.url), "utf8"));
  assert.ok(vectors.length >= 3);
  for (const v of vectors) {
    assert.equal(sha256hex(v.payload), v.payload_sha256, `payload ${v.seq}`);
    const record = encodeRecord(v);
    assert.equal(record.toString("hex"), v.record_hex, `record ${v.seq}`);
    assert.equal(recordHead(v.prev_hash, record), v.head, `head ${v.seq}`);
  }
  for (let i = 1; i < vectors.length; i += 1) assert.equal(vectors[i].prev_hash, vectors[i - 1].head);
});

test("every lease op has an L4 mapping; renew writes nothing; unknown ops throw", () => {
  for (const op of Object.values(LEASE_OP)) assert.doesNotThrow(() => l4TypeForLeaseOp(op, {}), op);
  assert.equal(l4TypeForLeaseOp("mint", { parent_lease_id: null }), L4_TYPE.mint);
  assert.equal(l4TypeForLeaseOp("mint", { parent_lease_id: "P" }), L4_TYPE.hop);
  assert.equal(l4TypeForLeaseOp("authority_change", {}), L4_TYPE.renew);
  assert.equal(l4TypeForLeaseOp("revoke", {}), L4_TYPE.revoke);
  assert.equal(l4TypeForLeaseOp("complete_drain", {}), L4_TYPE.revoke);
  assert.equal(l4TypeForLeaseOp("renew", {}), null);
  assert.throws(() => l4TypeForLeaseOp("expire", {}), /no L4 type/);
});

test("only transitions enter the log, in one verifiable chain", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    assert.equal(mint(store, "L1").ok, true);
    assert.equal(mint(store, "L2", "L1", { envelope: "ExecuteLocal" }).ok, true);
    assert.equal(store.apply({ command_id: "r1", op: LEASE_OP.renew, lease_id: "L1", expected_epoch: 1 }).ok, true);
    assert.equal(store.apply({ command_id: "a1", op: LEASE_OP.authority_change, lease_id: "L1", expected_epoch: 1 }).ok, true);
    assert.equal(store.apply({ command_id: "v1", op: LEASE_OP.revoke, lease_id: "L2" }).ok, true);
    assert.equal(store.apply({ command_id: "v2", op: LEASE_OP.revoke, lease_id: "L2" }).ok, true);
    assert.equal(store.apply({ command_id: "d1", op: LEASE_OP.complete_drain, lease_id: "L2" }).ok, true);
    const rows = logRows(db);
    assert.deepEqual(
      rows.map((r) => [r.type, r.lease_id, r.epoch, r.state]),
      [
        ["mint", "L1", 1, "ACTIVE"],
        ["hop", "L2", 1, "ACTIVE"],
        ["renew", "L1", 2, "ACTIVE"],
        ["revoke", "L2", 1, "DRAINING"],
        ["revoke", "L2", 1, "REVOKED"],
      ],
    );
    assert.equal(JSON.parse(rows[1].payload).envelope, "ExecuteLocal");
    assert.equal(verifyAuthorityRows(rows).ok, true);
    assert.equal(store.integrityReport().ok, true);
  });
});

test("a leases row edited outside the broker is refused as state_mismatch", async () => {
  await withDb((db) => {
    const seen = [];
    const store = new LeaseAuthority(db, { onIntegrity: (d) => seen.push(d) });
    mint(store, "L1");
    mint(store, "L2", "L1");
    store.apply({ command_id: "v", op: LEASE_OP.revoke, lease_id: "L2" });
    db.prepare("UPDATE leases SET state = 'ACTIVE' WHERE lease_id = 'L2'").run();
    const unrevoked = store.apply({ command_id: "r", op: LEASE_OP.renew, lease_id: "L2", expected_epoch: 1 });
    assert.equal(unrevoked.code, LEASE_CODE.state_mismatch);
    assert.equal(seen.at(-1).field, "state");

    db.prepare("UPDATE leases SET envelope = 'WriteCapable' WHERE lease_id = 'L1'").run();
    const widened = store.apply({ command_id: "r2", op: LEASE_OP.renew, lease_id: "L1", expected_epoch: 1 });
    assert.equal(widened.code, LEASE_CODE.state_mismatch);
    assert.equal(store.getVerified("L1"), null);
    assert.equal(store.get("L1").envelope, "WriteCapable");

    const report = store.integrityReport();
    assert.equal(report.ok, false);
    assert.deepEqual(report.mismatches.map((m) => [m.lease_id, m.field]).sort(), [
      ["L1", "envelope"],
      ["L2", "state"],
    ]);
  });
});

test("an injected lease row and an epoch rewind are both refused", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    mint(store, "L1");
    store.apply({ command_id: "a", op: LEASE_OP.authority_change, lease_id: "L1", expected_epoch: 1 });
    db.prepare("UPDATE leases SET lease_epoch = 1 WHERE lease_id = 'L1'").run();
    assert.equal(store.apply({ command_id: "r", op: LEASE_OP.renew, lease_id: "L1", expected_epoch: 1 }).code, LEASE_CODE.state_mismatch);
    db.prepare("INSERT INTO leases (lease_id, lease_epoch, created_at, state) VALUES ('L-FAKE', 1, 0, 'ACTIVE')").run();
    assert.equal(store.apply({ command_id: "r2", op: LEASE_OP.renew, lease_id: "L-FAKE", expected_epoch: 1 }).code, LEASE_CODE.state_mismatch);
  });
});

test("an edited log record breaks the chain and every check refuses", async () => {
  await withDb((db) => {
    mint(new LeaseAuthority(db), "L1");
    db.prepare("UPDATE authority_log SET payload = replace(payload, 'L1', 'LX') WHERE seq = 1").run();
    const reopened = new LeaseAuthority(db);
    const report = reopened.integrityReport();
    assert.equal(report.ok, false);
    assert.match(report.broken, /payload changed at seq 1/);
    assert.equal(reopened.apply({ command_id: "r", op: LEASE_OP.renew, lease_id: "L1", expected_epoch: 1 }).code, LEASE_CODE.state_mismatch);
  });
});

test("a deleted log is broken on reopen, never re-adopted", async () => {
  await withDb((db) => {
    mint(new LeaseAuthority(db), "L1");
    db.prepare("DELETE FROM authority_log").run();
    const reopened = new LeaseAuthority(db);
    assert.match(reopened.integrityReport().broken, /empty but was started, under 1 lease/);
  });
});

test("a started ledger that has minted nothing yet reopens clean, and then mints", async () => {
  await withDb((db) => {
    new LeaseAuthority(db);
    const reopened = new LeaseAuthority(db);
    assert.equal(reopened.integrityReport().ok, true);
    assert.equal(mint(reopened, "L1").ok, true);
    assert.equal(new LeaseAuthority(db).integrityReport().ok, true);
  });
});

test("first open adopts existing leases once, anchored to the older chain", async () => {
  await withDb((db) => {
    migrateLeaseAuthority(db);
    db.prepare("INSERT INTO leases (lease_id, campaign_id, lease_epoch, created_at, state) VALUES ('R', 'R', 3, 1, 'ACTIVE')").run();
    db.prepare("INSERT INTO authority_history (time, op, lease_id, command_id, data) VALUES (1, 'mint', 'R', 'm', '{\"x\":1}')").run();
    const store = new LeaseAuthority(db);
    const rows = logRows(db);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].epoch, 3);
    assert.equal(JSON.parse(rows[0].payload).legacy_authority_head, sha256hex('{"x":1}'));
    assert.equal(store.apply({ command_id: "r", op: LEASE_OP.renew, lease_id: "R", expected_epoch: 3 }).ok, true);
    new LeaseAuthority(db);
    assert.equal(logRows(db).length, 1);
  });
});

test("a rolled-back outer transaction leaves no stale fold behind", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    mint(store, "L1");
    assert.throws(() =>
      db.transaction(() => {
        assert.equal(store.applyNested({ command_id: "mint:L2", op: LEASE_OP.mint, lease_id: "L2", parent_lease_id: "L1" }).ok, true);
        store.getVerified("L1");
        throw new Error("abort");
      })(),
    );
    assert.equal(mint(store, "L3", "L1", { envelope: "ReadOnly" }).ok, true);
    assert.equal(store.apply({ command_id: "r", op: LEASE_OP.renew, lease_id: "L3", expected_epoch: 1 }).ok, true);
    assert.equal(store.integrityReport().ok, true);
  });
});

test("publish grants: tampered fixed columns or a reset apply read as absent", async () => {
  await withDb(async (_db, dir) => {
    const sink = new SqliteSink({ dbPath: join(dir, "grants.db") });
    try {
      for (const [id, parent] of [["L-ROOT", null], ["L-PUB", "L-ROOT"], ["L-TEST", "L-ROOT"]]) {
        assert.equal(sink.applyLeaseCommand({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, parent_lease_id: parent }).ok, true);
      }
      const minted = sink.recordPublishGrant({
        command_id: "C1",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest: [{ path: "MARKER", hash: "sha256:" + "c".repeat(64) }],
        commit_sha: "b".repeat(40),
        precondition: "0".repeat(40),
      });
      assert.equal(minted.ok, true);
      assert.equal(sink.publishGrant("C1").commit_sha, "b".repeat(40));
      assert.equal(sink.consumePublishGrant("C1", { status: APPLY_STATUS.applied }).ok, true);
      assert.ok(sink.publishGrant("C1").consumed_at);

      const db = new Database(join(dir, "grants.db"));
      db.prepare("UPDATE publish_grants SET consumed_at = NULL, apply_receipt = NULL WHERE command_id = 'C1'").run();
      assert.equal(sink.publishGrant("C1"), null);
      db.prepare("UPDATE publish_grants SET commit_sha = ? WHERE command_id = 'C1'").run("e".repeat(40));
      assert.equal(sink.publishGrant("C1"), null);
      db.close();

      const events = sink.leases() && new Database(join(dir, "grants.db"), { readonly: true });
      const mismatches = events.prepare("SELECT data FROM events WHERE event = 'axis.ledger.state_mismatch'").all();
      events.close();
      assert.ok(mismatches.length >= 1);
    } finally {
      sink.close();
    }
  });
});
