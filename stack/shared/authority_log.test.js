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
  AuthorityFold,
  INTENT_EVENT,
  L4_TYPE,
  bindAuthorityLog,
  encodeRecord,
  l4TypeForLeaseOp,
  migrateAuthorityLog,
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
  assert.equal(l4TypeForLeaseOp("complete", {}), L4_TYPE.end);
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

test("a replayed command reads its lease as a fresh one does: an edit outside the broker is refused", async () => {
  await withDb((db) => {
    const seen = [];
    const store = new LeaseAuthority(db, { onIntegrity: (d) => seen.push(d) });
    mint(store, "L1");
    const renew = { command_id: "r", op: LEASE_OP.renew, lease_id: "L1", expected_epoch: 1 };
    assert.equal(store.apply(renew).ok, true);
    assert.equal(store.apply(renew).code, "replay");
    db.prepare("UPDATE leases SET envelope = 'WriteCapable' WHERE lease_id = 'L1'").run();
    for (const cmd of [renew, { command_id: "mint:L1", op: LEASE_OP.mint, lease_id: "L1", parent_lease_id: null }]) {
      const replayed = store.apply(cmd);
      assert.equal(replayed.ok, false, cmd.command_id);
      assert.equal(replayed.replay, true, cmd.command_id);
      assert.equal(replayed.code, LEASE_CODE.state_mismatch, cmd.command_id);
      assert.equal(seen.at(-1).field, "envelope", cmd.command_id);
    }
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

test("completing, an idle cone joining COMPLETED and expiry each enter the log", async () => {
  await withDb((db) => {
    let now = 1_000;
    const store = new LeaseAuthority(db, { clock: () => now, ttlSec: 10 });
    mint(store, "R");
    mint(store, "C", "R");
    assert.equal(store.apply({ command_id: "done", op: LEASE_OP.complete, lease_id: "R" }).lease.state, "COMPLETING");
    store.apply({ command_id: "v", op: LEASE_OP.revoke, lease_id: "C" });
    store.apply({ command_id: "d", op: LEASE_OP.complete_drain, lease_id: "C" });
    assert.equal(store.get("R").state, "COMPLETED");
    mint(store, "X");
    now = 1_020;
    assert.equal(store.evaluateExpiry("X").state, "EXPIRED");
    assert.deepEqual(
      logRows(db)
        .slice(2)
        .map((r) => [r.type, r.lease_id, r.state, JSON.parse(r.payload).op]),
      [
        ["end", "R", "COMPLETING", "complete"],
        ["revoke", "C", "DRAINING", "revoke"],
        ["revoke", "C", "REVOKED", "complete_drain"],
        ["end", "R", "COMPLETED", "join"],
        ["mint", "X", "ACTIVE", "mint"],
        ["end", "X", "EXPIRED", "expire"],
      ],
    );
    assert.equal(new LeaseAuthority(db, { clock: () => now, ttlSec: 10 }).integrityReport().ok, true);
  });
});

test("a kernel-named owner's uid is fixed by the log like the user, and a root's children inherit it", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    mint(store, "R", null, { principal_user: "alice", principal_tenant: "t", principal_uid: 1001, principal_source: "kernel" });
    mint(store, "C", "R");
    for (const id of ["R", "C"]) {
      const row = store.get(id);
      assert.deepEqual([row.principal_user, row.principal_uid, row.principal_source], ["alice", 1001, "kernel"], id);
    }
    mint(store, "A", null, { principal_user: "bob", principal_tenant: "t" });
    assert.deepEqual([store.get("A").principal_uid, store.get("A").principal_source], [null, null], "an asserted owner has no uid");
    const logged = (id) => JSON.parse(db.prepare("SELECT payload FROM authority_log WHERE lease_id = ? ORDER BY seq LIMIT 1").get(id).payload);
    assert.deepEqual([logged("R").principal_uid, logged("R").principal_source], [1001, "kernel"]);
    assert.equal("principal_uid" in logged("A"), false, "an asserted owner's record is as it was");
    db.prepare("UPDATE leases SET principal_uid = 1002 WHERE lease_id = 'R'").run();
    db.prepare("UPDATE leases SET principal_uid = 1003, principal_source = 'kernel' WHERE lease_id = 'A'").run();
    for (const id of ["R", "A"]) {
      const r = store.apply({ command_id: `r:${id}`, op: LEASE_OP.renew, lease_id: id, expected_epoch: 1 });
      assert.equal(r.code, LEASE_CODE.state_mismatch, id);
    }
    assert.deepEqual(
      store.integrityReport().mismatches.map((m) => [m.lease_id, m.field]),
      [
        ["R", "principal_uid"],
        ["A", "principal_uid"],
      ],
    );
  });
});

test("an expiry, an AXIS grant or an owner edited outside the broker is refused", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    for (const id of ["L1", "L2", "L3"]) {
      mint(store, id, null, { axis: ["gpu"], principal_user: "alice", principal_tenant: "t" });
    }
    db.prepare("UPDATE leases SET expiry = ? WHERE lease_id = 'L1'").run(Date.now() / 1000 + 365 * 86400);
    db.prepare(`UPDATE leases SET axis = '["gpu","net"]' WHERE lease_id = 'L2'`).run();
    db.prepare("UPDATE leases SET principal_user = 'mallory' WHERE lease_id = 'L3'").run();
    for (const id of ["L1", "L2", "L3"]) {
      const r = store.apply({ command_id: `r:${id}`, op: LEASE_OP.renew, lease_id: id, expected_epoch: 1 });
      assert.equal(r.code, LEASE_CODE.state_mismatch, id);
    }
    assert.deepEqual(
      store.integrityReport().mismatches.map((m) => [m.lease_id, m.field]),
      [
        ["L1", "expiry"],
        ["L2", "axis"],
        ["L3", "principal_user"],
      ],
    );
  });
});

test("a subagent's depth is in the log, and an edit to it outside the broker is refused", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    mint(store, "R");
    mint(store, "S", "R", { subagent_depth: 1 });
    mint(store, "T", "R");
    const payloads = Object.fromEntries(logRows(db).map((r) => [r.lease_id, JSON.parse(r.payload)]));
    assert.equal(payloads.S.subagent_depth, 1);
    assert.equal("subagent_depth" in payloads.T, false, "a lease that is no subagent's records none, as before");
    assert.equal(store.integrityReport().ok, true);
    db.prepare("UPDATE leases SET subagent_depth = NULL WHERE lease_id = 'S'").run();
    db.prepare("UPDATE leases SET subagent_depth = 2 WHERE lease_id = 'T'").run();
    for (const id of ["S", "T"]) {
      const r = store.apply({ command_id: `r:${id}`, op: LEASE_OP.renew, lease_id: id, expected_epoch: 1 });
      assert.equal(r.code, LEASE_CODE.state_mismatch, id);
    }
    assert.deepEqual(
      store.integrityReport().mismatches.map((m) => [m.lease_id, m.field]),
      [
        ["S", "subagent_depth"],
        ["T", "subagent_depth"],
      ],
    );
  });
});

test("a work-root's rows are in the log, only on the root, and an edit to them outside the broker is refused", async () => {
  await withDb((db) => {
    const store = new LeaseAuthority(db);
    mint(store, "R", null, { ceiling: ["Research", "Investigation", "Research"] });
    mint(store, "C", "R", { ceiling: ["Publish"] });
    mint(store, "Q");
    const payloads = Object.fromEntries(logRows(db).map((r) => [r.lease_id, JSON.parse(r.payload)]));
    assert.equal(payloads.R.ceiling, '["Investigation","Research"]');
    assert.equal("ceiling" in payloads.C, false, "a child carries none: the root's rows hold its whole work");
    assert.equal("ceiling" in payloads.Q, false, "a root minted without rows records none, as before");
    assert.deepEqual(store.get("R").ceiling, ["Investigation", "Research"]);
    assert.equal(store.get("C").ceiling, null);
    assert.equal(store.integrityReport().ok, true);
    db.prepare(`UPDATE leases SET ceiling = '["Investigation","Publish","Research"]' WHERE lease_id = 'R'`).run();
    db.prepare(`UPDATE leases SET ceiling = '[]' WHERE lease_id = 'Q'`).run();
    for (const id of ["R", "Q"]) {
      const r = store.apply({ command_id: `r:${id}`, op: LEASE_OP.renew, lease_id: id, expected_epoch: 1 });
      assert.equal(r.code, LEASE_CODE.state_mismatch, id);
    }
    assert.deepEqual(
      store.integrityReport().mismatches.map((m) => [m.lease_id, m.field]),
      [
        ["R", "ceiling"],
        ["Q", "ceiling"],
      ],
    );
  });
});

test("first open adopts a subagent's depth with its lease", async () => {
  await withDb((db) => {
    migrateLeaseAuthority(db);
    db.prepare("INSERT INTO leases (lease_id, campaign_id, lease_epoch, created_at, state) VALUES ('R', 'R', 1, 1, 'ACTIVE')").run();
    db.prepare(
      "INSERT INTO leases (lease_id, parent_lease_id, campaign_id, lease_epoch, created_at, state, subagent_depth) VALUES ('S', 'R', 'R', 1, 2, 'ACTIVE', 1)",
    ).run();
    const store = new LeaseAuthority(db);
    const adopted = Object.fromEntries(logRows(db).map((r) => [r.lease_id, JSON.parse(r.payload)]));
    assert.equal(adopted.S.subagent_depth, 1);
    assert.equal("subagent_depth" in adopted.R, false);
    assert.equal(store.integrityReport().ok, true);
  });
});

test("a root's expiry nulled outside the broker is not touched into a fresh TTL", async () => {
  await withDb((db) => {
    let now = 1_000;
    const store = new LeaseAuthority(db, { clock: () => now, ttlSec: 10 });
    mint(store, "R");
    now = 1_009;
    db.prepare("UPDATE leases SET expiry = NULL WHERE lease_id = 'R'").run();
    store.touchRootExpiry("R");
    assert.equal(store.get("R").expiry, null);
    assert.equal(logRows(db).length, 1);
    const r = store.apply({ command_id: "r", op: LEASE_OP.renew, lease_id: "R", expected_epoch: 1 });
    assert.equal(r.code, LEASE_CODE.state_mismatch);
  });
});

test("a slide is explained only by its intent, and a rolled-back intent is forgotten", async () => {
  await withDb((db) => {
    db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL, event TEXT, session TEXT,
                                  campaign_id TEXT, lease_id TEXT, data TEXT)`);
    const intent = db.prepare("INSERT INTO events (time, event, lease_id, data) VALUES (?, ?, ?, ?)");
    let now = 1_000;
    const store = new LeaseAuthority(db, { clock: () => now, ttlSec: 10 });
    mint(store, "R");
    now = 1_005;
    const admit = ({ withIntent = true, abort = false } = {}) =>
      db.transaction(() => {
        const expiry = store.slideExpiry("R");
        if (withIntent) intent.run(now, INTENT_EVENT, "R", JSON.stringify({ event: INTENT_EVENT, lease_id: "R", expiry }));
        assert.ok(store.getVerified("R") || !withIntent);
        if (abort) throw new Error("abort");
        return expiry;
      })();

    assert.throws(() => admit({ abort: true }), /abort/);
    assert.equal(store.get("R").expiry, 1_010);
    assert.ok(store.getVerified("R"), "the rolled-back slide is not expected");

    now = 1_006;
    assert.equal(admit().root, 1_016);
    assert.equal(store.integrityReport().ok, true);

    now = 1_007;
    admit({ withIntent: false });
    assert.deepEqual(
      store.integrityReport().mismatches.map((m) => [m.lease_id, m.field, m.log_value]),
      [["R", "expiry", 1_016]],
    );
  });
});

test("an intent explains a slide on a lease an older log minted without ttl_sec", async () => {
  await withDb((db) => {
    migrateAuthorityLog(db);
    db.exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL, event TEXT, session TEXT,
                                  campaign_id TEXT, lease_id TEXT, data TEXT)`);
    const log = bindAuthorityLog(db);
    log.append({ type: L4_TYPE.mint, lease_id: "R", epoch: 1, state: "ACTIVE", payload: { op: "mint", campaign_id: "R" } });
    log.append({ type: L4_TYPE.renew, lease_id: "R", epoch: 1, state: "ACTIVE", payload: { op: "touch", expiry: 1_010, campaign_id: "R" } });
    const expiry = { root_lease_id: "R", root: 1_020, lease: 1_020, log_seq: log.seq() };
    db.prepare("INSERT INTO events (time, event, lease_id, data) VALUES (1, ?, 'R', ?)").run(
      INTENT_EVENT,
      JSON.stringify({ event: INTENT_EVENT, lease_id: "R", expiry }),
    );
    const fold = new AuthorityFold().sync(db);
    const row = { lease_id: "R", parent_lease_id: null, lease_epoch: 1, state: "ACTIVE", campaign_id: "R", expiry: "1020" };
    assert.equal(fold.compareLease(row), null);
    assert.equal(fold.compareLease({ ...row, expiry: "1030" }).field, "expiry");
  });
});

test("a started ledger's identity stamp is logged", async () => {
  await withDb(async (_db, dir) => {
    const dbPath = join(dir, "stamp.db");
    let sink = new SqliteSink({ dbPath });
    try {
      assert.equal(sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" }).ok, true);
      sink.emit({ event: "axis.session_start", time: 1, lease_id: "R", identity: { session: "s", user: "alice", tenant: "t" } });
    } finally {
      sink.close();
    }
    sink = new SqliteSink({ dbPath });
    try {
      assert.equal(sink.leases().get("R").principal_user, "alice");
      assert.equal(sink.leases().integrityReport().ok, true);
    } finally {
      sink.close();
    }
    const db = new Database(dbPath, { readonly: true });
    const last = db.prepare("SELECT type, payload FROM authority_log ORDER BY seq DESC LIMIT 1").get();
    db.close();
    assert.equal(last.type, L4_TYPE.renew);
    assert.deepEqual(JSON.parse(last.payload), { op: "stamp", principal_user: "alice", principal_tenant: "t", campaign_id: "R" });
  });
});
