// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Desk checkpointer against a real witness over HTTP: the tampering cases the
// witness exists for, each with the honest case beside it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteSink } from "./sqlite_sink.js";
import { LEASE_OP } from "./lease_authority.js";
import { SoftwareSigner, writeSoftwareKey } from "./ledger_signer.js";
import { WitnessClient, auditLedger, checkpointBytes, cosignatureOk, startLedgerChecks } from "./ledger_checkpoint.js";
import { writeTombstone } from "./ledger_tombstone.js";
import { authorityFixture } from "./authority_test_support.js";
import { TpmAttestor, startMeasurements } from "../broker/attestation.js";
import { fakeTpm } from "../broker/test_support.js";
import { enrollAk, pinMeasurements } from "../witness/attestation.js";
import { WitnessStore } from "../witness/store.js";
import { checkSilence, enroll } from "../witness/core.js";
import { createWitness } from "../witness/witnessd.mjs";

const CLI = fileURLToPath(new URL("../scripts/ledger_checkpoint.mjs", import.meta.url));
const run = promisify(execFile);

async function withWorld(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ledger-cp-"));
  const store = new WitnessStore(join(dir, "witness"));
  store.initKey();
  const witness = createWitness({ store, maxSilenceS: 900 });
  const server = createServer(witness.handle);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}`;
  const keyFile = join(dir, "desk.key");
  const { publicKeyPem } = writeSoftwareKey(keyFile);
  const sinks = [];
  const world = {
    dir,
    store,
    url,
    publicKeyPem,
    witnessPub: readFileSync(join(dir, "witness", "witness-key.pub.pem"), "utf8"),
    signer: new SoftwareSigner({ keyFile }),
    dbPath: join(dir, "audit.db"),
    openDesk(opts = {}) {
      const sink = new SqliteSink({ dbPath: opts.dbPath || world.dbPath });
      sinks.push(sink);
      const events = [];
      const cp = sink.createCheckpointer({
        signer: opts.signer || world.signer,
        witness: opts.witness || new WitnessClient({ url }),
        witnessPublicKeyPem: opts.witnessPublicKeyPem ?? world.witnessPub,
        intervalMs: 0,
        heartbeatMs: opts.heartbeatMs ?? 300_000,
        snapshotDir: opts.snapshotDir ?? null,
        snapshotIntervalMs: opts.snapshotIntervalMs,
        now: opts.now,
        emit: (name, fields) => {
          events.push({ name, ...fields });
          sink.emit({ event: name, time: Date.now() / 1000, ...fields });
        },
      });
      return { sink, cp, events };
    },
    enrollDesk(ledgerId, pem = world.publicKeyPem) {
      return enroll(store, { ledgerId, publicKeyPem: pem, desk: "test-desk", by: "it-test" });
    },
    closeAll() {
      for (const s of sinks.splice(0)) s.close();
    },
  };
  try {
    await fn(world);
  } finally {
    world.closeAll();
    await new Promise((r) => server.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
}

function work(sink, n = 3, tag = "w") {
  for (let i = 0; i < n; i += 1) sink.emit({ event: "axis.toolcall", time: Date.now() / 1000, note: `${tag}-${i}` });
}

test("the writer's start checks: a moved ledger and, in production, an edited one are refused", async () => {
  await withWorld(async (world) => {
    const movedPath = join(world.dir, "moved.db");
    writeTombstone(movedPath, { moved_to: "/var/lib/gas-broker/audit.db", at: 1, by: "test" });
    const moved = new SqliteSink({ dbPath: movedPath });
    try {
      assert.throws(() => startLedgerChecks({ sink: moved }), /moved to \/var\/lib\/gas-broker\/audit\.db/);
    } finally {
      moved.close();
    }

    const first = new SqliteSink({ dbPath: world.dbPath });
    first.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
    first.close();
    const db = new Database(world.dbPath);
    db.prepare("UPDATE leases SET envelope = 'WriteCapable' WHERE lease_id = 'R'").run();
    db.close();
    const env = { LEDGER_SIGNER: "software", LEDGER_SIGNING_KEY_FILE: join(world.dir, "desk.key") };
    const edited = new SqliteSink({ dbPath: world.dbPath });
    try {
      assert.throws(() => startLedgerChecks({ sink: edited, env, production: true }), /ledger integrity: R envelope/);
      const logged = [];
      const dev = startLedgerChecks({ sink: edited, env, log: (m) => logged.push(m) });
      assert.ok(logged.includes("integrity: R envelope"));
      await dev.ready;
      assert.equal((await dev.checkpointer.stop("stop")).reason, "stop");
    } finally {
      edited.close();
    }
  });
});

test("checkpoints are witnessed, cosigned, and pending ones drain after IT enrolls", async () => {
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    sink.applyLeaseCommand({ command_id: "mint:L1", op: LEASE_OP.mint, lease_id: "L1" });
    work(sink);
    await cp.start({ enforce: true });
    assert.equal(cp.health().last_error, "not_enrolled");
    assert.equal(cp.health().witnessed_seq, 0);

    w.enrollDesk(cp.ledgerId);
    work(sink, 2, "after-enroll");
    await cp.tick("manual");
    const h = cp.health();
    assert.equal(h.refused, null);
    assert.equal(h.witnessed_seq, h.last_seq);
    assert.ok(h.last_seq >= 2);
    const latest = w.store.latest(cp.ledgerId);
    assert.equal(latest.seq, h.last_seq);
    assert.equal(latest.body.logs.authority.size, 1);
    const reader = new Database(w.dbPath, { readonly: true });
    try {
      assert.equal(auditLedger(reader, latest.body.logs).ok, true);
    } finally {
      reader.close();
    }
  });
});

test("a revoke is checkpointed and witnessed at once, and its receipt covers the revoke record", async () => {
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
    await cp.start();
    const before = cp.health().last_seq;

    sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    const receipt = await cp.revoked();
    const reader = new Database(w.dbPath, { readonly: true });
    const revoke = reader.prepare("SELECT seq FROM authority_log WHERE type = 'revoke' AND lease_id = 'R'").get();
    reader.close();
    assert.equal(cp.health().last_seq, before + 1, "one checkpoint for the revoke, not one per call");
    assert.equal(receipt.body.reason, "revoke");
    assert.ok(receipt.body.logs.authority.size >= revoke.seq);
    assert.equal(
      cosignatureOk(w.witnessPub, receipt.witnessed, { ledger_id: cp.ledgerId, seq: receipt.seq, body_hash: receipt.body_hash }),
      true,
    );
    assert.equal(typeof receipt.witnessed.statement.witnessed_at, "number");
    assert.equal(w.store.latest(cp.ledgerId).seq, receipt.seq);
    assert.deepEqual(cp.witnessFor(revoke.seq), receipt);

    // A replayed revoke changes nothing and asks for no checkpoint.
    sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    await cp.tick("interval");
    assert.equal(cp.health().last_seq, before + 1);
  });
});

test("a revoke while the witness is down still holds, is reported unwitnessed, and is witnessed when it is back", async () => {
  await withWorld(async (w) => {
    let down = false;
    const fetchImpl = (...args) => (down ? Promise.reject(new TypeError("fetch failed")) : globalThis.fetch(...args));
    const { sink, cp, events } = w.openDesk({ witness: new WitnessClient({ url: w.url, fetchImpl }) });
    w.enrollDesk(cp.ledgerId);
    sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
    await cp.start();

    down = true;
    const revoked = sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    assert.equal(revoked.ok, true);
    assert.notEqual(sink.leases().get("R").state, "ACTIVE", "the revoke takes effect without the witness");
    assert.equal(await cp.revoked(), null);
    const unwitnessed = events.find((e) => e.name === "axis.ledger.revoke_unwitnessed");
    assert.ok(unwitnessed);
    const reader = new Database(w.dbPath, { readonly: true });
    const revoke = reader.prepare("SELECT seq FROM authority_log WHERE type = 'revoke' AND lease_id = 'R'").get();
    reader.close();
    assert.ok(unwitnessed.authority_size >= revoke.seq);
    assert.equal(cp.witnessFor(revoke.seq), null);

    down = false;
    await cp.tick("manual");
    const receipt = cp.witnessFor(revoke.seq);
    assert.ok(receipt, "delivered once the witness answers");
    assert.equal(receipt.body.reason, "revoke");
  });
});

test("a revoke the TPM does not sign for is reported unwitnessed, and witnessed once it signs again", async () => {
  await withWorld(async (w) => {
    let broken = false;
    const signer = {
      keyId: w.signer.keyId,
      alg: w.signer.alg,
      sign: async (bytes) => {
        if (broken) throw new Error("tpm2_sign: exit 1");
        return w.signer.sign(bytes);
      },
    };
    const { sink, cp, events } = w.openDesk({ signer });
    w.enrollDesk(cp.ledgerId);
    sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
    await cp.start();

    broken = true;
    assert.equal(sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" }).ok, true);
    await assert.rejects(cp.revoked(), /tpm2_sign/);
    const told = events.filter((e) => e.name === "axis.ledger.revoke_unwitnessed");
    assert.deepEqual(told.map((e) => [e.seq, e.authority_size, e.error]), [[null, 2, "tpm2_sign: exit 1"]]);
    assert.match(sink.health().lastError, /revoke checkpoint: tpm2_sign/);

    broken = false;
    await cp.tick("interval");
    assert.ok(cp.witnessFor(2), "the next timed checkpoint has the revoke");
  });
});

test("a 5xx is no answer: the same checkpoint goes again, timed ticks waiting longer each time, a revoke at once", async () => {
  await withWorld(async (w) => {
    let t = 1_000_000;
    let mode = "up";
    let posts = 0;
    const fetchImpl = async (url, init) => {
      if (init.method !== "POST" || mode === "up") return globalThis.fetch(url, init);
      posts += 1;
      // The witness took it, and the proxy in front lost the answer.
      if (mode === "lost") await globalThis.fetch(url, init);
      return new Response("<html>Service Unavailable</html>", { status: 503 });
    };
    const { sink, cp, events } = w.openDesk({ witness: new WitnessClient({ url: w.url, fetchImpl }), now: () => t });
    w.enrollDesk(cp.ledgerId);
    sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
    await cp.start();

    mode = "lost";
    sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    assert.equal(await cp.revoked(), null);
    assert.equal(cp.health().refused, null);
    assert.match(cp.health().last_error, /http 503/);
    assert.equal(events.filter((e) => e.name === "axis.ledger.revoke_unwitnessed").length, 1);
    assert.equal(events.filter((e) => e.name === "axis.ledger.witness_refused").length, 0);
    const held = w.store.latest(cp.ledgerId).seq;

    mode = "down";
    for (const wait of [30, 60, 120, 240, 300, 300]) {
      const before = posts;
      t += wait - 1;
      await cp.tick("interval");
      assert.equal(posts, before, `not before ${wait} s`);
      t += 1;
      await cp.tick("interval");
      assert.equal(posts, before + 1, `once ${wait} s have passed`);
    }

    // Another revoke does not wait for the timer.
    mode = "up";
    sink.applyLeaseCommand({ command_id: "mint:S", op: LEASE_OP.mint, lease_id: "S" });
    sink.applyLeaseCommand({ command_id: "revoke:S", op: LEASE_OP.revoke, lease_id: "S" });
    assert.ok(await cp.revoked());
    assert.equal(cp.witnessFor(2).seq, held, "the one it already had was confirmed, not refused as a fork");
    assert.equal(cp.health().witnessed_seq, cp.health().last_seq);
    assert.deepEqual(w.store.alarms({ ledgerId: cp.ledgerId }), []);
  });
});

test("a 4xx is the witness's verdict: nothing is sent again", async () => {
  await withWorld(async (w) => {
    let posts = 0;
    let refuse = false;
    const fetchImpl = async (url, init) => {
      if (init.method !== "POST" || !refuse) return globalThis.fetch(url, init);
      posts += 1;
      return Response.json({ ok: false, alarm: "fork" }, { status: 409 });
    };
    const { sink, cp, events } = w.openDesk({ witness: new WitnessClient({ url: w.url, fetchImpl }) });
    w.enrollDesk(cp.ledgerId);
    await cp.start();
    refuse = true;
    work(sink);
    await cp.tick("manual");
    work(sink);
    await cp.tick("manual");
    assert.equal(posts, 1);
    assert.equal(cp.health().refused.alarm, "fork");
    assert.equal(events.filter((e) => e.name === "axis.ledger.witness_refused").length, 1);
  });
});

test("idle ticks skip until the heartbeat is due", async () => {
  await withWorld(async (w) => {
    let t = 1_000_000;
    const { sink, cp } = w.openDesk({ now: () => t, heartbeatMs: 300_000 });
    w.enrollDesk(cp.ledgerId);
    work(sink);
    await cp.start();
    const before = cp.health().last_seq;
    t += 10;
    assert.equal(await cp.tick("interval"), null);
    t += 400;
    const hb = await cp.tick("interval");
    assert.equal(hb.reason, "heartbeat");
    assert.equal(cp.health().witnessed_seq, before + 1);
  });
});

test("a rewritten row whose tiles are rebuilt to match is refused as inconsistent", async () => {
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    work(sink, 6);
    await cp.start();
    const ledger = new Database(w.dbPath);
    ledger.prepare("UPDATE events SET data = replace(data, 'w-2', 'w-X') WHERE id = (SELECT MIN(id) + 2 FROM events)").run();
    ledger.prepare("DELETE FROM merkle_tiles WHERE log = 'events'").run();
    ledger.prepare("DELETE FROM merkle_state WHERE log = 'events'").run();
    ledger.close();
    work(sink, 1, "next");
    await cp.tick("manual");
    assert.equal(cp.health().refused?.alarm, "inconsistent");
    assert.ok(w.store.alarms({ ledgerId: cp.ledgerId }).some((a) => a.alarm === "inconsistent"));
  });
});

test("a row edited in place without touching tiles is found by the audit and self-reported", async () => {
  await withWorld(async (w) => {
    const { sink, cp, events } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    work(sink, 5);
    await cp.start();
    const ledger = new Database(w.dbPath);
    ledger.prepare("UPDATE events SET data = replace(data, 'w-1', 'w-Y') WHERE id = (SELECT MIN(id) + 1 FROM events)").run();
    ledger.close();
    await cp.tick("manual");
    assert.ok(cp.health().audit_problems.some((p) => p.log === "events" && /checkpointed/.test(p.problem)));
    assert.ok(events.some((e) => e.name === "axis.ledger.audit_failed"));
    await new Promise((r) => setTimeout(r, 50));
    assert.ok(w.store.alarms({ ledgerId: cp.ledgerId }).some((a) => a.alarm === "self_reported"));
  });
});

test("a revoke checkpoint leaves the row re-read to the next timed tick", async () => {
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    work(sink, 5);
    sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
    await cp.start();
    const ledger = new Database(w.dbPath);
    ledger.prepare("UPDATE events SET data = replace(data, 'w-1', 'w-Y') WHERE id = (SELECT MIN(id) + 1 FROM events)").run();
    ledger.close();
    sink.applyLeaseCommand({ command_id: "revoke:R", op: LEASE_OP.revoke, lease_id: "R" });
    assert.equal((await cp.revoked()).body.reason, "revoke");
    assert.deepEqual(cp.health().audit_problems, []);
    await cp.tick("interval");
    assert.ok(cp.health().audit_problems.some((p) => p.log === "events" && /checkpointed/.test(p.problem)));
  });
});

test("a desk started while the witness is down keeps its witnessed base and sends held self-reports once it is back", async () => {
  await withWorld(async (w) => {
    let desk = w.openDesk();
    w.enrollDesk(desk.cp.ledgerId);
    work(desk.sink, 5);
    await desk.cp.start();
    await desk.cp.stop("stop");
    const witnessed = desk.cp.health().witnessed_seq;
    w.closeAll();
    const ledger = new Database(w.dbPath);
    ledger.prepare("UPDATE events SET data = replace(data, 'w-1', 'w-Y') WHERE id = (SELECT MIN(id) + 1 FROM events)").run();
    ledger.close();

    let down = true;
    const fetchImpl = (...args) => (down ? Promise.reject(new TypeError("fetch failed")) : globalThis.fetch(...args));
    desk = w.openDesk({ witness: new WitnessClient({ url: w.url, fetchImpl }) });
    await desk.cp.start();
    await new Promise((r) => setTimeout(r, 50));
    const reports = () => w.store.alarms({ ledgerId: desk.cp.ledgerId }).filter((a) => a.alarm === "self_reported").length;
    assert.equal(desk.cp.health().witnessed_seq, witnessed);
    assert.ok(desk.cp.health().audit_problems.length > 0);
    assert.equal(reports(), 0);

    down = false;
    await desk.cp.tick("manual");
    assert.equal(reports(), 1);
    assert.equal(desk.cp.health().witnessed_seq, desk.cp.health().last_seq);
  });
});

test("readers get a snapshot: written at start, at most once per interval, and at stop", async () => {
  await withWorld(async (w) => {
    const snapshots = join(w.dir, "snapshots");
    mkdirSync(snapshots);
    const { sink, cp } = w.openDesk({ snapshotDir: snapshots });
    w.enrollDesk(cp.ledgerId);
    work(sink, 3);
    await cp.start();
    const read = () => {
      const db = new Database(join(snapshots, "audit.db"), { readonly: true, fileMustExist: true });
      try {
        return {
          journal: db.pragma("journal_mode", { simple: true }),
          seq: db.prepare("SELECT MAX(seq) AS s FROM ledger_checkpoints").get().s,
          id: db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get().value,
        };
      } finally {
        db.close();
      }
    };
    const first = read();
    assert.equal(first.journal, "delete");
    assert.equal(first.id, cp.ledgerId);
    assert.equal(first.seq, cp.health().last_seq);

    work(sink, 2, "more");
    await cp.tick("manual");
    assert.equal(read().seq, first.seq);

    const res = await run(process.execPath, [CLI, "verify"], {
      env: {
        ...process.env,
        AUDIT_DB: join(snapshots, "audit.db"),
        LEDGER_WITNESS_URL: w.url,
        LEDGER_WITNESS_PUBKEY_FILE: join(w.dir, "witness", "witness-key.pub.pem"),
      },
    }).catch((e) => e);
    assert.equal(res.code ?? 0, 0, `${res.stdout}${res.stderr}`);
    const verified = JSON.parse(res.stdout);
    assert.equal(verified.snapshot, true);
    assert.equal(verified.witness.ahead_by, 1);
    assert.equal(verified.witness.last_checkpoint_cosigned, true);

    await cp.stop("stop");
    assert.equal(read().seq, cp.health().last_seq);
    assert.deepEqual(readdirSync(snapshots), ["audit.db"]);
  });
});

test("a restored older copy refuses to start, and the witness sees the fork", async () => {
  await withWorld(async (w) => {
    let desk = w.openDesk();
    w.enrollDesk(desk.cp.ledgerId);
    work(desk.sink, 3);
    await desk.cp.start();
    w.closeAll();
    copyFileSync(w.dbPath, join(w.dir, "old.db"));

    desk = w.openDesk();
    work(desk.sink, 3, "later");
    await desk.cp.start();
    const witnessed = desk.cp.health().witnessed_seq;
    w.closeAll();
    copyFileSync(join(w.dir, "old.db"), w.dbPath);

    const restored = w.openDesk();
    await assert.rejects(restored.cp.start({ enforce: true }), /rollback/);
    w.closeAll();

    const overridden = w.openDesk();
    const res = await overridden.cp.start({ enforce: true, rollbackOverride: "restored from backup by ops" });
    assert.equal(res.ok, false);
    assert.ok(overridden.events.some((e) => e.name === "axis.ledger.rollback_override"));
    assert.ok(overridden.cp.health().last_seq <= witnessed);
    assert.equal(overridden.cp.health().refused?.alarm, "fork");
  });
});

test("in production a witness that cannot vouch for the ledger stops the start, unless an override says why", async () => {
  await withWorld(async (w) => {
    const refused = async () => {
      throw new Error("connect ECONNREFUSED 127.0.0.1:13470");
    };
    const down = { latest: refused, submit: refused, selfReport: refused };

    let desk = w.openDesk({ witness: down });
    work(desk.sink);
    await assert.rejects(desk.cp.start({ enforce: true }), /ledger integrity: witness unreachable: connect ECONNREFUSED/);
    w.closeAll();

    desk = w.openDesk({ witness: down });
    assert.equal((await desk.cp.start()).ok, true, "outside production it starts, and says the witness was unreachable");
    assert.ok(desk.events.some((e) => e.name === "axis.ledger.witness_unreachable"));
    w.closeAll();

    desk = w.openDesk({ witness: down });
    const res = await desk.cp.start({ enforce: true, rollbackOverride: "witness host down for maintenance" });
    assert.equal(res.ok, false);
    const override = desk.events.find((e) => e.name === "axis.ledger.rollback_override");
    assert.equal(override.reason, "witness host down for maintenance");
    assert.match(override.problems.join("; "), /witness unreachable/);
    w.closeAll();

    desk = w.openDesk();
    w.enrollDesk(desk.cp.ledgerId);
    await desk.cp.start({ enforce: true });
    assert.ok(desk.cp.health().witnessed_seq > 0);
    w.closeAll();

    const other = new WitnessStore(join(w.dir, "other-witness"));
    other.initKey();
    desk = w.openDesk({ witnessPublicKeyPem: readFileSync(join(w.dir, "other-witness", "witness-key.pub.pem"), "utf8") });
    await assert.rejects(desk.cp.start({ enforce: true }), /not cosigned by the pinned witness key/);
    w.closeAll();

    desk = w.openDesk({ witness: { ...down, latest: async () => null } });
    await assert.rejects(desk.cp.start({ enforce: true }), /holds no checkpoint for this ledger, but acknowledged checkpoint \d+/);
  });
});

test("deleted witnessed rows are found at start", async () => {
  await withWorld(async (w) => {
    let desk = w.openDesk();
    w.enrollDesk(desk.cp.ledgerId);
    work(desk.sink, 4);
    await desk.cp.start();
    w.closeAll();
    const ledger = new Database(w.dbPath);
    ledger.prepare("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id DESC LIMIT 2)").run();
    ledger.close();
    desk = w.openDesk();
    await assert.rejects(desk.cp.start({ enforce: true }), /rows up to id/);
  });
});

test("a key IT did not enroll is refused; a forked checkpoint number is an alarm", async () => {
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    work(sink);
    await cp.start();
    const latest = w.store.latest(cp.ledgerId);

    const otherKey = join(w.dir, "other.key");
    writeSoftwareKey(otherKey);
    const other = new SoftwareSigner({ keyFile: otherKey });
    const client = new WitnessClient({ url: w.url });
    const stranger = { ...latest.body, seq: latest.seq + 1, prev: latest.body_hash, key_id: other.keyId };
    const r1 = await client.submit({ checkpoint: stranger, signature: await other.sign(checkpointBytes(stranger)), proofs: { from_seq: latest.seq, logs: {} } });
    assert.equal(r1.json.alarm, "unknown_key");

    const forked = { ...latest.body, time: latest.body.time + 1, reason: "forged" };
    const r2 = await client.submit({ checkpoint: forked, signature: await w.signer.sign(checkpointBytes(forked)), proofs: { from_seq: latest.seq - 1, logs: {} } });
    assert.equal(r2.status, 409);
    assert.equal(r2.json.alarm, "fork");
    const kinds = w.store.alarms({ ledgerId: cp.ledgerId }).map((a) => a.alarm);
    assert.ok(kinds.includes("unknown_key") && kinds.includes("fork"));
  });
});

test("once IT pins an AK the witness cosigns attested checkpoints only, and refuses one after the code changes", async (t) => {
  const f = authorityFixture(t);
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    work(sink);
    await cp.start();
    assert.equal(w.store.latest(cp.ledgerId).attestation.status, "unattested", "no AK pinned: recorded as unattested");

    const start = startMeasurements(f.env);
    const pinned = Object.fromEntries(start.map((m) => [m.component, m.digest]));
    pinMeasurements(w.store, {
      ledgerId: cp.ledgerId,
      code: [pinned.code],
      axisPolicy: [pinned.axis_policy],
      leaseLimits: [pinned.lease_limits],
      anchors: JSON.parse(readFileSync(f.anchorsPath, "utf8")),
      by: "it-test",
    });
    const tpm = fakeTpm();
    enrollAk(w.store, { ledgerId: cp.ledgerId, akPublic: tpm.akPublic, by: "it-test" });
    work(sink, 1, "after-ak");
    await cp.tick("manual");
    assert.equal(cp.health().refused.alarm, "unattested");
    await cp.tick("manual");
    assert.equal(cp.health().witnessed_seq, 1, "refused until a restart");
    await cp.stop("stop");
    w.closeAll();

    let code = pinned.code;
    const attestor = new TpmAttestor({ akPublic: tpm.akPublic, eventLog: join(w.dir, "attest-events.jsonl"), tools: tpm, watch: async () => [{ component: "code", digest: code }] });
    await attestor.open();
    await attestor.measure(start);
    // A witness that restarts between its challenge and the submit (when told to): that nonce is unknown to it then.
    class RestartingWitness extends WitnessClient {
      restartOnce = false;
      async challenge(ledgerId, signed) {
        const nonce = await super.challenge(ledgerId, signed);
        if (!this.restartOnce) return nonce;
        this.restartOnce = false;
        return "0".repeat(64);
      }
    }
    const witness = new RestartingWitness({ url: w.url });
    const restarted = w.openDesk({ witness });
    restarted.cp.attest({ attestor });
    await restarted.cp.start();
    const h = restarted.cp.health();
    assert.equal(h.refused, null);
    assert.equal(h.attested, true);
    assert.equal(h.witnessed_seq, h.last_seq);
    assert.equal(w.store.latest(cp.ledgerId).attestation.status, "attested");
    assert.equal(w.store.latest(cp.ledgerId).attestation.trust, "owner-pinned");
    assert.deepEqual(w.store.latest(cp.ledgerId).attestation.measurements, pinned);

    witness.restartOnce = true;
    work(restarted.sink, 1, "witness-restart");
    await restarted.cp.tick("manual");
    assert.equal(restarted.cp.health().refused, null, "a lost nonce is not a refusal");
    assert.equal(restarted.cp.health().last_error, "nonce_unknown");
    await restarted.cp.tick("manual");
    assert.equal(restarted.cp.health().last_error, null);
    assert.equal(restarted.cp.health().witnessed_seq, restarted.cp.health().last_seq, "resent with a new nonce");
    const latest = w.store.latest(cp.ledgerId);
    assert.equal(latest.attestation.status, "attested");
    assert.equal(latest.witnessed.statement.attestation.pcr_value, await tpm.pcrRead(15));
    assert.ok(cosignatureOk(w.witnessPub, latest.witnessed, { ledger_id: cp.ledgerId, seq: latest.seq, body_hash: latest.body_hash }));

    code = `sha256:${"ab".repeat(32)}`;
    work(restarted.sink, 1, "patched");
    await restarted.cp.tick("manual");
    assert.equal(restarted.cp.health().refused.alarm, "measurement_unpinned");
    assert.equal(w.store.latest(cp.ledgerId).seq, latest.seq, "nothing after the change is cosigned");
    assert.ok(w.store.alarms({ ledgerId: cp.ledgerId }).some((a) => a.alarm === "measurement_unpinned"));
    assert.ok(restarted.events.some((e) => e.name === "axis.ledger.witness_refused" && e.alarm === "measurement_unpinned"));

    const verify = async (...args) => {
      const res = await run(process.execPath, [CLI, "verify", ...args], {
        env: { ...process.env, AUDIT_DB: w.dbPath, LEDGER_WITNESS_URL: w.url, LEDGER_WITNESS_PUBKEY_FILE: join(w.dir, "witness", "witness-key.pub.pem") },
      }).catch((e) => e);
      return { code: res.code ?? 0, out: JSON.parse(res.stdout) };
    };
    const plain = await verify();
    assert.equal(plain.code, 0, JSON.stringify(plain.out.problems));
    const verdicts = plain.out.attestation.runs.map((r) => [r.verdict, r.from, r.to]);
    assert.deepEqual(verdicts[0], ["witnessed_not_attested", 1, 1]);
    assert.equal(plain.out.attestation.runs[0].reason, "this ledger's writer does not attest");
    const attested = plain.out.attestation.runs.find((r) => r.verdict === "attested");
    assert.deepEqual(attested.measurements, pinned);
    assert.equal(attested.to, latest.seq);
    assert.equal(plain.out.attestation.runs.at(-1).verdict, "not_witnessed", "the checkpoint after the code change");
    assert.equal(plain.out.attestation.cosignatures_checked, true);

    const strict = await verify("--require-attested");
    assert.equal(strict.code, 1);
    assert.deepEqual(strict.out.problems, [
      "checkpoint 1: witnessed but not attested (this ledger's writer does not attest)",
      `checkpoints 2-${attested.from - 1}: witnessed but not attested (the checkpoint does not say what it was made under)`,
      `checkpoint ${latest.seq + 1}: not witnessed, so not attested`,
    ]);

    const db = new Database(w.dbPath);
    const forged = JSON.parse(db.prepare("SELECT witness FROM ledger_checkpoints WHERE seq = 1").get().witness);
    forged.statement.attestation = { ...attested, status: "attested" };
    db.prepare("UPDATE ledger_checkpoints SET witness = ? WHERE seq = 1").run(JSON.stringify(forged));
    db.close();
    const edited = await verify();
    assert.equal(edited.code, 1);
    assert.deepEqual(edited.out.problems, ["checkpoint 1: the kept cosignature does not verify under the pinned witness key"]);
  });
});

test("checkpoints made under unpinned limits stay unattested after a reboot and a clean start; --require-attested says so", async (t) => {
  const f = authorityFixture(t);
  await withWorld(async (w) => {
    const start = startMeasurements(f.env);
    const pinned = Object.fromEntries(start.map((m) => [m.component, m.digest]));
    const tpm = fakeTpm();
    const boot = async (measurements, tag) => {
      const attestor = new TpmAttestor({ akPublic: tpm.akPublic, eventLog: join(w.dir, "attest-events.jsonl"), tools: tpm });
      await attestor.open();
      await attestor.measure(measurements);
      const { sink, cp } = w.openDesk();
      cp.attest({ attestor });
      if (!w.store.enrolled().ledgers[cp.ledgerId]) {
        w.enrollDesk(cp.ledgerId);
        pinMeasurements(w.store, { ledgerId: cp.ledgerId, code: [pinned.code], axisPolicy: [pinned.axis_policy], leaseLimits: [pinned.lease_limits], anchors: JSON.parse(readFileSync(f.anchorsPath, "utf8")), by: "it-test" });
        enrollAk(w.store, { ledgerId: cp.ledgerId, akPublic: tpm.akPublic, by: "it-test" });
      }
      work(sink, 1, tag);
      await cp.start();
      await cp.stop("stop");
      const h = cp.health();
      w.closeAll();
      return h;
    };
    const verify = async (env = {}, ...args) => {
      const res = await run(process.execPath, [CLI, "verify", ...args], {
        env: { ...process.env, AUDIT_DB: w.dbPath, LEDGER_WITNESS_URL: w.url, LEDGER_WITNESS_PUBKEY_FILE: join(w.dir, "witness", "witness-key.pub.pem"), ...env },
      }).catch((e) => e);
      return { code: res.code ?? 0, out: JSON.parse(res.stdout) };
    };
    const good = await boot(start, "good");
    assert.equal(good.witnessed_seq, good.last_seq);
    assert.equal((await verify({}, "--require-attested")).code, 0);
    const unpinned = await verify({ LEDGER_WITNESS_PUBKEY_FILE: "" }, "--require-attested");
    assert.deepEqual([unpinned.code, /needs LEDGER_WITNESS_PUBKEY_FILE/.test(unpinned.out.problems.join())], [1, true]);

    tpm.pcrs.clear();
    const loose = await boot(start.map((m) => (m.component === "lease_limits" ? { ...m, digest: `sha256:${"ab".repeat(32)}` } : m)), "loose");
    assert.equal(loose.refused.alarm, "measurement_unpinned");
    assert.equal(loose.witnessed_seq, good.last_seq);
    const waiting = await verify({}, "--require-attested");
    assert.deepEqual([waiting.code, waiting.out.problems], [1, [`checkpoints ${good.last_seq + 1}-${loose.last_seq}: not witnessed, so not attested`]]);

    tpm.pcrs.clear();
    const clean = await boot(start, "clean");
    assert.equal(clean.witnessed_seq, clean.last_seq, "the desk goes on");
    const after = await verify({}, "--require-attested");
    assert.equal(after.code, 1);
    assert.deepEqual(after.out.attestation.runs.map((r) => [r.verdict, r.from, r.to]), [
      ["attested", 1, good.last_seq],
      ["witnessed_not_attested", good.last_seq + 1, loose.last_seq],
      ["attested", loose.last_seq + 1, clean.last_seq],
    ]);
    assert.equal(w.store.alarms({ ledgerId: clean.ledger_id }).filter((a) => a.alarm === "made_unattested").length, 1);
  });
});

test("a checkpoint is made while the TPM does not answer, and is not attested once it does", async (t) => {
  const f = authorityFixture(t);
  await withWorld(async (w) => {
    const start = startMeasurements(f.env);
    const pinned = Object.fromEntries(start.map((m) => [m.component, m.digest]));
    const tpm = fakeTpm();
    let down = false;
    const attestor = new TpmAttestor({ akPublic: tpm.akPublic, eventLog: join(w.dir, "attest-events.jsonl"), tools: tpm, watch: async () => {
      if (down) throw new Error("tpm: no answer");
      return start;
    } });
    await attestor.open();
    await attestor.measure(start);
    const { sink, cp, events } = w.openDesk();
    cp.attest({ attestor });
    w.enrollDesk(cp.ledgerId);
    pinMeasurements(w.store, { ledgerId: cp.ledgerId, code: [pinned.code], axisPolicy: [pinned.axis_policy], leaseLimits: [pinned.lease_limits], anchors: JSON.parse(readFileSync(f.anchorsPath, "utf8")), by: "it-test" });
    enrollAk(w.store, { ledgerId: cp.ledgerId, akPublic: tpm.akPublic, by: "it-test" });
    work(sink);
    await cp.start();
    const before = cp.health();
    assert.equal(before.witnessed_seq, before.last_seq);
    down = true;
    work(sink);
    await cp.tick("manual");
    assert.deepEqual([cp.health().last_seq, cp.health().witnessed_seq], [before.last_seq + 1, before.last_seq]);
    assert.equal(events.filter((e) => e.name === "axis.ledger.witness_unreachable" && /no answer/.test(e.error)).length, 1);
    down = false;
    work(sink);
    await cp.tick("manual");
    assert.equal(cp.health().witnessed_seq, before.last_seq + 2);
    const latest = await new WitnessClient({ url: w.url }).latest(cp.ledgerId);
    assert.equal(latest.witnessed.statement.attestation.status, "attested");
    const lost = w.store.alarms({ ledgerId: cp.ledgerId });
    assert.deepEqual(lost.map((a) => [a.alarm, a.seq]), [["made_unattested", before.last_seq + 1]]);
    await cp.stop("stop");
  });
});

test("a witness that gives no nonces is reported in the log and the ledger, once", async () => {
  await withWorld(async (w) => {
    const old = createServer((req, res) => {
      const known = req.url.endsWith("/latest");
      res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ ok: false, error: known ? "no_checkpoints" : "not_found" }));
    });
    await new Promise((r) => old.listen(0, "127.0.0.1", r));
    try {
      const { sink, cp, events } = w.openDesk({ witness: new WitnessClient({ url: `http://127.0.0.1:${old.address().port}` }) });
      const tpm = fakeTpm();
      const attestor = new TpmAttestor({ akPublic: tpm.akPublic, eventLog: join(w.dir, "attest-events.jsonl"), tools: tpm });
      await attestor.open();
      await attestor.measure([{ component: "code", digest: `sha256:${"ab".repeat(32)}` }]);
      cp.attest({ attestor });
      work(sink);
      await cp.start();
      await cp.tick("manual");
      const said = events.filter((e) => e.name === "axis.ledger.witness_unreachable");
      assert.equal(said.length, 1);
      assert.match(said[0].error, /from before attested checkpoints.*upgrade it/);
      assert.match(cp.health().last_error, /upgrade it/);
      await cp.stop("stop");
    } finally {
      await new Promise((r) => old.close(r));
    }
  });
});

test("silence is an alarm unless the last checkpoint was a stop", async () => {
  await withWorld(async (w) => {
    const { sink, cp } = w.openDesk();
    w.enrollDesk(cp.ledgerId);
    work(sink);
    await cp.start();
    const last = w.store.latest(cp.ledgerId);
    const quiet = checkSilence(w.store, { now: last.received_at + 1000, maxSilenceS: 900 });
    assert.deepEqual(quiet.map((a) => a.alarm), ["silence"]);
    await cp.stop("stop");
    const stopped = w.store.latest(cp.ledgerId);
    assert.equal(stopped.body.reason, "stop");
    assert.deepEqual(checkSilence(w.store, { now: stopped.received_at + 10_000, maxSilenceS: 900 }), []);
  });
});
