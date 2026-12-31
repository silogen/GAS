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
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteSink } from "./sqlite_sink.js";
import { LEASE_OP } from "./lease_authority.js";
import { SoftwareSigner, writeSoftwareKey } from "./ledger_signer.js";
import { WitnessClient, auditLedger, checkpointBytes, cosignatureOk, startLedgerChecks } from "./ledger_checkpoint.js";
import { writeTombstone } from "./ledger_tombstone.js";
import { WitnessStore } from "../witness/store.js";
import { checkSilence, enroll, recover } from "../witness/core.js";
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

test("a restored older copy refuses to start, an override too; IT's recovery rewinds the witness, and it starts and is witnessed", async () => {
  await withWorld(async (w) => {
    let desk = w.openDesk();
    const ledgerId = desk.cp.ledgerId;
    w.enrollDesk(ledgerId);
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
    const refusal = await restored.cp.start({ enforce: true }).then(() => null, (e) => e.message);
    assert.match(refusal, /rollback/);
    const [, at, bodyHash] = /witness-admin recover --ledger \S+ --seq (\d+) --body-hash ([0-9a-f]{64}) --by/.exec(refusal);
    const seq = Number(at);
    assert.ok(seq < witnessed);
    w.closeAll();

    const overridden = w.openDesk();
    await assert.rejects(
      overridden.cp.start({ enforce: true, rollbackOverride: "restored from backup by ops" }),
      /LEDGER_ROLLBACK_OVERRIDE is refused in production/,
    );
    assert.equal(overridden.cp.health().last_seq, seq, "nothing was checkpointed");
    w.closeAll();

    assert.throws(
      () => recover(w.store, { ledgerId, seq: witnessed, bodyHash, by: "it-test", reason: "wrong checkpoint" }),
      /a fork, not a restore/,
    );
    const out = recover(w.store, { ledgerId, seq, bodyHash, by: "it-test", reason: "restored from backup" });
    assert.deepEqual(out.rewound, { from: witnessed, to: seq });
    const again = w.openDesk();
    assert.equal((await again.cp.start({ enforce: true })).ok, true, "the witness now holds what the desk holds");
    assert.equal(again.cp.health().witnessed_seq, seq + 1);
    assert.equal(again.cp.health().refused, null);
    assert.equal(new WitnessStore(join(w.dir, "witness")).latest(ledgerId).seq, seq + 1, "the rewind is read back from the file");
    assert.ok(w.store.alarms({ ledgerId }).some((a) => a.alarm === "recovery" && a.rewound_to === seq && a.by === "it-test"));
  });
});

test("in production a witness that cannot vouch for the ledger stops the start, unless IT signed a recovery for this ledger as it is now", async () => {
  await withWorld(async (w) => {
    const refused = async () => {
      throw new Error("connect ECONNREFUSED 127.0.0.1:13470");
    };
    const down = { latest: refused, submit: refused, selfReport: refused };

    let desk = w.openDesk({ witness: down });
    const ledgerId = desk.cp.ledgerId;
    w.enrollDesk(ledgerId);
    w.enrollDesk("other-ledger");
    work(desk.sink);
    await assert.rejects(
      desk.cp.start({ enforce: true }),
      /ledger integrity: witness unreachable: connect ECONNREFUSED.*witness-admin recover --ledger \S+ --seq 0 --by/,
    );
    w.closeAll();

    desk = w.openDesk({ witness: down });
    assert.equal((await desk.cp.start()).ok, true, "outside production it starts, and says the witness was unreachable");
    assert.ok(desk.events.some((e) => e.name === "axis.ledger.witness_unreachable"));
    w.closeAll();

    // What the refusal names: the checkpoint this ledger ends at now.
    const endsAt = async () => {
      const d = w.openDesk({ witness: down });
      const msg = await d.cp.start({ enforce: true }).then(() => "", (e) => e.message);
      w.closeAll();
      const [, seq, bodyHash] = /--seq (\d+) --body-hash ([0-9a-f]{64})/.exec(msg);
      return { ledgerId, seq: Number(seq), bodyHash, by: "it-test", reason: "witness link down" };
    };
    const now = await endsAt();
    assert.equal(now.seq, 1);
    const signed = recover(w.store, now);
    const other = new WitnessStore(join(w.dir, "other-witness"));
    other.initKey();
    enroll(other, { ledgerId, publicKeyPem: w.publicKeyPem, by: "it-test" });
    const refusedWith = async (recovery, why, opts = {}) => {
      const d = w.openDesk({ witness: down, ...opts });
      await assert.rejects(d.cp.start({ enforce: true, recovery }), why);
      w.closeAll();
    };
    await refusedWith({ ...signed, statement: { ...signed.statement, expires_at: signed.statement.expires_at + 86_400 } }, /not signed by the pinned witness key/);
    await refusedWith(recover(other, now), /not signed by the pinned witness key/);
    await refusedWith(recover(w.store, { ...now, ledgerId: "other-ledger" }), /it is for ledger other-ledger/);
    await refusedWith(signed, /it has expired/, { now: () => signed.statement.expires_at + 1 });
    await refusedWith({ statement: { kind: "gas.ledger.checkpoint" } }, /not a recovery statement/);

    // The TPM fails after the recovery was taken: the ledger still ends where it did, and the statement is spent.
    const failing = { keyId: w.signer.keyId, alg: w.signer.alg, sign: async () => { throw new Error("tpm busy"); } };
    await refusedWith(signed, /tpm busy/, { signer: failing });
    await refusedWith(signed, /already used on this ledger/);

    const fresh = recover(w.store, now);
    desk = w.openDesk({ witness: down });
    assert.equal((await desk.cp.start({ enforce: true, recovery: fresh })).ok, false);
    const started = desk.events.find((e) => e.name === "axis.ledger.rollback_override");
    assert.equal(started.recovery_id, fresh.statement.recovery_id);
    assert.equal(started.by, "it-test");
    assert.match(started.problems.join("; "), /witness unreachable/);
    w.closeAll();
    await refusedWith(fresh, /names checkpoint 1; this ledger ends at checkpoint 2/);

    desk = w.openDesk();
    await desk.cp.start({ enforce: true });
    assert.ok(desk.cp.health().witnessed_seq > 0, "once the witness answers, what was checkpointed meanwhile is witnessed");
    w.closeAll();

    desk = w.openDesk({ witnessPublicKeyPem: readFileSync(join(w.dir, "other-witness", "witness-key.pub.pem"), "utf8") });
    await assert.rejects(desk.cp.start({ enforce: true }), /not cosigned by the pinned witness key/);
    w.closeAll();

    desk = w.openDesk({ witness: { ...down, latest: async () => null } });
    await assert.rejects(desk.cp.start({ enforce: true }), /holds no checkpoint for this ledger, but acknowledged checkpoint \d+/);
  });
});

test("the writer reads IT's recovery from LEDGER_RECOVERY_FILE, and production refuses LEDGER_ROLLBACK_OVERRIDE", async () => {
  await withWorld(async (w) => {
    const pub = join(w.dir, "witness", "witness-key.pub.pem");
    const env = {
      LEDGER_SIGNER: "software",
      LEDGER_SIGNING_KEY_FILE: join(w.dir, "desk.key"),
      LEDGER_WITNESS_URL: "http://127.0.0.1:9",
      LEDGER_WITNESS_PUBKEY_FILE: pub,
    };
    const startWith = async (extra) => {
      const sink = new SqliteSink({ dbPath: w.dbPath });
      try {
        const { checkpointer, ready } = startLedgerChecks({ sink, env: { ...env, ...extra }, production: true });
        await ready;
        await checkpointer.stop("stop");
      } finally {
        sink.close();
      }
    };
    const sink = new SqliteSink({ dbPath: w.dbPath });
    const ledgerId = sink.createCheckpointer({ signer: w.signer }).ledgerId;
    sink.close();
    w.enrollDesk(ledgerId);
    await assert.rejects(startWith({ LEDGER_ROLLBACK_OVERRIDE: "witness down" }), /LEDGER_ROLLBACK_OVERRIDE is refused in production/);
    await assert.rejects(startWith({ LEDGER_RECOVERY_FILE: join(w.dir, "none.json") }), /LEDGER_RECOVERY_FILE is refused: cannot read it/);
    const file = join(w.dir, "recovery.json");
    writeFileSync(file, JSON.stringify(recover(w.store, { ledgerId, seq: 0, by: "it-test", reason: "witness link down" })));
    await startWith({ LEDGER_RECOVERY_FILE: file });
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
