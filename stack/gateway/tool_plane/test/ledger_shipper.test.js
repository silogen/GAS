// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The ledger shipper: Splunk's main index gets every committed ledger event,
// as written, and catches up after Splunk was unreachable.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { SqliteSink } from "../../../shared/sqlite_sink.js";
import { bindAuthorityLog, migrateAuthorityLog, verifyAuthorityRows } from "../../../shared/authority_log.js";
import {
  AUTHORITY_LOG_SOURCETYPE, authorityLogRecord, authorityWatermarkPath, shipAuthorityLog, shipLedger, watermarkPath,
} from "../../../shared/ledger_shipper.js";
import { startFakeHec } from "../../../shared/testing/fake_hec.js";
import { sampleEvent } from "../../../shared/sink_conformance.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const SHIP = join(HERE, "..", "..", "..", "splunk", "ship_ledger.mjs");

let seq = 0;
function commit(dbPath, count) {
  const ledger = new SqliteSink({ dbPath });
  for (let i = 0; i < count; i += 1) {
    seq += 1;
    ledger.emit(sampleEvent({ event_id: `00000000-0000-0000-0000-${String(seq).padStart(12, "0")}`, time: 1_700_000_000 + seq }));
  }
  ledger.close();
}

function ledgerEvents(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT data FROM events ORDER BY id").all().map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

async function fixture() {
  const dir = await mkdtemp(join(tmpdir(), "ledger-shipper-"));
  const hec = await startFakeHec({ tokens: { tok: { indexes: ["axis"], ack: true } } });
  return {
    dir,
    hec,
    dbPath: join(dir, "audit.db"),
    splunk: { url: hec.url, token: "tok", index: "axis", ack: true },
    cleanup: async () => {
      await hec.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

const fast = { ackPollMs: 5, maxRetries: 0 };

test("every committed row reaches Splunk once, in order and as written; a re-run sends only new rows", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  try {
    commit(dbPath, 7);
    assert.deepEqual(await shipLedger({ dbPath, splunk, pageSize: 3, sinkOptions: fast }), {
      shipped: 7,
      watermark: 7,
      error: null,
    });
    assert.deepEqual(hec.events("axis"), ledgerEvents(dbPath));
    assert.ok(hec.events("axis").slice(1).every((e) => typeof e.prev_hash === "string"), "the chain did not travel");

    assert.deepEqual(await shipLedger({ dbPath, splunk, sinkOptions: fast }), { shipped: 0, watermark: 7, error: null });
    commit(dbPath, 2);
    assert.deepEqual(await shipLedger({ dbPath, splunk, sinkOptions: fast }), { shipped: 2, watermark: 9, error: null });
    assert.deepEqual(hec.events("axis"), ledgerEvents(dbPath));
    assert.equal(await readFile(watermarkPath(dbPath), "utf8"), `9 ${ledgerEvents(dbPath).at(-1).event_id}\n`);
  } finally {
    await cleanup();
  }
});

test("while Splunk refuses, nothing is marked shipped, and the next run catches up", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  try {
    commit(dbPath, 3);
    await shipLedger({ dbPath, splunk, sinkOptions: fast });
    commit(dbPath, 4);
    hec.failWith(503);
    const down = await shipLedger({ dbPath, splunk, sinkOptions: fast });
    assert.equal(down.shipped, 0);
    assert.equal(down.watermark, 3);
    assert.match(down.error, /503|busy/i);

    hec.failWith(null);
    assert.deepEqual(await shipLedger({ dbPath, splunk, sinkOptions: fast }), { shipped: 4, watermark: 7, error: null });
    assert.deepEqual(hec.events("axis"), ledgerEvents(dbPath));
  } finally {
    await cleanup();
  }
});

test("a ledger replaced under an old watermark is refused, not shipped from the middle", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  try {
    commit(dbPath, 3);
    await shipLedger({ dbPath, splunk, sinkOptions: fast });
    for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) await rm(f, { force: true });
    commit(dbPath, 5);
    await assert.rejects(shipLedger({ dbPath, splunk, sinkOptions: fast }), /not the ledger that was shipped/);
    assert.equal(hec.events("axis").length, 3);

    await rm(watermarkPath(dbPath));
    assert.deepEqual(await shipLedger({ dbPath, splunk, sinkOptions: fast }), { shipped: 5, watermark: 5, error: null });
  } finally {
    await cleanup();
  }
});

test("shipping only the work layer leaves authority, ledger and unknown rows out whole; the watermark names the layers, and a run with others is refused", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  const commitAs = (...events) => {
    const ledger = new SqliteSink({ dbPath });
    for (const event of events) {
      seq += 1;
      ledger.emit(sampleEvent({ event, event_id: `00000000-0000-0000-0000-${String(seq).padStart(12, "0")}`, time: 1_700_000_000 + seq }));
    }
    ledger.close();
  };
  const work = new Set(["work"]);
  try {
    commitAs("axis.toolcall", "axis.approval.decided", "axis.ledger.integrity", "axis.something_new", "llm.request");
    assert.deepEqual(await shipLedger({ dbPath, splunk, sinkOptions: fast, layers: work }), { shipped: 2, withheld: 3, watermark: 5, error: null });
    const all = ledgerEvents(dbPath);
    assert.deepEqual(hec.events("axis"), [all[0], all[4]], "the work rows, each as written");
    assert.equal(await readFile(watermarkPath(dbPath), "utf8"), `5 ${all[4].event_id} work\n`);

    await assert.rejects(shipLedger({ dbPath, splunk, sinkOptions: fast }), /shipped with layers work, not all/);
    await assert.rejects(shipLedger({ dbPath, splunk, sinkOptions: fast, layers: new Set(["work", "authority"]) }), /not work,authority/);

    commitAs("axis.turn_end", "axis.session_end");
    assert.deepEqual(await shipLedger({ dbPath, splunk, sinkOptions: fast, layers: work }), { shipped: 1, withheld: 1, watermark: 7, error: null });
    assert.deepEqual(hec.events("axis").map((e) => e.event), ["axis.toolcall", "llm.request", "axis.session_end"]);
  } finally {
    await cleanup();
  }
});

test("ship_ledger.mjs exits 0 when caught up, 1 while rows wait, 2 on a setting it cannot use", async () => {
  const { dir, hec, dbPath, cleanup } = await fixture();
  const tokenFile = join(dir, "hec.token");
  const run = (extra = {}) =>
    new Promise((resolve) => {
      const env = { PATH: process.env.PATH, AUDIT_DB: dbPath, SPLUNK_HEC_URL: hec.url, SPLUNK_HEC_TOKEN_FILE: tokenFile, SPLUNK_HEC_ACK: "1", ...extra };
      execFile(process.execPath, [SHIP], { env, encoding: "utf8" }, (error, _stdout, stderr) =>
        resolve({ status: error ? error.code : 0, stderr }),
      );
    });
  try {
    commit(dbPath, 2);
    await writeFile(tokenFile, "tok\n", { mode: 0o600 });
    assert.equal((await run({ SPLUNK_HEC_TOKEN_FILE: "" })).status, 2);
    assert.equal((await run({ SPLUNK_HEC_URL: "splunk:8088" })).status, 2);
    assert.equal((await run({ AUDIT_DB: join(dir, "missing.db") })).status, 2);
    const unknown = await run({ SPLUNK_SHIP_LAYERS: "work,audit" });
    assert.equal(unknown.status, 2);
    assert.match(unknown.stderr, /SPLUNK_SHIP_LAYERS: unknown layer audit/);

    hec.failWith(403, { text: "Invalid token", code: 4 });
    const refused = await run();
    assert.equal(refused.status, 1, refused.stderr);
    assert.equal(hec.events("axis").length, 0);

    hec.failWith(null);
    const ok = await run();
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stderr, /shipped 2 event\(s\)/);
    assert.match((await run()).stderr, /shipped 0 event\(s\)/);
    assert.equal(hec.events("axis").length, 2);
  } finally {
    await cleanup();
  }
});

function ledgerData(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT data FROM events ORDER BY id").all().map((r) => r.data);
  } finally {
    db.close();
  }
}

test("with eventAsString each row goes as its stored bytes in a string, and each authority record as its serialised record", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  try {
    commit(dbPath, 4);
    logLeases(dbPath, 3);
    const db = new Database(dbPath);
    db.prepare("UPDATE events SET data = ? WHERE id = 2").run(
      JSON.stringify({ ...JSON.parse(db.prepare("SELECT data FROM events WHERE id = 2").get().data), zeta: 1, alpha: 0.10 }),
    );
    db.close();
    const asString = { ...splunk, eventAsString: true };
    assert.deepEqual(await shipLedger({ dbPath, splunk: asString, pageSize: 3, sinkOptions: fast }), { shipped: 4, watermark: 4, error: null });
    assert.deepEqual(await shipAuthorityLog({ dbPath, splunk: asString, sinkOptions: fast }), { shipped: 3, seq: 3, error: null });
    const sent = hec.envelopes("axis");
    assert.ok(sent.every((e) => typeof e.event === "string"));
    assert.deepEqual(sent.slice(0, 4).map((e) => e.event), ledgerData(dbPath), "each row's bytes, key order included");
    assert.deepEqual(sent.slice(4).map((e) => e.event), logRows(dbPath).map((r) => JSON.stringify(authorityLogRecord(r))));
    const rows = ledgerEvents(dbPath);
    assert.deepEqual(sent.slice(0, 4).map((e) => [e.time, e.host]), rows.map((r) => [r.time, r.identity?.device_id]), "routing from the row");
    assert.ok(sent.slice(4).every((e) => e.sourcetype === AUTHORITY_LOG_SOURCETYPE && e.source === "authority_log"));
  } finally {
    await cleanup();
  }
});

test("ship_ledger.mjs through a collector on this host needs no token file and sends each row as a string; a collector off this host is refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ledger-shipper-"));
  const hec = await startFakeHec({ tokens: { "gas-collector": { indexes: ["axis"], ack: true } } });
  const dbPath = join(dir, "audit.db");
  const run = (extra = {}) =>
    new Promise((resolve) => {
      const env = { PATH: process.env.PATH, AUDIT_DB: dbPath, SPLUNK_HEC_URL: hec.url, SPLUNK_HEC_VIA_COLLECTOR: "1", SPLUNK_HEC_ACK: "1", ...extra };
      execFile(process.execPath, [SHIP], { env, encoding: "utf8" }, (error, _stdout, stderr) =>
        resolve({ status: error ? error.code : 0, stderr }),
      );
    });
  try {
    commit(dbPath, 3);
    logLeases(dbPath, 2);
    const off = await run({ SPLUNK_HEC_URL: "http://splunk.example:8088" });
    assert.equal(off.status, 2);
    assert.match(off.stderr, /SPLUNK_HEC_VIA_COLLECTOR=1 needs SPLUNK_HEC_URL on this host/);
    assert.equal(hec.eventRequests(), 0);

    const ok = await run();
    assert.equal(ok.status, 0, ok.stderr);
    const sent = hec.envelopes("axis");
    assert.deepEqual(sent.slice(0, 3).map((e) => e.event), ledgerData(dbPath));
    assert.deepEqual(sent.slice(3).map((e) => e.event), logRows(dbPath).map((r) => JSON.stringify(authorityLogRecord(r))));

    const direct = await run({ SPLUNK_HEC_VIA_COLLECTOR: "" });
    assert.equal(direct.status, 2, "the direct route still needs Splunk's token file");
    assert.match(direct.stderr, /SPLUNK_HEC_TOKEN_FILE is not set/);
  } finally {
    await hec.close();
    await rm(dir, { recursive: true, force: true });
  }
});

let leaseNo = 0;
function logLeases(dbPath, count) {
  const db = new Database(dbPath);
  try {
    migrateAuthorityLog(db);
    const log = bindAuthorityLog(db);
    db.transaction(() => {
      for (let i = 0; i < count; i += 1) {
        leaseNo += 1;
        log.append({ type: "mint", lease_id: `L${leaseNo}`, epoch: 1, state: "ACTIVE", payload: { envelope: "ReadOnly" }, time: 1_700_000_000 + leaseNo });
      }
    })();
  } finally {
    db.close();
  }
}

function logRows(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT * FROM authority_log ORDER BY seq").all();
  } finally {
    db.close();
  }
}

test("the authority log goes as its own stream, every column as stored, and the copy's chain checks from the first record", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  try {
    commit(dbPath, 1);
    logLeases(dbPath, 5);
    assert.deepEqual(await shipAuthorityLog({ dbPath, splunk, pageSize: 2, sinkOptions: fast }), { shipped: 5, seq: 5, error: null });
    const sent = hec.envelopes("axis");
    assert.equal(sent.length, 5);
    assert.ok(sent.every((e) => e.sourcetype === AUTHORITY_LOG_SOURCETYPE && e.source === "authority_log"));
    const rows = logRows(dbPath);
    assert.deepEqual(sent.map((e) => e.event), rows.map(authorityLogRecord));
    const copy = sent.map((e) => ({ ...e.event, record: Buffer.from(e.event.record, "hex") }));
    assert.deepEqual(verifyAuthorityRows(copy), { ok: true, seq: 5, head: rows.at(-1).head });
    assert.equal(await readFile(authorityWatermarkPath(dbPath), "utf8"), `5 ${rows.at(-1).head}\n`);

    assert.deepEqual(await shipAuthorityLog({ dbPath, splunk, sinkOptions: fast }), { shipped: 0, seq: 5, error: null });
    logLeases(dbPath, 2);
    assert.deepEqual(await shipAuthorityLog({ dbPath, splunk, sinkOptions: fast }), { shipped: 2, seq: 7, error: null });
    assert.deepEqual(hec.events("axis").map((e) => e.seq), [1, 2, 3, 4, 5, 6, 7]);
    assert.equal(hec.events("axis").filter((e) => e.event).length, 0, "no event rows went with it");
  } finally {
    await cleanup();
  }
});

test("a broken authority log chain is refused: nothing from the break is shipped, and the watermark stays before it", async () => {
  const { hec, dbPath, splunk, cleanup } = await fixture();
  try {
    commit(dbPath, 1);
    logLeases(dbPath, 4);
    const db = new Database(dbPath);
    db.prepare("UPDATE authority_log SET payload = ? WHERE seq = 3").run('{"envelope":"WriteCapable"}');
    db.close();
    await assert.rejects(shipAuthorityLog({ dbPath, splunk, pageSize: 2, sinkOptions: fast }), /payload changed at seq 3; nothing from there is shipped/);
    assert.deepEqual(hec.events("axis").map((e) => e.seq), [1, 2], "the page before the break, whose chain held");
    assert.match(await readFile(authorityWatermarkPath(dbPath), "utf8"), /^2 [0-9a-f]{64}\n$/);
    await assert.rejects(shipAuthorityLog({ dbPath, splunk, sinkOptions: fast }), /payload changed at seq 3/);
    assert.equal(hec.events("axis").length, 2);
  } finally {
    await cleanup();
  }
});

test("an authority log replaced under its watermark is refused; a ledger without one ships none, unless its watermark says one was shipped", async () => {
  const { dir, hec, dbPath, splunk, cleanup } = await fixture();
  try {
    // A ledger file from before the authority log: no such table at all.
    const bare = join(dir, "bare.db");
    const old = new Database(bare);
    old.exec("CREATE TABLE events (id INTEGER PRIMARY KEY, data TEXT)");
    old.close();
    assert.deepEqual(await shipAuthorityLog({ dbPath: bare, splunk, sinkOptions: fast }), { shipped: 0, seq: 0, absent: true, error: null });
    await writeFile(authorityWatermarkPath(bare), `3 ${"a".repeat(64)}\n`);
    await assert.rejects(shipAuthorityLog({ dbPath: bare, splunk, sinkOptions: fast }), /has no authority log, but .* says 3 record\(s\) of one were shipped/);

    commit(dbPath, 1);
    logLeases(dbPath, 3);
    await shipAuthorityLog({ dbPath, splunk, sinkOptions: fast });
    for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) await rm(f, { force: true });
    commit(dbPath, 1);
    logLeases(dbPath, 4);
    await assert.rejects(shipAuthorityLog({ dbPath, splunk, sinkOptions: fast }), /does not hold authority log record 3 with head/);
    assert.equal(hec.events("axis").length, 3);
    await writeFile(authorityWatermarkPath(dbPath), "3 not-a-head\n");
    await assert.rejects(shipAuthorityLog({ dbPath, splunk, sinkOptions: fast }), /is not an authority log watermark/);
  } finally {
    await cleanup();
  }
});

test("ship_ledger.mjs ships the authority log with the authority layer only, and a broken chain exits 2 without holding back the events", async () => {
  const { dir, hec, dbPath, cleanup } = await fixture();
  const tokenFile = join(dir, "hec.token");
  const run = (extra = {}) =>
    new Promise((resolve) => {
      const env = { PATH: process.env.PATH, AUDIT_DB: dbPath, SPLUNK_HEC_URL: hec.url, SPLUNK_HEC_TOKEN_FILE: tokenFile, SPLUNK_HEC_ACK: "1", ...extra };
      execFile(process.execPath, [SHIP], { env, encoding: "utf8" }, (error, _stdout, stderr) =>
        resolve({ status: error ? error.code : 0, stderr }),
      );
    });
  const logged = () => hec.envelopes("axis").filter((e) => e.sourcetype === AUTHORITY_LOG_SOURCETYPE).length;
  try {
    await writeFile(tokenFile, "tok\n", { mode: 0o600 });
    commit(dbPath, 2);
    logLeases(dbPath, 2);
    const work = await run({ SPLUNK_SHIP_LAYERS: "work" });
    assert.equal(work.status, 0, work.stderr);
    assert.doesNotMatch(work.stderr, /authority log/);
    assert.equal(logged(), 0);

    const missing = await run({ AUDIT_DB: join(dir, "missing.db") });
    assert.equal(missing.status, 2, "a ledger it cannot open");

    await rm(watermarkPath(dbPath));
    const all = await run();
    assert.equal(all.status, 0, all.stderr);
    assert.match(all.stderr, /shipped 2 authority log record\(s\) to axis; last seq 2/);
    assert.equal(logged(), 2);

    logLeases(dbPath, 2);
    const db = new Database(dbPath);
    db.prepare("UPDATE authority_log SET state = 'REVOKED' WHERE seq = 4").run();
    db.close();
    commit(dbPath, 1);
    const broken = await run();
    assert.equal(broken.status, 2, broken.stderr);
    assert.match(broken.stderr, /record fields changed at seq 4/);
    assert.match(broken.stderr, /shipped 1 event\(s\)/, "the events still went");
    assert.equal(logged(), 2);
  } finally {
    await cleanup();
  }
});
