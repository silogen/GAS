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
import { shipLedger, watermarkPath } from "../../../shared/ledger_shipper.js";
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
