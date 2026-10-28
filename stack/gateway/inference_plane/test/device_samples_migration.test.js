// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import Database from "better-sqlite3";

const MIGRATE = new URL("../../../shared/device_samples.js", import.meta.url).href;

// Both workers open the ledger, meet at the barrier, then migrate at once.
const WORKER = `
  const { workerData, parentPort } = require("node:worker_threads");
  const Database = require(workerData.sqlite);
  import(workerData.migrate).then(({ migrateDeviceSamples }) => {
    const db = new Database(workerData.path);
    db.pragma("busy_timeout = 5000");
    const gate = new Int32Array(workerData.gate);
    Atomics.add(gate, 0, 1);
    Atomics.notify(gate, 0);
    while (Atomics.load(gate, 0) < 2) Atomics.wait(gate, 0, Atomics.load(gate, 0), 50);
    try {
      migrateDeviceSamples(db);
      parentPort.postMessage(null);
    } catch (e) {
      parentPort.postMessage(e.message);
    } finally {
      db.close();
    }
  });
`;

function migrateIn(path, gate, sqlite) {
  return new Promise((resolve, reject) => {
    const w = new Worker(WORKER, { eval: true, workerData: { path, gate, sqlite, migrate: MIGRATE } });
    w.once("message", resolve);
    w.once("error", reject);
  });
}

test("the gateway and the service migrating one older ledger at once both succeed", async () => {
  const dir = await mkdtemp(join(tmpdir(), "device-samples-migrate-"));
  const sqlite = (await import("node:module")).createRequire(import.meta.url).resolve("better-sqlite3");
  try {
    for (let i = 0; i < 30; i++) {
      const path = join(dir, `ledger-${i}.db`);
      const old = new Database(path);
      old.pragma("journal_mode = WAL");
      old.exec(`CREATE TABLE device_samples (id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL NOT NULL,
        device_id TEXT, interval_s REAL, lease_id TEXT, campaign_id TEXT, user TEXT, data TEXT NOT NULL)`);
      old.close();
      const gate = new SharedArrayBuffer(4);
      const errors = await Promise.all([migrateIn(path, gate, sqlite), migrateIn(path, gate, sqlite)]);
      assert.deepEqual(errors, [null, null], `ledger ${i}`);
      const db = new Database(path, { readonly: true });
      const cols = db.prepare("PRAGMA table_info(device_samples)").all().map((c) => c.name);
      db.close();
      assert.ok(cols.includes("source") && cols.includes("router_ms"), `ledger ${i} has the new columns`);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
