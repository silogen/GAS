// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { startDeviceDaemon } from "./device_daemon.js";

const HOST = { cpu_times: { idle: 1, total: 2 }, mem_used_bytes: 10, mem_total_bytes: 100, uptime_s: 5 };

test("the service sampler writes source=service rows, unattributed, into AUDIT_DB", async () => {
  const dir = await mkdtemp(join(tmpdir(), "device-daemon-"));
  const dbPath = join(dir, "audit.db");
  const d = startDeviceDaemon({
    env: { AUDIT_DB: dbPath, AXIS_DEVICE_ID: "node-7", RUNTIME_HEALTH: "off" },
    sample: () => null,
    host: () => HOST,
    log: () => {},
  });
  try {
    assert.equal(d.sampler.running, true);
    assert.equal(d.sink.ok(), true);
    await d.sampler.settled();
  } finally {
    await d.close();
  }
  const db = new Database(dbPath, { readonly: true });
  try {
    const r = db.prepare("SELECT * FROM device_samples").get();
    assert.equal(r.source, "service");
    assert.equal(r.device_id, "node-7");
    assert.equal(r.mem_used_bytes, 10);
    assert.equal(r.lease_id, null);
    assert.equal(r.lemonade_up, null, "RUNTIME_HEALTH=off");
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM events").get().n, 0);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("close() waits for an in-flight probe and then closes the ledger", async () => {
  const dir = await mkdtemp(join(tmpdir(), "device-daemon-"));
  let release;
  const d = startDeviceDaemon({
    env: { AUDIT_DB: join(dir, "audit.db") },
    sample: () => null,
    host: () => HOST,
    health: { latest: () => ({}), refresh: () => new Promise((r) => { release = r; }) },
    log: () => {},
  });
  const closing = d.close();
  while (!release) await new Promise((r) => setImmediate(r));
  release();
  await closing;
  assert.equal(d.sink.recordDeviceSample({ time: 1 }), false, "ledger closed");
  await rm(dir, { recursive: true, force: true });
});
