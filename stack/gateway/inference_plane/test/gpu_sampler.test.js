// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { samplerConfig, startGpuSampler } from "../gpu_sampler.js";
import { SqliteSink } from "../../../shared/sqlite_sink.js";

const SAMPLE = {
  busy_percent: 42,
  vram_used_bytes: 1,
  vram_total_bytes: 2,
  gtt_used_bytes: 3,
  gtt_total_bytes: 4,
  power_w: 14.068,
  temp_c: 37,
  sclk_mhz: 625,
};

async function tmpDb() {
  const dir = await mkdtemp(join(tmpdir(), "gpu-sampler-"));
  return { dir, dbPath: join(dir, "audit.db") };
}

const quiet = () => {};

test("samplerConfig defaults to 30 s and 7 days", () => {
  assert.deepEqual(samplerConfig({}), { intervalMs: 30000, retentionDays: 7 });
});

test("samplerConfig honors overrides, 0, and GPU_TELEMETRY=off", () => {
  assert.equal(samplerConfig({ GPU_SAMPLE_INTERVAL_MS: "5000" }).intervalMs, 5000);
  assert.equal(samplerConfig({ GPU_SAMPLE_INTERVAL_MS: "0" }).intervalMs, 0);
  assert.equal(samplerConfig({ GPU_SAMPLE_INTERVAL_MS: "junk" }).intervalMs, 30000);
  assert.equal(samplerConfig({ GPU_TELEMETRY: "off" }).intervalMs, 0);
  assert.equal(samplerConfig({ GPU_SAMPLE_RETENTION_DAYS: "0" }).retentionDays, 0);
});

test("writes one row per tick to gpu_samples, outside events", async () => {
  const { dir, dbPath } = await tmpDb();
  const ledger = new SqliteSink({ dbPath });
  ledger.emit({ event: "axis.session_start", time: 1 });
  let t = 1000;
  const s = startGpuSampler({ dbPath, deviceId: "halo", env: {}, sample: () => SAMPLE, now: () => t, log: quiet });
  try {
    assert.equal(s.running, true);
    t = 1030;
    assert.equal(s.tick(), true);
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT * FROM gpu_samples ORDER BY id").all();
    const events = db.prepare("SELECT COUNT(*) AS n FROM events").get().n;
    db.close();
    assert.equal(rows.length, 2);
    assert.equal(rows[1].time, 1030);
    assert.equal(rows[1].device_id, "halo");
    assert.equal(rows[1].interval_s, 30);
    assert.equal(rows[1].busy_percent, 42);
    assert.equal(rows[1].power_w, 14.068);
    assert.equal(rows[1].gtt_total_bytes, 4);
    assert.equal(events, 1, "sampler must not write audit events");
  } finally {
    s.stop();
    ledger.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("writes npu_samples and the throttle reasons since the previous sample", async () => {
  const { dir, dbPath } = await tmpDb();
  const reads = [
    { npu_busy_percent: 0, npu_power_w: 0, throttle: { fppt: 1, sppt: 5 } },
    { npu_busy_percent: 12, npu_power_w: 1.2, throttle: { fppt: 3, sppt: 5 } },
    { npu_busy_percent: 12, npu_power_w: 1.2, throttle: { fppt: 3, sppt: 5 } },
  ];
  let i = 0;
  const s = startGpuSampler({ dbPath, env: {}, sample: () => SAMPLE, metrics: () => reads[i++], log: quiet });
  try {
    s.tick();
    s.tick();
    const db = new Database(dbPath, { readonly: true });
    const gpu = db.prepare("SELECT throttle FROM gpu_samples ORDER BY id").all().map((r) => r.throttle);
    const npu = db.prepare("SELECT busy_percent, power_w FROM npu_samples ORDER BY id").all();
    db.close();
    assert.deepEqual(gpu, [null, "fppt", ""]);
    assert.deepEqual(npu, [
      { busy_percent: 0, power_w: 0 },
      { busy_percent: 12, power_w: 1.2 },
      { busy_percent: 12, power_w: 1.2 },
    ]);
  } finally {
    s.stop();
    await rm(dir, { recursive: true, force: true });
  }
});

test("adds the throttle column to an existing gpu_samples table; no NPU row without gpu_metrics", async () => {
  const { dir, dbPath } = await tmpDb();
  const old = new Database(dbPath);
  old.exec("CREATE TABLE gpu_samples (id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL NOT NULL, device_id TEXT, interval_s REAL, busy_percent INTEGER, vram_used_bytes INTEGER, vram_total_bytes INTEGER, gtt_used_bytes INTEGER, gtt_total_bytes INTEGER, power_w REAL, temp_c REAL, sclk_mhz INTEGER)");
  old.close();
  const s = startGpuSampler({ dbPath, env: {}, sample: () => SAMPLE, metrics: () => null, log: quiet });
  try {
    assert.equal(s.running, true);
    const db = new Database(dbPath, { readonly: true });
    const row = db.prepare("SELECT * FROM gpu_samples").get();
    const npuRows = db.prepare("SELECT COUNT(*) AS n FROM npu_samples").get().n;
    db.close();
    assert.equal(row.busy_percent, 42);
    assert.equal(row.throttle, null);
    assert.equal(npuRows, 0);
  } finally {
    s.stop();
    await rm(dir, { recursive: true, force: true });
  }
});

test("prunes rows older than the retention window", async () => {
  const { dir, dbPath } = await tmpDb();
  let t = 0;
  const s = startGpuSampler({
    dbPath, env: { GPU_SAMPLE_RETENTION_DAYS: "1" }, sample: () => SAMPLE, now: () => t, log: quiet,
  });
  try {
    t = 86400 + 10;
    s.tick();
    const db = new Database(dbPath, { readonly: true });
    const times = db.prepare("SELECT time FROM gpu_samples ORDER BY id").all().map((r) => r.time);
    db.close();
    assert.deepEqual(times, [86410]);
  } finally {
    s.stop();
    await rm(dir, { recursive: true, force: true });
  }
});

test("does not start when disabled or when no GPU is readable", async () => {
  const { dir, dbPath } = await tmpDb();
  try {
    const off = startGpuSampler({ dbPath, env: { GPU_SAMPLE_INTERVAL_MS: "0" }, sample: () => SAMPLE, log: quiet });
    const noGpu = startGpuSampler({ dbPath, env: {}, sample: () => null, log: quiet });
    assert.equal(off.running, false);
    assert.equal(noGpu.running, false);
    off.stop();
    noGpu.stop();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a failing sample is skipped, not thrown", async () => {
  const { dir, dbPath } = await tmpDb();
  let calls = 0;
  const sample = () => {
    calls += 1;
    if (calls > 2) throw new Error("sysfs gone");
    return SAMPLE;
  };
  const s = startGpuSampler({ dbPath, env: {}, sample, log: quiet });
  try {
    assert.equal(s.tick(), false);
  } finally {
    s.stop();
    await rm(dir, { recursive: true, force: true });
  }
});
