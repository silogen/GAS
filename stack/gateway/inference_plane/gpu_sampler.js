// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Continuous GPU sampling, independent of inference traffic.
//
// `llm.request.gpu` only covers the seconds a local Lemonade call is in flight.
// This sampler reads the same amdgpu sysfs counters (via sampleGpu) on a fixed
// interval for as long as the gateway runs, whether or not any request is served,
// and writes one row per sample to the `gpu_samples` table in AUDIT_DB.
//
// `gpu_samples` is a time series, not an audit event: it sits outside `events`
// and outside the prev_hash chain, and has its own connection so the shared
// ledger sink is untouched. Rows older than the retention window are pruned on
// each tick.
//
// On an APU, `gpu_metrics` (gpu_metrics.js) also gives the throttle column and
// one `npu_samples` row per tick; elsewhere throttle is null and no NPU row is
// written.
//
// Config:
//   GPU_SAMPLE_INTERVAL_MS   default 30000; 0 disables the sampler
//   GPU_SAMPLE_RETENTION_DAYS default 7; 0 keeps every row
//   GPU_TELEMETRY=off        disables this sampler and llm.request.gpu
//   GPU_SYSFS_PATH           pin the card device dir (see gpu.js)

import Database from "better-sqlite3";
import { sampleGpu } from "./gpu.js";
import { readApuMetrics, throttledSince } from "./gpu_metrics.js";

const DEFAULT_INTERVAL_MS = 30_000;
const DEFAULT_RETENTION_DAYS = 7;

const COLUMNS = [
  "busy_percent",
  "vram_used_bytes",
  "vram_total_bytes",
  "gtt_used_bytes",
  "gtt_total_bytes",
  "power_w",
  "temp_c",
  "sclk_mhz",
  "throttle",
];

function numberEnv(raw, fallback) {
  if (raw == null || String(raw).trim() === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export function samplerConfig(env = process.env) {
  const off = (env.GPU_TELEMETRY || "on").toLowerCase() === "off";
  return {
    intervalMs: off ? 0 : numberEnv(env.GPU_SAMPLE_INTERVAL_MS, DEFAULT_INTERVAL_MS),
    retentionDays: numberEnv(env.GPU_SAMPLE_RETENTION_DAYS, DEFAULT_RETENTION_DAYS),
  };
}

export function migrateGpuSamples(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS gpu_samples (
      id               INTEGER PRIMARY KEY AUTOINCREMENT,
      time             REAL NOT NULL,
      device_id        TEXT,
      interval_s       REAL,
      busy_percent     INTEGER,
      vram_used_bytes  INTEGER,
      vram_total_bytes INTEGER,
      gtt_used_bytes   INTEGER,
      gtt_total_bytes  INTEGER,
      power_w          REAL,
      temp_c           REAL,
      sclk_mhz         INTEGER,
      throttle         TEXT
    );
    CREATE INDEX IF NOT EXISTS gpu_samples_by_time ON gpu_samples(time);
    CREATE TABLE IF NOT EXISTS npu_samples (
      id               INTEGER PRIMARY KEY AUTOINCREMENT,
      time             REAL NOT NULL,
      device_id        TEXT,
      interval_s       REAL,
      busy_percent     INTEGER,
      power_w          REAL
    );
    CREATE INDEX IF NOT EXISTS npu_samples_by_time ON npu_samples(time);
  `);
  const have = new Set(db.prepare("PRAGMA table_info(gpu_samples)").all().map((c) => c.name));
  if (!have.has("throttle")) db.exec("ALTER TABLE gpu_samples ADD COLUMN throttle TEXT");
}

/**
 * Start sampling into `dbPath`. Returns { running, tick, stop }. Never throws:
 * a disabled sampler, an unopenable DB, or a host with no AMD GPU all return a
 * stopped handle, and a failed tick is logged and skipped.
 *
 * `sample`, `metrics` and `now` are injectable for tests.
 */
export function startGpuSampler({
  dbPath,
  deviceId = null,
  env = process.env,
  sample = () => sampleGpu(env),
  metrics = (device) => readApuMetrics(device),
  now = () => Date.now() / 1000,
  log = (...a) => console.error("[gpu-sampler]", ...a),
} = {}) {
  const { intervalMs, retentionDays } = samplerConfig(env);
  const stopped = { running: false, tick: () => false, stop: () => {} };
  if (!intervalMs || !dbPath) return stopped;
  if (!sample()) {
    log("no readable AMD GPU; sampler not started");
    return stopped;
  }

  let db;
  let insert;
  let insertNpu;
  let prune;
  let pruneNpu;
  try {
    db = new Database(dbPath);
    db.pragma("journal_mode = WAL");
    db.pragma("busy_timeout = 5000");
    migrateGpuSamples(db);
    insert = db.prepare(
      `INSERT INTO gpu_samples (time, device_id, interval_s, ${COLUMNS.join(", ")})
       VALUES (@time, @device_id, @interval_s, ${COLUMNS.map((c) => `@${c}`).join(", ")})`,
    );
    insertNpu = db.prepare(
      `INSERT INTO npu_samples (time, device_id, interval_s, busy_percent, power_w)
       VALUES (@time, @device_id, @interval_s, @busy_percent, @power_w)`,
    );
    prune = db.prepare("DELETE FROM gpu_samples WHERE time < ?");
    pruneNpu = db.prepare("DELETE FROM npu_samples WHERE time < ?");
  } catch (e) {
    log("cannot open", dbPath, "-", e.message || e);
    try { db?.close(); } catch { /* ignore */ }
    return stopped;
  }

  let lastThrottle = null;
  function tick() {
    try {
      const s = sample();
      if (!s) return false;
      const m = metrics(s.device);
      const t = now();
      const base = { time: t, device_id: deviceId, interval_s: intervalMs / 1000 };
      const row = { ...base };
      for (const c of COLUMNS) row[c] = s[c] ?? null;
      row.throttle = throttledSince(lastThrottle, m?.throttle);
      lastThrottle = m?.throttle ?? null;
      insert.run(row);
      if (m) insertNpu.run({ ...base, busy_percent: m.npu_busy_percent, power_w: m.npu_power_w });
      if (retentionDays > 0) {
        prune.run(t - retentionDays * 86400);
        pruneNpu.run(t - retentionDays * 86400);
      }
      return true;
    } catch (e) {
      log("sample failed:", e.message || e);
      return false;
    }
  }

  tick();
  const timer = setInterval(tick, intervalMs);
  timer.unref?.();
  log(`sampling every ${intervalMs / 1000}s into ${dbPath} (gpu_samples, npu_samples)`);

  let open = true;
  return {
    running: true,
    tick,
    stop() {
      if (!open) return;
      open = false;
      clearInterval(timer);
      try { db.close(); } catch { /* ignore */ }
    },
  };
}
