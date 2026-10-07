// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Device samples inside the desk ledger (AUDIT_DB): `gpu_samples` and
// `npu_samples`, one row per GPU sampler tick. Not EVENTS. Append-only.
//
// Each table has its own hash chain: prev_hash (inside data) is sha256 of the
// previous row's data column, the same pointer algorithm as events and
// authority_history. Genesis is null. Not a signature.

import { hashChainData } from "./authority_chain.js";

export const GPU_SAMPLE_FIELDS = [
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

export const NPU_SAMPLE_FIELDS = ["busy_percent", "power_w"];

const KEYS = ["time", "device_id", "interval_s"];

export function migrateDeviceSamples(db) {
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
      throttle         TEXT,
      data             TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS gpu_samples_by_time ON gpu_samples(time);
    CREATE TABLE IF NOT EXISTS npu_samples (
      id               INTEGER PRIMARY KEY AUTOINCREMENT,
      time             REAL NOT NULL,
      device_id        TEXT,
      interval_s       REAL,
      busy_percent     INTEGER,
      power_w          REAL,
      data             TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS npu_samples_by_time ON npu_samples(time);
  `);
}

function bindChain(db, table, fields) {
  const cols = [...KEYS, ...fields];
  const last = db.prepare(`SELECT data FROM ${table} ORDER BY id DESC LIMIT 1`);
  const insert = db.prepare(
    `INSERT INTO ${table} (${cols.join(", ")}, data) VALUES (${cols.map((c) => `@${c}`).join(", ")}, @data)`,
  );
  return (row) => {
    const prev = last.get();
    const body = {};
    for (const c of cols) body[c] = row[c] ?? null;
    body.prev_hash = prev ? hashChainData(prev.data) : null;
    const params = { data: JSON.stringify(body) };
    for (const c of cols) params[c] = body[c];
    insert.run(params);
    return body;
  };
}

/** Bind prepared statements for appends inside an existing SQLite transaction. */
export function bindDeviceSamples(db) {
  const gpu = bindChain(db, "gpu_samples", GPU_SAMPLE_FIELDS);
  const npu = bindChain(db, "npu_samples", NPU_SAMPLE_FIELDS);
  return {
    /** `{ gpu, npu }`, each a row with time/device_id/interval_s; npu may be null. */
    append(sample) {
      if (sample.gpu) gpu(sample.gpu);
      if (sample.npu) npu(sample.npu);
    },
  };
}
