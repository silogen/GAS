// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Device samples inside the desk ledger (AUDIT_DB): `gpu_samples` and
// `npu_samples`, one row per GPU sampler tick. Not EVENTS. Append-only.
//
// Each table has its own hash chain: prev_hash (inside data) is sha256 of the
// previous row's data column, the same pointer algorithm as events and
// authority_history. Genesis is null. Not a signature.
//
// lease_id / campaign_id / user are derived attribution columns — the same
// rule as events.campaign_id / events.lease_id: indexed join, not evidence,
// not in the hash chain. Unlike the event indexes they are not copied from
// `data`; they exist only as columns. campaign_id is derived from the lease
// graph at write, never from a client claim. Unbound ticks leave them NULL.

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

/** Derived attribution columns (same rule as events.campaign_id). Not in `data`. */
export const SAMPLE_ATTRIBUTION_FIELDS = ["lease_id", "campaign_id", "user"];

const KEYS = ["time", "device_id", "interval_s"];

function addTextColumn(db, table, name) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!cols.includes(name)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${name} TEXT`);
}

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
      lease_id         TEXT,
      campaign_id      TEXT,
      user             TEXT,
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
      lease_id         TEXT,
      campaign_id      TEXT,
      user             TEXT,
      data             TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS npu_samples_by_time ON npu_samples(time);
  `);
  for (const table of ["gpu_samples", "npu_samples"]) {
    for (const col of SAMPLE_ATTRIBUTION_FIELDS) addTextColumn(db, table, col);
    db.exec(`CREATE INDEX IF NOT EXISTS ${table}_by_campaign ON ${table}(campaign_id)`);
    db.exec(`CREATE INDEX IF NOT EXISTS ${table}_by_lease ON ${table}(lease_id)`);
    db.exec(`CREATE INDEX IF NOT EXISTS ${table}_by_user ON ${table}(user)`);
  }
}

function bindChain(db, table, fields) {
  const hashed = [...KEYS, ...fields];
  const cols = [...hashed, ...SAMPLE_ATTRIBUTION_FIELDS];
  const last = db.prepare(`SELECT data FROM ${table} ORDER BY id DESC LIMIT 1`);
  const insert = db.prepare(
    `INSERT INTO ${table} (${cols.join(", ")}, data) VALUES (${cols.map((c) => `@${c}`).join(", ")}, @data)`,
  );
  return (row) => {
    const prev = last.get();
    const body = {};
    for (const c of hashed) body[c] = row[c] ?? null;
    body.prev_hash = prev ? hashChainData(prev.data) : null;
    const params = { data: JSON.stringify(body) };
    for (const c of hashed) params[c] = body[c];
    for (const c of SAMPLE_ATTRIBUTION_FIELDS) params[c] = row[c] ?? null;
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
