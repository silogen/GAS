// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Device samples inside the desk ledger (AUDIT_DB): `device_samples`, one row
// per sampler tick holding GPU, NPU, CPU, memory, disk, uptime, hardware
// error counters and inference runtime health. Not EVENTS. Append-only.
// `source` says which process wrote the row (gateway or the node service).
//
// The table has its own hash chain: prev_hash (inside data) is sha256 of the
// previous row's data column, the same pointer algorithm as events and
// authority_history. Genesis is null. Not a signature.
//
// `data` holds every column, including the attribution (lease_id /
// campaign_id / user) as known at write. The attribution columns are also an
// indexed join, the same rule as events.campaign_id / events.lease_id.
// campaign_id is derived from the lease graph at write, never from a client
// claim. Unbound ticks leave lease_id / campaign_id NULL.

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
];

/** Metric columns with their SQLite types, in table order. */
export const DEVICE_SAMPLE_COLUMNS = [
  ...GPU_SAMPLE_FIELDS.map((f) => [`gpu_${f}`, f === "power_w" || f === "temp_c" ? "REAL" : "INTEGER"]),
  ["throttle", "TEXT"],
  ["npu_busy_percent", "INTEGER"],
  ["npu_power_w", "REAL"],
  ["cpu_busy_percent", "INTEGER"],
  ["cpu_power_w", "REAL"],
  ["cpu_temp_c", "REAL"],
  ["cpu_mhz", "INTEGER"],
  ["mem_used_bytes", "INTEGER"],
  ["mem_total_bytes", "INTEGER"],
  ["disk_used_bytes", "INTEGER"],
  ["disk_total_bytes", "INTEGER"],
  ["uptime_s", "INTEGER"],
  ["gpu_ras_ue", "INTEGER"],
  ["gpu_ras_ce", "INTEGER"],
  ["gpu_aer_cor", "INTEGER"],
  ["gpu_aer_nonfatal", "INTEGER"],
  ["gpu_aer_fatal", "INTEGER"],
  ["lemonade_up", "INTEGER"],
  ["lemonade_ms", "REAL"],
  ["lemonade_model", "TEXT"],
  ["router_up", "INTEGER"],
  ["router_ms", "REAL"],
  ["defenseclaw_up", "INTEGER"],
  ["defenseclaw_ms", "REAL"],
];

/** Attribution columns (same rule as events.campaign_id); also in `data`. */
export const SAMPLE_ATTRIBUTION_FIELDS = ["lease_id", "campaign_id", "user"];

/** Which process wrote the row: the unified gateway, or the node service. */
export const SAMPLE_SOURCE = Object.freeze({ gateway: "gateway", service: "service" });

const KEYS = ["time", "device_id", "interval_s", "source"];
const METRICS = DEVICE_SAMPLE_COLUMNS.map(([name]) => name);
const HASHED = [...KEYS, ...METRICS, ...SAMPLE_ATTRIBUTION_FIELDS];

/** The gateway and the sampler service may open the same ledger at once, so
 *  the schema is read and extended under the write lock. */
export function migrateDeviceSamples(db) {
  db.transaction(() => migrate(db)).immediate();
}

function migrate(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS device_samples (
      id               INTEGER PRIMARY KEY AUTOINCREMENT,
      time             REAL NOT NULL,
      device_id        TEXT,
      interval_s       REAL,
      source           TEXT,
      ${DEVICE_SAMPLE_COLUMNS.map(([name, type]) => `${name} ${type},`).join("\n      ")}
      lease_id         TEXT,
      campaign_id      TEXT,
      user             TEXT,
      data             TEXT NOT NULL
    );
  `);
  // A ledger from before a column existed gets it appended; old rows read NULL.
  const have = new Set(db.prepare("PRAGMA table_info(device_samples)").all().map((c) => c.name));
  for (const [name, type] of [["source", "TEXT"], ...DEVICE_SAMPLE_COLUMNS]) {
    if (!have.has(name)) db.exec(`ALTER TABLE device_samples ADD COLUMN ${name} ${type}`);
  }
  db.exec(`
    CREATE INDEX IF NOT EXISTS device_samples_by_time ON device_samples(time);
    CREATE INDEX IF NOT EXISTS device_samples_by_campaign ON device_samples(campaign_id);
    CREATE INDEX IF NOT EXISTS device_samples_by_lease ON device_samples(lease_id);
    CREATE INDEX IF NOT EXISTS device_samples_by_user ON device_samples(user);
  `);
}

/** Bind prepared statements for appends inside an existing SQLite transaction. */
export function bindDeviceSamples(db) {
  const last = db.prepare("SELECT data FROM device_samples ORDER BY id DESC LIMIT 1");
  const insert = db.prepare(
    `INSERT INTO device_samples (${HASHED.join(", ")}, data) VALUES (${HASHED.map((c) => `@${c}`).join(", ")}, @data)`,
  );
  return {
    /** One tick: time/device_id/interval_s/source, metric columns, attribution. */
    append(row) {
      const prev = last.get();
      const body = {};
      for (const c of HASHED) body[c] = row[c] ?? null;
      const params = { ...body };
      body.prev_hash = prev ? hashChainData(prev.data) : null;
      insert.run({ ...params, data: JSON.stringify(body) });
      return body;
    },
  };
}
