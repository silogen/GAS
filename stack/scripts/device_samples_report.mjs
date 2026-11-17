#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Summarize the continuous device samples (`device_samples` in AUDIT_DB):
// coverage, the latest sample (including hardware error totals and runtime
// health), per-minute averages, the window energy, and the hash chain. Exits non-zero when there are no samples or the chain is
// broken, so it doubles as a functional check.
//
//   AUDIT_DB=./audit.db node scripts/device_samples_report.mjs [minutes=10]

import { createRequire } from "node:module";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { hashChainData } from "../shared/authority_chain.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const dbPath = process.env.AUDIT_DB || "./audit.db";
const minutes = Number(process.argv[2] || 10);
const db = new Database(dbPath, { readonly: true });

const hasTable = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_samples'").get();
if (!hasTable) {
  console.log(`no device_samples table in ${dbPath}`);
  process.exit(1);
}

const cols = new Set(db.prepare("PRAGMA table_info(device_samples)").all().map((c) => c.name));
const span = db.prepare("SELECT COUNT(*) AS n, MIN(time) AS t0, MAX(time) AS t1 FROM device_samples").get();
if (!span.n) {
  console.log(`device_samples is empty in ${dbPath}`);
  process.exit(1);
}
const iso = (t) => new Date(t * 1000).toISOString();
const gib = (b) => (b == null ? "-" : (b / 2 ** 30).toFixed(1));
const fix = (v, d = 1) => (v == null ? "-" : Number(v).toFixed(d));
const or = (v) => v ?? "-";

const last = db.prepare("SELECT * FROM device_samples ORDER BY id DESC LIMIT 1").get();
console.log(`device_samples: ${span.n} rows, ${iso(span.t0)} .. ${iso(span.t1)} (${((span.t1 - span.t0) / 60).toFixed(1)} min)`);
console.log(`device: ${last.device_id}, interval: ${last.interval_s}s, uptime: ${or(last.uptime_s)}s`);
console.log(
  `gpu: busy=${or(last.gpu_busy_percent)}% power=${fix(last.gpu_power_w, 2)}W temp=${fix(last.gpu_temp_c)}C ` +
    `sclk=${or(last.gpu_sclk_mhz)}MHz gtt=${gib(last.gpu_gtt_used_bytes)}/${gib(last.gpu_gtt_total_bytes)}GiB ` +
    `vram=${gib(last.gpu_vram_used_bytes)}/${gib(last.gpu_vram_total_bytes)}GiB throttle=${last.throttle == null ? "-" : last.throttle || "none"}`,
);
console.log(`npu: busy=${or(last.npu_busy_percent)}% power=${fix(last.npu_power_w, 2)}W`);
console.log(
  `cpu: busy=${or(last.cpu_busy_percent)}% power=${fix(last.cpu_power_w, 2)}W temp=${fix(last.cpu_temp_c)}C ` +
    `clock=${or(last.cpu_mhz)}MHz`,
);
console.log(
  `mem: ${gib(last.mem_used_bytes)}/${gib(last.mem_total_bytes)}GiB  ` +
    `disk: ${gib(last.disk_used_bytes)}/${gib(last.disk_total_bytes)}GiB`,
);
const up = (v) => (v == null ? "-" : v ? "up" : "DOWN");
if (cols.has("source")) {
  const bySource = db.prepare("SELECT source, COUNT(*) AS n FROM device_samples GROUP BY source").all();
  console.log(`sources: ${bySource.map((r) => `${r.source ?? "(before source)"}=${r.n}`).join(" ")}`);
  console.log(
    `errors (totals): gpu_ras ue=${or(last.gpu_ras_ue)} ce=${or(last.gpu_ras_ce)}  ` +
      `pcie_aer cor=${or(last.gpu_aer_cor)} nonfatal=${or(last.gpu_aer_nonfatal)} fatal=${or(last.gpu_aer_fatal)}`,
  );
  console.log(
    `runtime: lemonade=${up(last.lemonade_up)} ${fix(last.lemonade_ms)}ms model=${or(last.lemonade_model)}  ` +
      `router=${up(last.router_up)} ${fix(last.router_ms)}ms  ` +
      `defenseclaw=${up(last.defenseclaw_up)} ${fix(last.defenseclaw_ms)}ms`,
  );
}

const since = span.t1 - minutes * 60;
// The service and a gateway can both sample the node; count one of them.
const one = cols.has("source")
  ? db.prepare("SELECT source FROM device_samples WHERE time >= ? GROUP BY source ORDER BY source = 'service' DESC LIMIT 1").get(since)
  : null;
const pick = one ? (one.source == null ? " AND source IS NULL" : " AND source = @source") : "";
const args = one?.source != null ? { since, source: one.source } : { since };
const perMinute = db
  .prepare(
    `SELECT CAST(time / 60 AS INTEGER) * 60 AS minute, COUNT(*) AS n,
            AVG(gpu_busy_percent) AS gpu, AVG(cpu_busy_percent) AS cpu,
            AVG(gpu_power_w) AS power, MAX(gpu_temp_c) AS temp_max, AVG(mem_used_bytes) AS mem
     FROM device_samples WHERE time >= @since${pick} GROUP BY minute ORDER BY minute`,
  )
  .all(args);
console.log(`\nlast ${minutes} min, per minute${one ? ` (source=${one.source ?? "none"})` : ""}:`);
console.log("minute (UTC)          n  gpu%avg  cpu%avg  power_W  gpu_temp_max  mem_GiB");
for (const r of perMinute) {
  console.log(
    `${iso(r.minute).slice(0, 16)}  ${String(r.n).padStart(3)}  ${fix(r.gpu).padStart(7)}  ${fix(r.cpu).padStart(7)}  ` +
      `${fix(r.power, 2).padStart(7)}  ${fix(r.temp_max).padStart(12)}  ${gib(r.mem).padStart(7)}`,
  );
}

const energy = db.prepare(`SELECT SUM(gpu_power_w * interval_s) AS j FROM device_samples WHERE time >= @since${pick}`).get(args).j;
console.log(`\nenergy over the window: ${fix(energy, 0)} J (${fix((energy ?? 0) / 3600, 2)} Wh)`);

let prev = null;
let bad = null;
for (const r of db.prepare("SELECT id, data FROM device_samples ORDER BY id").iterate()) {
  const want = prev == null ? null : hashChainData(prev);
  if (JSON.parse(r.data).prev_hash !== want) { bad = r.id; break; }
  prev = r.data;
}
console.log(`device_samples chain: ${bad == null ? "ok" : `broken at id ${bad}`}`);
db.close();
if (bad != null) process.exit(2);
