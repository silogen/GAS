#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Summarize the continuous GPU samples (`gpu_samples` in AUDIT_DB): coverage,
// the latest sample, per-minute averages, the window energy, and the
// gpu_samples / npu_samples hash chains. Exits non-zero when there are no
// samples or a chain is broken, so it doubles as a functional check.
//
//   AUDIT_DB=./audit.db node scripts/gpu_samples_report.mjs [minutes=10]

import { createRequire } from "node:module";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { hashChainData } from "../shared/authority_chain.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const dbPath = process.env.AUDIT_DB || "./audit.db";
const minutes = Number(process.argv[2] || 10);
const db = new Database(dbPath, { readonly: true });

const hasTable = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='gpu_samples'").get();
if (!hasTable) {
  console.log(`no gpu_samples table in ${dbPath}`);
  process.exit(1);
}

const span = db.prepare("SELECT COUNT(*) AS n, MIN(time) AS t0, MAX(time) AS t1 FROM gpu_samples").get();
if (!span.n) {
  console.log(`gpu_samples is empty in ${dbPath}`);
  process.exit(1);
}
const iso = (t) => new Date(t * 1000).toISOString();
const gib = (b) => (b == null ? "-" : (b / 2 ** 30).toFixed(1));
const fix = (v, d = 1) => (v == null ? "-" : Number(v).toFixed(d));

const last = db.prepare("SELECT * FROM gpu_samples ORDER BY id DESC LIMIT 1").get();
console.log(`gpu_samples: ${span.n} rows, ${iso(span.t0)} .. ${iso(span.t1)} (${((span.t1 - span.t0) / 60).toFixed(1)} min)`);
console.log(`device: ${last.device_id}, interval: ${last.interval_s}s`);
console.log(
  `latest: busy=${last.busy_percent}% power=${fix(last.power_w, 2)}W temp=${fix(last.temp_c)}C ` +
    `sclk=${last.sclk_mhz}MHz gtt=${gib(last.gtt_used_bytes)}/${gib(last.gtt_total_bytes)}GiB ` +
    `vram=${gib(last.vram_used_bytes)}/${gib(last.vram_total_bytes)}GiB throttle=${last.throttle || "-"}`,
);
const npu = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='npu_samples'").get()
  ? db.prepare("SELECT * FROM npu_samples ORDER BY id DESC LIMIT 1").get()
  : null;
if (npu) console.log(`npu latest: busy=${npu.busy_percent ?? "-"}% power=${fix(npu.power_w, 2)}W`);

const since = span.t1 - minutes * 60;
const perMinute = db
  .prepare(
    `SELECT CAST(time / 60 AS INTEGER) * 60 AS minute, COUNT(*) AS n,
            AVG(busy_percent) AS busy, MAX(busy_percent) AS busy_max,
            AVG(power_w) AS power, MAX(temp_c) AS temp_max, AVG(gtt_used_bytes) AS gtt
     FROM gpu_samples WHERE time >= ? GROUP BY minute ORDER BY minute`,
  )
  .all(since);
console.log(`\nlast ${minutes} min, per minute:`);
console.log("minute (UTC)          n  busy%avg  busy%max  power_W  temp_max  gtt_GiB");
for (const r of perMinute) {
  console.log(
    `${iso(r.minute).slice(0, 16)}  ${String(r.n).padStart(3)}  ${fix(r.busy).padStart(8)}  ${String(r.busy_max ?? "-").padStart(8)}  ` +
      `${fix(r.power, 2).padStart(7)}  ${fix(r.temp_max).padStart(8)}  ${gib(r.gtt).padStart(7)}`,
  );
}

const energy = db.prepare("SELECT SUM(power_w * interval_s) AS j FROM gpu_samples WHERE time >= ?").get(since).j;
console.log(`\nenergy over the window: ${fix(energy, 0)} J (${fix((energy ?? 0) / 3600, 2)} Wh)`);

let broken = false;
for (const table of ["gpu_samples", "npu_samples"]) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(table)) continue;
  let prev = null;
  let bad = null;
  for (const r of db.prepare(`SELECT id, data FROM ${table} ORDER BY id`).iterate()) {
    const want = prev == null ? null : hashChainData(prev);
    if (JSON.parse(r.data).prev_hash !== want) { bad = r.id; break; }
    prev = r.data;
  }
  console.log(`${table} chain: ${bad == null ? "ok" : `broken at id ${bad}`}`);
  broken ||= bad != null;
}
db.close();
if (broken) process.exit(2);
