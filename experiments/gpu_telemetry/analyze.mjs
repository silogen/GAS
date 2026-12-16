#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Analyze one run.sh output dir: per-arm, per-phase GPU and CPU stats from device_samples,
// per-call stats from llm.request, and a timeline chart.
//
//   node analyze.mjs <out-dir>
//
// Writes <out-dir>/summary.json, summary.md, timeline.csv, timeline.svg.
// "excess" energy = load-phase energy minus the arm's idle_pre mean power x the
// load duration: the device energy attributable to the calls.

import { createRequire } from "node:module";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../../stack/package.json"));
const Database = require("better-sqlite3");

const out = process.argv[2];
if (!out) {
  console.error("usage: node analyze.mjs <out-dir>");
  process.exit(2);
}
const meta = existsSync(join(out, "meta.json")) ? JSON.parse(readFileSync(join(out, "meta.json"), "utf8")) : {};
const phases = readFileSync(join(out, "phases.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
const arms = [...new Set(phases.map((p) => p.arm))].filter((a) => existsSync(join(out, `${a}.db`)));

const mean = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
const max = (xs) => (xs.length ? Math.max(...xs) : null);
const nums = (rows, k) => rows.map((r) => r[k]).filter((v) => typeof v === "number");
const r1 = (v, d = 1) => (v == null ? null : Math.round(v * 10 ** d) / 10 ** d);

function phaseStats(samples, p) {
  const s = samples.filter((r) => r.time >= p.t0 && r.time <= p.t1);
  return {
    seconds: r1(p.t1 - p.t0),
    samples: s.length,
    busy_avg: r1(mean(nums(s, "busy_percent"))),
    busy_max: max(nums(s, "busy_percent")),
    power_avg_w: r1(mean(nums(s, "power_w")), 2),
    power_max_w: r1(max(nums(s, "power_w")), 2),
    temp_max_c: max(nums(s, "temp_c")),
    sclk_avg_mhz: r1(mean(nums(s, "sclk_mhz")), 0),
    energy_j: r1(s.reduce((a, r) => a + (r.power_w ?? 0) * (r.interval_s ?? 0), 0), 0),
    cpu_busy_avg: r1(mean(nums(s, "cpu_busy_percent"))),
    cpu_power_avg_w: r1(mean(nums(s, "cpu_power_w")), 2),
    cpu_temp_max_c: max(nums(s, "cpu_temp_c")),
  };
}

const summary = { meta, arms: {} };
const timeline = [];

for (const arm of arms) {
  const db = new Database(join(out, `${arm}.db`), { readonly: true });
  const samples = db
    .prepare(
      `SELECT time, interval_s, gpu_busy_percent AS busy_percent, gpu_power_w AS power_w,
              gpu_temp_c AS temp_c, gpu_sclk_mhz AS sclk_mhz,
              cpu_busy_percent, cpu_power_w, cpu_temp_c
       FROM device_samples ORDER BY time`,
    )
    .all();
  const reqs = db
    .prepare("SELECT data FROM events WHERE event = 'llm.request' ORDER BY id")
    .all()
    .map((r) => JSON.parse(r.data));
  db.close();

  const ph = Object.fromEntries(phases.filter((p) => p.arm === arm).map((p) => [p.phase, p]));
  const stats = Object.fromEntries(Object.entries(ph).map(([k, p]) => [k, phaseStats(samples, p)]));
  const idleW = stats.idle_pre?.power_avg_w ?? null;
  const load = stats.load;
  const excess = load && idleW != null ? r1(load.energy_j - idleW * load.seconds, 0) : null;

  const outTok = reqs.reduce((a, r) => a + (r.result?.completion_tokens ?? 0), 0);
  const inTok = reqs.reduce((a, r) => a + (r.result?.prompt_tokens ?? 0), 0);
  const withGpu = reqs.filter((r) => r.gpu);
  summary.arms[arm] = {
    phases: stats,
    load_excess_energy_j: excess,
    excess_j_per_output_token: excess != null && outTok ? r1(excess / outTok, 3) : null,
    calls: {
      count: reqs.length,
      statuses: reqs.map((r) => r.result?.status),
      tier: [...new Set(reqs.map((r) => r.routing?.tier ?? r.attributes?.execution_location))],
      model: [...new Set(reqs.map((r) => r.request?.model))],
      input_tokens: inTok,
      output_tokens: outTok,
      duration_ms_avg: r1(mean(reqs.map((r) => r.result?.duration_ms).filter(Number.isFinite)), 0),
      with_gpu_block: withGpu.length,
      gpu_block_energy_j_sum: r1(withGpu.reduce((a, r) => a + (r.gpu.energy_joules ?? 0), 0), 0),
      sample_gpu_block: withGpu[0]?.gpu ?? reqs[0]?.gpu ?? null,
    },
  };

  const start = ph.idle_pre?.t0 ?? samples[0]?.time ?? 0;
  for (const s of samples) {
    timeline.push({
      arm,
      t: r1(s.time - start),
      busy: s.busy_percent,
      power: s.power_w,
      temp: s.temp_c,
      sclk: s.sclk_mhz,
      cpu: s.cpu_busy_percent,
      cpu_power: s.cpu_power_w,
    });
  }
  summary.arms[arm].load_window = ph.load ? [r1(ph.load.t0 - start), r1(ph.load.t1 - start)] : null;
}

writeFileSync(join(out, "summary.json"), JSON.stringify(summary, null, 2) + "\n");
writeFileSync(
  join(out, "timeline.csv"),
  "arm,t_s,gpu_busy_percent,package_power_w,gpu_temp_c,gpu_sclk_mhz,cpu_busy_percent,cpu_power_w\n" +
    timeline.map((r) => [r.arm, r.t, r.busy, r.power, r.temp, r.sclk, r.cpu, r.cpu_power].join(",")).join("\n") + "\n",
);

// --- summary.md ---------------------------------------------------------------
const md = [];
md.push("<!--", "Copyright © Advanced Micro Devices, Inc., or its affiliates.", "", "SPDX-License-Identifier: MIT", "-->", "");
md.push(`# Device telemetry A/B — ${meta.cpu ?? "?"} (${meta.started_utc ?? ""})`, "");
md.push(`${meta.n} calls per arm, ${meta.max_tokens} max tokens, ${meta.interval_ms} ms sampling, ${meta.idle_s} s idle windows.`, "");
md.push("| arm | phase | s | samples | gpu busy avg % | gpu busy max % | package power avg W | package power max W | gpu temp max °C | sclk avg MHz | energy J | cpu busy avg % | cpu power avg W | cpu temp max °C |");
md.push("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
for (const [arm, a] of Object.entries(summary.arms)) {
  for (const [phase, s] of Object.entries(a.phases)) {
    md.push(`| ${arm} | ${phase} | ${s.seconds} | ${s.samples} | ${s.busy_avg} | ${s.busy_max} | ${s.power_avg_w} | ${s.power_max_w} | ${s.temp_max_c} | ${s.sclk_avg_mhz} | ${s.energy_j} | ${s.cpu_busy_avg} | ${s.cpu_power_avg_w} | ${s.cpu_temp_max_c} |`);
  }
}
md.push("", "| arm | calls | statuses | tier | model | in tok | out tok | avg call ms | calls with gpu block | Σ llm.request.gpu J | load excess J | excess J / out tok |");
md.push("|---|---|---|---|---|---|---|---|---|---|---|---|");
for (const [arm, a] of Object.entries(summary.arms)) {
  const c = a.calls;
  md.push(`| ${arm} | ${c.count} | ${c.statuses.join(" ")} | ${c.tier.join(",")} | ${c.model.join(",")} | ${c.input_tokens} | ${c.output_tokens} | ${c.duration_ms_avg} | ${c.with_gpu_block} | ${c.gpu_block_energy_j_sum} | ${a.load_excess_energy_j} | ${a.excess_j_per_output_token} |`);
}
writeFileSync(join(out, "summary.md"), md.join("\n") + "\n");
console.log(md.join("\n"));

// --- timeline.svg -------------------------------------------------------------
const COLORS = { local: "#d9480f", frontier: "#1971c2" };
const W = 900, PH = 170, ML = 56, MR = 20, MT = 56, GAP = 46;
const H = MT + 3 * PH + 2 * GAP + 40;
const tMax = Math.max(1, ...timeline.map((r) => r.t));
const pMax = Math.max(20, Math.ceil(Math.max(...timeline.map((r) => r.power ?? 0)) / 20) * 20);
const x = (t) => ML + (t / tMax) * (W - ML - MR);
const panels = [
  { key: "busy", label: "GPU busy %", top: MT, yMax: 100 },
  { key: "power", label: "APU package power W", top: MT + PH + GAP, yMax: pMax },
  { key: "cpu", label: "CPU busy %", top: MT + 2 * (PH + GAP), yMax: 100 },
];
const svg = [];
svg.push(`<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" font-family="sans-serif" font-size="12">`);
svg.push(`<rect width="${W}" height="${H}" fill="#fff"/>`);
svg.push(`<text x="${ML}" y="22" font-size="14" font-weight="bold">device_samples timeline — ${meta.cpu ?? ""}: local Lemonade vs frontier (${meta.n} calls each)</text>`);
for (const p of panels) {
  const y = (v) => p.top + PH - (v / p.yMax) * PH;
  svg.push(`<rect x="${ML}" y="${p.top}" width="${W - ML - MR}" height="${PH}" fill="none" stroke="#999"/>`);
  for (const [arm, a] of Object.entries(summary.arms)) {
    if (!a.load_window) continue;
    const [l0, l1] = a.load_window;
    svg.push(`<rect x="${x(l0)}" y="${p.top}" width="${Math.max(1, x(l1) - x(l0))}" height="${PH}" fill="${COLORS[arm] ?? "#888"}" opacity="0.08"/>`);
  }
  for (let i = 0; i <= 4; i++) {
    const v = (p.yMax * i) / 4;
    svg.push(`<line x1="${ML}" x2="${W - MR}" y1="${y(v)}" y2="${y(v)}" stroke="#eee"/>`);
    svg.push(`<text x="${ML - 6}" y="${y(v) + 4}" text-anchor="end">${v}</text>`);
  }
  svg.push(`<text x="${ML}" y="${p.top - 6}" font-weight="bold">${p.label}</text>`);
  for (const arm of Object.keys(summary.arms)) {
    const pts = timeline.filter((r) => r.arm === arm && r[p.key] != null).map((r) => `${x(r.t).toFixed(1)},${y(r[p.key]).toFixed(1)}`);
    svg.push(`<polyline fill="none" stroke="${COLORS[arm] ?? "#888"}" stroke-width="1.8" points="${pts.join(" ")}"/>`);
  }
}
const axisY = MT + 3 * PH + 2 * GAP;
for (let i = 0; i <= 6; i++) {
  const t = Math.round((tMax * i) / 6);
  svg.push(`<text x="${x(t)}" y="${axisY + 16}" text-anchor="middle">${t}s</text>`);
}
let lx = ML;
for (const arm of Object.keys(summary.arms)) {
  svg.push(`<rect x="${lx}" y="${axisY + 26}" width="14" height="4" fill="${COLORS[arm] ?? "#888"}"/>`);
  svg.push(`<text x="${lx + 20}" y="${axisY + 32}">${arm} (shaded: calls in flight)</text>`);
  lx += 240;
}
svg.push(`</svg>`);
writeFileSync(join(out, "timeline.svg"), svg.join("\n") + "\n");
console.log(`\nwrote ${join(out, "summary.md")}, timeline.svg, timeline.csv, summary.json`);
