// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { samplerConfig, startDeviceSampler } from "../device_sampler.js";
import { SqliteSink } from "../../../shared/sqlite_sink.js";
import { hashChainData } from "../../../shared/authority_chain.js";
import { DEVICE_SAMPLE_COLUMNS, SAMPLE_ATTRIBUTION_FIELDS } from "../../../shared/device_samples.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";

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

const HOST = {
  cpu_times: { idle: 900, total: 1000 },
  mem_used_bytes: 10,
  mem_total_bytes: 100,
  disk_used_bytes: 20,
  disk_total_bytes: 200,
  uptime_s: 3600,
};

async function tmpLedger() {
  const dir = await mkdtemp(join(tmpdir(), "device-sampler-"));
  const dbPath = join(dir, "audit.db");
  return { dir, dbPath, sink: new SqliteSink({ dbPath }) };
}

function rows(dbPath, sql) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare(sql).all();
  } finally {
    db.close();
  }
}

function assertChain(list) {
  list.forEach((r, i) => {
    const body = JSON.parse(r.data);
    assert.equal(body.prev_hash, i === 0 ? null : hashChainData(list[i - 1].data));
  });
}

/** A sampler with fixed reads; override any of them per test. */
function sampler(sink, opts = {}) {
  return startDeviceSampler({
    sink,
    env: {},
    sample: () => SAMPLE,
    metrics: () => null,
    host: () => HOST,
    log: () => {},
    ...opts,
  });
}

test("samplerConfig defaults to 30 s", () => {
  assert.deepEqual(samplerConfig({}), { intervalMs: 30000 });
});

test("samplerConfig honors overrides and 0; GPU_TELEMETRY does not stop the sampler", () => {
  assert.equal(samplerConfig({ DEVICE_SAMPLE_INTERVAL_MS: "5000" }).intervalMs, 5000);
  assert.equal(samplerConfig({ DEVICE_SAMPLE_INTERVAL_MS: "0" }).intervalMs, 0);
  assert.equal(samplerConfig({ DEVICE_SAMPLE_INTERVAL_MS: "junk" }).intervalMs, 30000);
  assert.equal(samplerConfig({ GPU_TELEMETRY: "off" }).intervalMs, 30000);
});

test("GPU_TELEMETRY=off keeps sampling the node with the GPU columns NULL", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = sampler(sink, { env: { GPU_TELEMETRY: "off" }, sample: undefined });
  try {
    assert.equal(s.running, true);
    const r = rows(dbPath, "SELECT * FROM device_samples")[0];
    assert.equal(r.gpu_busy_percent, null);
    assert.equal(r.npu_power_w, null);
    assert.equal(r.mem_used_bytes, 10);
    assert.equal(r.uptime_s, 3600);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("appends one hash-chained device_samples row per tick, outside events", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  sink.emit({ event: "axis.session_start", time: 1 });
  let t = 1000;
  const s = sampler(sink, { deviceId: "halo", now: () => t });
  try {
    assert.equal(s.running, true);
    t = 1030;
    assert.equal(s.tick(), true);
    const list = rows(dbPath, "SELECT * FROM device_samples ORDER BY id");
    assert.equal(list.length, 2);
    const r = list[1];
    assert.equal(r.time, 1030);
    assert.equal(r.device_id, "halo");
    assert.equal(r.interval_s, 30);
    assert.equal(r.gpu_busy_percent, 42);
    assert.equal(r.gpu_power_w, 14.068);
    assert.equal(r.gpu_gtt_total_bytes, 4);
    assert.equal(r.mem_used_bytes, 10);
    assert.equal(r.disk_total_bytes, 200);
    assert.equal(r.uptime_s, 3600);
    const body = JSON.parse(r.data);
    for (const [col] of DEVICE_SAMPLE_COLUMNS) assert.equal(body[col], r[col], `data.${col}`);
    assertChain(list);
    assert.equal(rows(dbPath, "SELECT COUNT(*) AS n FROM events")[0].n, 1, "sampler must not write events");
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CPU busy is the change in CPU time since the previous tick", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const reads = [
    { ...HOST, cpu_times: { idle: 900, total: 1000 } },
    { ...HOST, cpu_times: { idle: 950, total: 1200 } },
    { ...HOST, cpu_times: null },
  ];
  let i = 0;
  const s = sampler(sink, { host: () => reads[i++] });
  try {
    s.tick();
    s.tick();
    const busy = rows(dbPath, "SELECT cpu_busy_percent FROM device_samples ORDER BY id").map((r) => r.cpu_busy_percent);
    assert.deepEqual(busy, [null, 75, null]);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("APU metrics fill NPU, CPU power / temperature / clock, and throttle since the previous tick", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const apu = { npu_busy_percent: 12, npu_power_w: 1.2, cpu_power_w: 9.5, cpu_temp_c: 61.25, cpu_mhz: 3100 };
  const reads = [
    { ...apu, throttle: { fppt: 1, sppt: 5 } },
    { ...apu, throttle: { fppt: 3, sppt: 5 } },
    { ...apu, throttle: { fppt: 3, sppt: 5 } },
  ];
  let i = 0;
  const s = sampler(sink, { metrics: () => reads[i++] });
  try {
    s.tick();
    s.tick();
    const list = rows(dbPath, "SELECT * FROM device_samples ORDER BY id");
    assert.deepEqual(list.map((r) => r.throttle), [null, "fppt", ""]);
    const r = list[1];
    assert.equal(r.npu_busy_percent, 12);
    assert.equal(r.npu_power_w, 1.2);
    assert.equal(r.cpu_power_w, 9.5);
    assert.equal(r.cpu_temp_c, 61.25);
    assert.equal(r.cpu_mhz, 3100);
    assertChain(list);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a dropped tick does not move the CPU or throttle baseline", () => {
  const written = [];
  let accept = [true, false, true];
  const sink = { recordDeviceSample: (r) => { const ok = accept.shift(); if (ok) written.push(r); return ok; } };
  const reads = [
    { ...HOST, cpu_times: { idle: 900, total: 1000 } },
    { ...HOST, cpu_times: { idle: 950, total: 1200 } },
    { ...HOST, cpu_times: { idle: 1000, total: 1400 } },
  ];
  const thr = [{ fppt: 1 }, { fppt: 2 }, { fppt: 2 }];
  let i = 0;
  let j = 0;
  const s = sampler(sink, { host: () => reads[i++], metrics: () => ({ throttle: thr[j++] }) });
  try {
    assert.equal(s.tick(), false);
    assert.equal(s.tick(), true);
    assert.equal(written.length, 2);
    // second stored row measures from the first stored row (900/1000), not the dropped one
    assert.equal(written[1].cpu_busy_percent, 75);
    assert.equal(written[1].throttle, "fppt");
  } finally {
    s.stop();
  }
});

test("CPU temperature prefers k10temp over the gpu_metrics core temperature", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = sampler(sink, { host: () => ({ ...HOST, cpu_temp_c: 76.8 }), metrics: () => ({ cpu_temp_c: 61.25 }) });
  try {
    assert.equal(rows(dbPath, "SELECT cpu_temp_c FROM device_samples")[0].cpu_temp_c, 76.8);
    const body = JSON.parse(rows(dbPath, "SELECT data FROM device_samples")[0].data);
    assert.equal(body.cpu_temp_c, 76.8);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("without gpu_metrics the NPU, CPU-sensor and throttle columns are NULL", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = sampler(sink);
  try {
    const r = rows(dbPath, "SELECT * FROM device_samples")[0];
    for (const c of ["throttle", "npu_busy_percent", "npu_power_w", "cpu_power_w", "cpu_temp_c", "cpu_mhz"]) {
      assert.equal(r[c], null, c);
    }
    assert.equal(r.gpu_busy_percent, 42);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("without an AMD GPU the node columns are still sampled", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = sampler(sink, { sample: () => null, metrics: () => { throw new Error("not called without a GPU"); } });
  try {
    assert.equal(s.running, true);
    const r = rows(dbPath, "SELECT * FROM device_samples")[0];
    assert.equal(r.gpu_busy_percent, null);
    assert.equal(r.npu_power_w, null);
    assert.equal(r.mem_total_bytes, 100);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a lost sample does not turn the ledger ok() false", async () => {
  const { dir, sink } = await tmpLedger();
  const s = sampler(sink);
  try {
    await sink.close();
    assert.equal(s.tick(), false);
    assert.equal(sink.recordDeviceSample({ time: 1 }), false);
  } finally {
    s.stop();
    await rm(dir, { recursive: true, force: true });
  }
  const { dir: dir2, sink: live } = await tmpLedger();
  try {
    assert.equal(live.recordDeviceSample({ time: null }), false, "NOT NULL time");
    assert.equal(live.recordDeviceSample(null), false);
    assert.equal(live.ok(), true);
  } finally {
    await live.close();
    await rm(dir2, { recursive: true, force: true });
  }
});

test("does not start when disabled, without a ledger sink, or when nothing is readable", async () => {
  const { dir, sink } = await tmpLedger();
  try {
    assert.equal(sampler(sink, { env: { DEVICE_SAMPLE_INTERVAL_MS: "0" } }).running, false);
    assert.equal(sampler(undefined).running, false);
    assert.equal(sampler(sink, { sample: () => null, host: () => ({ cpu_times: null }) }).running, false);
  } finally {
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("stamps derived campaign_id from the lease graph into the row and its data", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  try {
    assert.equal(sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" }).ok, true);
    assert.equal(
      sink.applyLeaseCommand({
        command_id: "mint:L-CHILD",
        op: LEASE_OP.mint,
        lease_id: "L-CHILD",
        parent_lease_id: "L-ROOT",
      }).ok,
      true,
    );
    const identity = {
      user: "alice",
      lineageBound: true,
      lineage: { lease_id: "L-CHILD", campaign_id: "FORGED" },
    };
    const s = sampler(sink, { deviceId: "halo", identity });
    try {
      const r = rows(dbPath, "SELECT lease_id, campaign_id, user, data FROM device_samples")[0];
      const want = { lease_id: "L-CHILD", campaign_id: "L-ROOT", user: "alice" };
      for (const col of SAMPLE_ATTRIBUTION_FIELDS) {
        assert.equal(r[col], want[col], col);
        assert.equal(JSON.parse(r.data)[col], want[col], `data.${col} is in the chain`);
      }
    } finally {
      s.stop();
    }
  } finally {
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("later ticks pick up a lease bound after the sampler started", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const identity = { user: "alice", lineageBound: false, lineage: {} };
  const s = sampler(sink, { identity });
  try {
    assert.equal(rows(dbPath, "SELECT campaign_id FROM device_samples")[0].campaign_id, null);
    assert.equal(sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" }).ok, true);
    identity.lineageBound = true;
    identity.lineage = { lease_id: "L-ROOT", campaign_id: "FORGED" };
    assert.equal(s.tick(), true);
    const list = rows(dbPath, "SELECT campaign_id, lease_id FROM device_samples ORDER BY id");
    assert.equal(list[0].campaign_id, null);
    assert.equal(list[1].campaign_id, "L-ROOT");
    assert.equal(list[1].lease_id, "L-ROOT");
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unbound identity stamps user but leaves lease/campaign NULL", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = sampler(sink, {
    identity: { user: "alice", lineageBound: false, lineage: { lease_id: "L-CLAIM", campaign_id: "FORGED" } },
  });
  try {
    const r = rows(dbPath, "SELECT lease_id, campaign_id, user FROM device_samples")[0];
    assert.equal(r.lease_id, null);
    assert.equal(r.campaign_id, null);
    assert.equal(r.user, "alice");
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a failing read is skipped, not thrown", async () => {
  const { dir, sink } = await tmpLedger();
  let calls = 0;
  const sample = () => {
    calls += 1;
    if (calls > 2) throw new Error("sysfs gone");
    return SAMPLE;
  };
  const s = sampler(sink, { sample });
  try {
    assert.equal(s.tick(), false);
    assert.equal(sink.ok(), true);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("rows carry source; gateway by default", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const a = sampler(sink);
  const b = sampler(sink, { source: "service" });
  try {
    const list = rows(dbPath, "SELECT source, data FROM device_samples ORDER BY id");
    assert.deepEqual(list.map((r) => r.source), ["gateway", "service"]);
    assert.equal(JSON.parse(list[1].data).source, "service", "source is in the chain");
    assertChain(list);
  } finally {
    a.stop();
    b.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("GPU error totals come from the sampled card; none without a GPU", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const seen = [];
  const errors = (device) => {
    seen.push(device);
    return { gpu_ras_ue: 0, gpu_ras_ce: 3, gpu_aer_cor: 5, gpu_aer_nonfatal: 0, gpu_aer_fatal: null };
  };
  const withGpu = sampler(sink, { sample: () => ({ ...SAMPLE, device: "/sys/class/drm/card1/device" }), errors });
  const noGpu = sampler(sink, { sample: () => null, errors });
  try {
    const [r, n] = rows(dbPath, "SELECT * FROM device_samples ORDER BY id");
    assert.deepEqual(seen, ["/sys/class/drm/card1/device"]);
    assert.equal(r.gpu_ras_ce, 3);
    assert.equal(r.gpu_aer_cor, 5);
    assert.equal(r.gpu_aer_fatal, null);
    for (const c of ["gpu_ras_ue", "gpu_ras_ce", "gpu_aer_cor", "gpu_aer_nonfatal", "gpu_aer_fatal"]) assert.equal(n[c], null, c);
  } finally {
    withGpu.stop();
    noGpu.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("failing error counters leave them NULL and still record the row", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = sampler(sink, {
    sample: () => ({ ...SAMPLE, device: "/x" }),
    errors: () => { throw new Error("EIO"); },
  });
  try {
    const r = rows(dbPath, "SELECT * FROM device_samples")[0];
    assert.equal(r.gpu_busy_percent, 42);
    assert.equal(r.gpu_ras_ce, null);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a health probe, each timed tick records that probe's result", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const states = [
    { lemonade_up: 1, lemonade_ms: 4.2, lemonade_model: "m", router_up: null, router_ms: null },
    { lemonade_up: 0, lemonade_ms: null, lemonade_model: null, router_up: null, router_ms: null },
  ];
  let last = { lemonade_up: null };
  let refreshes = 0;
  const health = { latest: () => last, refresh: async () => { last = states[refreshes++]; return last; } };
  const s = sampler(sink, { health });
  try {
    assert.equal(rows(dbPath, "SELECT COUNT(*) AS n FROM device_samples")[0].n, 0, "first row waits for the probe");
    await s.settled();
    const r = rows(dbPath, "SELECT * FROM device_samples")[0];
    assert.equal(r.lemonade_up, 1);
    assert.equal(r.lemonade_ms, 4.2);
    assert.equal(r.lemonade_model, "m");
    assert.equal(JSON.parse(r.data).lemonade_up, 1);
    await health.refresh();
    assert.equal(s.tick(), true);
    assert.equal(rows(dbPath, "SELECT lemonade_up FROM device_samples ORDER BY id DESC LIMIT 1")[0].lemonade_up, 0);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a probe that rejects still records the row; stop() before it settles records nothing", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const bad = sampler(sink, { health: { latest: () => ({}), refresh: async () => { throw new Error("boom"); } } });
  try {
    await bad.settled();
    assert.equal(rows(dbPath, "SELECT COUNT(*) AS n FROM device_samples")[0].n, 1);
  } finally {
    bad.stop();
  }
  let release;
  const slow = sampler(sink, { health: { latest: () => ({}), refresh: () => new Promise((r) => { release = r; }) } });
  slow.stop();
  while (!release) await new Promise((r) => setImmediate(r));
  release();
  await slow.settled();
  try {
    assert.equal(rows(dbPath, "SELECT COUNT(*) AS n FROM device_samples")[0].n, 1);
  } finally {
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a ledger from before the new columns is migrated and its chain continues", async () => {
  const dir = await mkdtemp(join(tmpdir(), "device-sampler-"));
  const dbPath = join(dir, "audit.db");
  const old = new Database(dbPath);
  old.exec(`CREATE TABLE device_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL NOT NULL, device_id TEXT, interval_s REAL,
    gpu_busy_percent INTEGER, uptime_s INTEGER, lease_id TEXT, campaign_id TEXT, user TEXT, data TEXT NOT NULL)`);
  old.prepare("INSERT INTO device_samples (time, device_id, interval_s, gpu_busy_percent, data) VALUES (1, 'halo', 30, 7, ?)")
    .run(JSON.stringify({ time: 1, device_id: "halo", interval_s: 30, gpu_busy_percent: 7, prev_hash: null }));
  old.close();
  const sink = new SqliteSink({ dbPath });
  const s = sampler(sink, { errors: () => ({ gpu_ras_ce: 1 }), sample: () => ({ ...SAMPLE, device: "/x" }) });
  try {
    const list = rows(dbPath, "SELECT * FROM device_samples ORDER BY id");
    assert.equal(list.length, 2);
    assert.equal(list[0].source, null);
    assert.equal(list[0].gpu_ras_ce, null);
    assert.equal(list[1].source, "gateway");
    assert.equal(list[1].gpu_ras_ce, 1);
    assert.equal(list[1].mem_used_bytes, 10);
    assertChain(list);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});
