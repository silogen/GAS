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
import { hashChainData } from "../../../shared/authority_chain.js";
import { SAMPLE_ATTRIBUTION_FIELDS } from "../../../shared/device_samples.js";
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

async function tmpLedger() {
  const dir = await mkdtemp(join(tmpdir(), "gpu-sampler-"));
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

const quiet = () => {};

test("samplerConfig defaults to 30 s", () => {
  assert.deepEqual(samplerConfig({}), { intervalMs: 30000 });
});

test("samplerConfig honors overrides, 0, and GPU_TELEMETRY=off", () => {
  assert.equal(samplerConfig({ GPU_SAMPLE_INTERVAL_MS: "5000" }).intervalMs, 5000);
  assert.equal(samplerConfig({ GPU_SAMPLE_INTERVAL_MS: "0" }).intervalMs, 0);
  assert.equal(samplerConfig({ GPU_SAMPLE_INTERVAL_MS: "junk" }).intervalMs, 30000);
  assert.equal(samplerConfig({ GPU_TELEMETRY: "off" }).intervalMs, 0);
});

test("appends one hash-chained gpu_samples row per tick, outside events", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  sink.emit({ event: "axis.session_start", time: 1 });
  let t = 1000;
  const s = startGpuSampler({ sink, deviceId: "halo", env: {}, sample: () => SAMPLE, now: () => t, log: quiet });
  try {
    assert.equal(s.running, true);
    t = 1030;
    assert.equal(s.tick(), true);
    const gpu = rows(dbPath, "SELECT * FROM gpu_samples ORDER BY id");
    assert.equal(gpu.length, 2);
    assert.equal(gpu[1].time, 1030);
    assert.equal(gpu[1].device_id, "halo");
    assert.equal(gpu[1].interval_s, 30);
    assert.equal(gpu[1].busy_percent, 42);
    assert.equal(gpu[1].power_w, 14.068);
    assert.equal(gpu[1].gtt_total_bytes, 4);
    assert.equal(JSON.parse(gpu[1].data).busy_percent, 42);
    for (const col of SAMPLE_ATTRIBUTION_FIELDS) {
      assert.equal(gpu[1][col], null);
      assert.equal(JSON.parse(gpu[1].data)[col], undefined, `${col} must stay outside the sample chain`);
    }
    assertChain(gpu);
    assert.equal(rows(dbPath, "SELECT COUNT(*) AS n FROM events")[0].n, 1, "sampler must not write events");
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("writes chained npu_samples and the throttle reasons since the previous sample", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const reads = [
    { npu_busy_percent: 0, npu_power_w: 0, throttle: { fppt: 1, sppt: 5 } },
    { npu_busy_percent: 12, npu_power_w: 1.2, throttle: { fppt: 3, sppt: 5 } },
    { npu_busy_percent: 12, npu_power_w: 1.2, throttle: { fppt: 3, sppt: 5 } },
  ];
  let i = 0;
  const s = startGpuSampler({ sink, env: {}, sample: () => SAMPLE, metrics: () => reads[i++], log: quiet });
  try {
    s.tick();
    s.tick();
    const gpu = rows(dbPath, "SELECT throttle FROM gpu_samples ORDER BY id").map((r) => r.throttle);
    const npu = rows(dbPath, "SELECT busy_percent, power_w, data FROM npu_samples ORDER BY id");
    assert.deepEqual(gpu, [null, "fppt", ""]);
    assert.deepEqual(npu.map(({ busy_percent, power_w }) => ({ busy_percent, power_w })), [
      { busy_percent: 0, power_w: 0 },
      { busy_percent: 12, power_w: 1.2 },
      { busy_percent: 12, power_w: 1.2 },
    ]);
    assertChain(npu);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("no NPU row without gpu_metrics", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = startGpuSampler({ sink, env: {}, sample: () => SAMPLE, metrics: () => null, log: quiet });
  try {
    const gpu = rows(dbPath, "SELECT throttle FROM gpu_samples");
    assert.deepEqual(gpu, [{ throttle: null }]);
    assert.equal(rows(dbPath, "SELECT COUNT(*) AS n FROM npu_samples")[0].n, 0);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a lost sample does not turn the ledger ok() false", async () => {
  const { dir, sink } = await tmpLedger();
  const s = startGpuSampler({ sink, env: {}, sample: () => SAMPLE, log: quiet });
  try {
    await sink.close();
    assert.equal(s.tick(), false);
    assert.equal(sink.recordDeviceSample({ gpu: { time: 1 } }), false);
  } finally {
    s.stop();
    await rm(dir, { recursive: true, force: true });
  }
  const { dir: dir2, sink: live } = await tmpLedger();
  try {
    assert.equal(live.recordDeviceSample({ gpu: { time: null } }), false, "NOT NULL time");
    assert.equal(live.ok(), true);
  } finally {
    await live.close();
    await rm(dir2, { recursive: true, force: true });
  }
});

test("does not start when disabled, without a ledger sink, or when no GPU is readable", async () => {
  const { dir, sink } = await tmpLedger();
  try {
    const off = startGpuSampler({ sink, env: { GPU_SAMPLE_INTERVAL_MS: "0" }, sample: () => SAMPLE, log: quiet });
    const noSink = startGpuSampler({ env: {}, sample: () => SAMPLE, log: quiet });
    const noGpu = startGpuSampler({ sink, env: {}, sample: () => null, log: quiet });
    assert.equal(off.running, false);
    assert.equal(noSink.running, false);
    assert.equal(noGpu.running, false);
  } finally {
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("stamps derived campaign_id from the lease graph, ignoring a client claim", async () => {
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
    const s = startGpuSampler({
      sink,
      deviceId: "halo",
      identity,
      env: {},
      sample: () => SAMPLE,
      metrics: () => ({ npu_busy_percent: 3, npu_power_w: 0.4, throttle: null }),
      log: quiet,
    });
    try {
      const gpu = rows(dbPath, "SELECT lease_id, campaign_id, user, data FROM gpu_samples");
      const npu = rows(dbPath, "SELECT lease_id, campaign_id, user, data FROM npu_samples");
      assert.equal(gpu[0].lease_id, "L-CHILD");
      assert.equal(gpu[0].campaign_id, "L-ROOT");
      assert.equal(gpu[0].user, "alice");
      assert.equal(npu[0].lease_id, "L-CHILD");
      assert.equal(npu[0].campaign_id, "L-ROOT");
      assert.equal(npu[0].user, "alice");
      for (const col of SAMPLE_ATTRIBUTION_FIELDS) {
        assert.equal(JSON.parse(gpu[0].data)[col], undefined);
        assert.equal(JSON.parse(npu[0].data)[col], undefined);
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
  const s = startGpuSampler({ sink, identity, env: {}, sample: () => SAMPLE, log: quiet });
  try {
    assert.equal(rows(dbPath, "SELECT campaign_id FROM gpu_samples")[0].campaign_id, null);
    assert.equal(sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" }).ok, true);
    identity.lineageBound = true;
    identity.lineage = { lease_id: "L-ROOT", campaign_id: "FORGED" };
    assert.equal(s.tick(), true);
    const gpu = rows(dbPath, "SELECT campaign_id, lease_id FROM gpu_samples ORDER BY id");
    assert.equal(gpu[0].campaign_id, null);
    assert.equal(gpu[1].campaign_id, "L-ROOT");
    assert.equal(gpu[1].lease_id, "L-ROOT");
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unbound identity stamps user but leaves lease/campaign NULL", async () => {
  const { dir, dbPath, sink } = await tmpLedger();
  const s = startGpuSampler({
    sink,
    identity: { user: "alice", lineageBound: false, lineage: { lease_id: "L-CLAIM", campaign_id: "FORGED" } },
    env: {},
    sample: () => SAMPLE,
    log: quiet,
  });
  try {
    const gpu = rows(dbPath, "SELECT lease_id, campaign_id, user FROM gpu_samples")[0];
    assert.equal(gpu.lease_id, null);
    assert.equal(gpu.campaign_id, null);
    assert.equal(gpu.user, "alice");
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("migrates attribution columns onto existing gpu_samples without rewriting data", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gpu-migrate-"));
  const dbPath = join(dir, "audit.db");
  const db = new Database(dbPath);
  db.exec(`
    CREATE TABLE gpu_samples (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      time REAL NOT NULL,
      device_id TEXT,
      interval_s REAL,
      busy_percent INTEGER,
      vram_used_bytes INTEGER,
      vram_total_bytes INTEGER,
      gtt_used_bytes INTEGER,
      gtt_total_bytes INTEGER,
      power_w REAL,
      temp_c REAL,
      sclk_mhz INTEGER,
      throttle TEXT,
      data TEXT NOT NULL
    );
  `);
  const oldData = JSON.stringify({
    time: 1,
    device_id: "halo",
    interval_s: 30,
    busy_percent: 1,
    prev_hash: null,
  });
  db.prepare("INSERT INTO gpu_samples (time, device_id, interval_s, busy_percent, data) VALUES (1, 'halo', 30, 1, ?)").run(
    oldData,
  );
  db.close();
  const sink = new SqliteSink({ dbPath });
  try {
    assert.equal(sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" }).ok, true);
    assert.equal(
      sink.recordDeviceSample({ gpu: { time: 2, busy_percent: 2 }, lease_id: "L-ROOT", campaign_id: "FORGED", user: "alice" }),
      true,
    );
    const ro = new Database(dbPath, { readonly: true });
    try {
      const cols = ro.prepare("PRAGMA table_info(gpu_samples)").all().map((c) => c.name);
      for (const col of SAMPLE_ATTRIBUTION_FIELDS) assert.ok(cols.includes(col), col);
      const list = ro.prepare("SELECT campaign_id, lease_id, user, data FROM gpu_samples ORDER BY id").all();
      assert.equal(list[0].data, oldData);
      assert.equal(list[0].campaign_id, null);
      assert.equal(list[1].campaign_id, "L-ROOT");
      assert.equal(list[1].lease_id, "L-ROOT");
      assert.equal(list[1].user, "alice");
      assert.equal(JSON.parse(list[1].data).campaign_id, undefined);
    } finally {
      ro.close();
    }
  } finally {
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a failing sample is skipped, not thrown", async () => {
  const { dir, sink } = await tmpLedger();
  let calls = 0;
  const sample = () => {
    calls += 1;
    if (calls > 2) throw new Error("sysfs gone");
    return SAMPLE;
  };
  const s = startGpuSampler({ sink, env: {}, sample, log: quiet });
  try {
    assert.equal(s.tick(), false);
    assert.equal(sink.ok(), true);
  } finally {
    s.stop();
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});
