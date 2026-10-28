// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Continuous device sampling, independent of inference traffic.
//
// `llm.request.gpu` only covers the seconds a local Lemonade call is in flight.
// This sampler reads the node on a fixed interval for as long as the gateway
// runs, whether or not any request is served, and hands each tick to the
// ledger sink, which appends one row to `device_samples` in AUDIT_DB: a ledger
// table with its own hash chain (shared/device_samples.js), not events. A
// bound lease is stamped as attribution (lease_id / user); campaign_id is
// derived by the sink from the lease graph.
//
// Sources per tick:
//   GPU      amdgpu sysfs (gpu.js); null columns without an AMD GPU
//   NPU, CPU power / clock, throttle
//            amdgpu gpu_metrics, APU layout only (gpu_metrics.js)
//   CPU busy / temperature, memory, disk, uptime
//            /proc, k10temp hwmon and statfs (host_metrics.js); the
//            gpu_metrics core temperature is the fallback
//            for CPU temperature
//   GPU RAS and PCIe AER error totals
//            the same card's sysfs (gpu_errors.js)
//   Lemonade / router health
//            HTTP probe before each tick when a `health` probe is
//            given (runtime_health.js)
//
// Config:
//   DEVICE_SAMPLE_INTERVAL_MS  default 30000; 0 disables the sampler
//   GPU_TELEMETRY=off          no amdgpu reads: gpu_*, npu_*, cpu_power_w,
//                              cpu_mhz, throttle and the error totals are
//                              NULL; the /proc, hwmon and statfs columns
//                              are still recorded
//   GPU_SYSFS_PATH           pin the card device dir (see gpu.js)

import { sampleGpu } from "./gpu.js";
import { readGpuErrorCounters } from "./gpu_errors.js";
import { readApuMetrics, throttledSince } from "./gpu_metrics.js";
import { cpuBusySince, readHostMetrics } from "./host_metrics.js";
import { GPU_SAMPLE_FIELDS, SAMPLE_SOURCE } from "../../shared/device_samples.js";

const DEFAULT_INTERVAL_MS = 30_000;

function numberEnv(raw, fallback) {
  if (raw == null || String(raw).trim() === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export function samplerConfig(env = process.env) {
  return { intervalMs: numberEnv(env.DEVICE_SAMPLE_INTERVAL_MS, DEFAULT_INTERVAL_MS) };
}

/**
 * Start sampling into the ledger `sink` (SqliteSink). Returns
 * { running, tick, stop }. Never throws: a disabled sampler, a sink without
 * recordDeviceSample, or a node where neither the GPU nor /proc is readable
 * all return a stopped handle, and a failed tick is logged and skipped.
 *
 * `sample`, `metrics`, `errors`, `host` and `now` are injectable for tests.
 * `identity` is read each tick: after bindLease, lease_id and user are
 * copied onto the row. campaign_id is not taken from identity.
 * `diskPath` picks the filesystem for the disk columns (the ledger's).
 * `health` ({ latest, refresh }, runtime_health.js) is refreshed before each
 * timed tick; without it the health columns are NULL. `source` is stamped on
 * every row (SAMPLE_SOURCE).
 */
export function startDeviceSampler({
  sink,
  deviceId = null,
  identity = null,
  env = process.env,
  diskPath = ".",
  source = SAMPLE_SOURCE.gateway,
  health = null,
  sample = () => sampleGpu(env),
  metrics = (device) => readApuMetrics(device),
  errors = (device) => readGpuErrorCounters(device),
  host = () => readHostMetrics({ diskPath }),
  now = () => Date.now() / 1000,
  log = (...a) => console.error("[device-sampler]", ...a),
} = {}) {
  const { intervalMs } = samplerConfig(env);
  const stopped = { running: false, tick: () => false, stop: () => {} };
  if (!intervalMs || typeof sink?.recordDeviceSample !== "function") return stopped;
  if (!sample() && !host()?.cpu_times) {
    log("no readable AMD GPU or /proc; sampler not started");
    return stopped;
  }

  let lastThrottle = null;
  let lastCpu = null;
  function attribution() {
    const user = identity?.user ?? null;
    if (!identity?.lineageBound || !identity.lineage?.lease_id) {
      return { lease_id: null, user };
    }
    return { lease_id: identity.lineage.lease_id, user };
  }
  function tick() {
    try {
      const s = sample();
      const m = s ? metrics(s.device) : null;
      const { cpu_times, cpu_temp_c, ...h } = host() ?? {};
      const row = { time: now(), device_id: deviceId, interval_s: intervalMs / 1000, source };
      for (const f of GPU_SAMPLE_FIELDS) row[`gpu_${f}`] = s?.[f] ?? null;
      Object.assign(row, readErrors(s?.device), health?.latest() ?? {});
      row.throttle = throttledSince(lastThrottle, m?.throttle);
      row.npu_busy_percent = m?.npu_busy_percent ?? null;
      row.npu_power_w = m?.npu_power_w ?? null;
      row.cpu_busy_percent = cpuBusySince(lastCpu, cpu_times);
      row.cpu_power_w = m?.cpu_power_w ?? null;
      row.cpu_temp_c = cpu_temp_c ?? m?.cpu_temp_c ?? null;
      row.cpu_mhz = m?.cpu_mhz ?? null;
      Object.assign(row, h);
      const ok = sink.recordDeviceSample({ ...row, ...attribution() });
      // Deltas are "since the previous row": a dropped tick must not move the baseline.
      if (ok) {
        lastThrottle = m?.throttle ?? null;
        lastCpu = cpu_times ?? null;
      }
      return ok;
    } catch (e) {
      log("sample failed:", e.message || e);
      return false;
    }
  }

  function readErrors(device) {
    if (!device) return {};
    try {
      return errors(device) ?? {};
    } catch (e) {
      log("error counters failed:", e.message || e);
      return {};
    }
  }

  let open = true;
  let probing = null;
  // With a health probe each timed tick waits for it, so the row carries this
  // tick's runtime state. A probe still out when the next tick is due skips it.
  function timedTick() {
    if (!health) return tick();
    if (probing) return false;
    probing = Promise.resolve()
      .then(() => health.refresh())
      .catch(() => null)
      .then(() => (open ? tick() : false))
      .finally(() => { probing = null; });
    return probing;
  }

  if (health) timedTick();
  else tick();
  const timer = setInterval(timedTick, intervalMs);
  timer.unref?.();
  log(`sampling every ${intervalMs / 1000}s into the ledger (device_samples, source=${source})`);

  return {
    running: true,
    tick,
    /** Resolves when the in-flight probe-and-tick (if any) is done. */
    settled: () => probing ?? Promise.resolve(),
    stop() {
      if (!open) return;
      open = false;
      clearInterval(timer);
    },
  };
}
