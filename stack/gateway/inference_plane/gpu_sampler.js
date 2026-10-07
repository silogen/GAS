// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Continuous GPU sampling, independent of inference traffic.
//
// `llm.request.gpu` only covers the seconds a local Lemonade call is in flight.
// This sampler reads the same amdgpu sysfs counters (via sampleGpu) on a fixed
// interval for as long as the gateway runs, whether or not any request is served,
// and hands each tick to the ledger sink, which appends it to `gpu_samples`
// (and `npu_samples` on an APU) in AUDIT_DB. Those tables are ledger tables with
// their own hash chains (shared/device_samples.js), not events.
//
// On an APU, `gpu_metrics` (gpu_metrics.js) also gives the throttle column and
// the NPU row; elsewhere throttle is null and no NPU row is written.
//
// Config:
//   GPU_SAMPLE_INTERVAL_MS   default 30000; 0 disables the sampler
//   GPU_TELEMETRY=off        disables this sampler and llm.request.gpu
//   GPU_SYSFS_PATH           pin the card device dir (see gpu.js)

import { sampleGpu } from "./gpu.js";
import { readApuMetrics, throttledSince } from "./gpu_metrics.js";
import { GPU_SAMPLE_FIELDS } from "../../shared/device_samples.js";

const DEFAULT_INTERVAL_MS = 30_000;

function numberEnv(raw, fallback) {
  if (raw == null || String(raw).trim() === "") return fallback;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

export function samplerConfig(env = process.env) {
  const off = (env.GPU_TELEMETRY || "on").toLowerCase() === "off";
  return { intervalMs: off ? 0 : numberEnv(env.GPU_SAMPLE_INTERVAL_MS, DEFAULT_INTERVAL_MS) };
}

/**
 * Start sampling into the ledger `sink` (SqliteSink). Returns
 * { running, tick, stop }. Never throws: a disabled sampler, a sink without
 * recordDeviceSample, or a host with no AMD GPU all return a stopped handle,
 * and a failed tick is logged and skipped.
 *
 * `sample`, `metrics` and `now` are injectable for tests.
 */
export function startGpuSampler({
  sink,
  deviceId = null,
  env = process.env,
  sample = () => sampleGpu(env),
  metrics = (device) => readApuMetrics(device),
  now = () => Date.now() / 1000,
  log = (...a) => console.error("[gpu-sampler]", ...a),
} = {}) {
  const { intervalMs } = samplerConfig(env);
  const stopped = { running: false, tick: () => false, stop: () => {} };
  if (!intervalMs || typeof sink?.recordDeviceSample !== "function") return stopped;
  if (!sample()) {
    log("no readable AMD GPU; sampler not started");
    return stopped;
  }

  let lastThrottle = null;
  function tick() {
    try {
      const s = sample();
      if (!s) return false;
      const m = metrics(s.device);
      const base = { time: now(), device_id: deviceId, interval_s: intervalMs / 1000 };
      const gpu = { ...base };
      for (const c of GPU_SAMPLE_FIELDS) gpu[c] = s[c] ?? null;
      gpu.throttle = throttledSince(lastThrottle, m?.throttle);
      lastThrottle = m?.throttle ?? null;
      const npu = m ? { ...base, busy_percent: m.npu_busy_percent, power_w: m.npu_power_w } : null;
      return sink.recordDeviceSample({ gpu, npu });
    } catch (e) {
      log("sample failed:", e.message || e);
      return false;
    }
  }

  tick();
  const timer = setInterval(tick, intervalMs);
  timer.unref?.();
  log(`sampling every ${intervalMs / 1000}s into the ledger (gpu_samples, npu_samples)`);

  let open = true;
  return {
    running: true,
    tick,
    stop() {
      if (!open) return;
      open = false;
      clearInterval(timer);
    },
  };
}
