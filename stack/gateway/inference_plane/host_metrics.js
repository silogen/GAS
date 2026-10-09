// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Node counters for the device sampler: CPU time and temperature, memory,
// disk, uptime.
//
// Linux `/proc`, hwmon sysfs and statfs only; no root. Any counter that cannot be read is
// null. CPU busy is the change in cumulative CPU time between two reads
// divided by the elapsed CPU time (OTel `system.cpu.utilization`), so the
// first read has no busy value.

import { readdirSync, readFileSync, statfsSync } from "node:fs";

function readText(path) {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

/** Aggregate CPU jiffies from `/proc/stat`: `{ idle, total }` or null. */
export function parseCpuTimes(text) {
  const line = text?.split("\n").find((l) => l.startsWith("cpu "));
  if (!line) return null;
  const v = line.trim().split(/\s+/).slice(1, 9).map(Number);
  if (v.length < 4 || v.some((n) => !Number.isFinite(n))) return null;
  // user nice system idle iowait irq softirq steal; guest time is already in user.
  const idle = v[3] + (v[4] ?? 0);
  return { idle, total: v.reduce((a, b) => a + b, 0) };
}

/** Busy % between two `parseCpuTimes` reads; null without a usable pair. */
export function cpuBusySince(prev, cur) {
  if (!prev || !cur) return null;
  const total = cur.total - prev.total;
  if (!(total > 0)) return null;
  const busy = 100 * (1 - (cur.idle - prev.idle) / total);
  return Math.round(Math.min(100, Math.max(0, busy)));
}

/** `{ mem_used_bytes, mem_total_bytes }` from `/proc/meminfo` (used = total − available). */
export function parseMeminfo(text) {
  const kb = (key) => {
    const m = text?.match(new RegExp(`^${key}:\\s+(\\d+)\\s*kB`, "m"));
    return m ? Number(m[1]) * 1024 : null;
  };
  const total = kb("MemTotal");
  const available = kb("MemAvailable");
  return {
    mem_used_bytes: total != null && available != null ? total - available : null,
    mem_total_bytes: total,
  };
}

/** `{ disk_used_bytes, disk_total_bytes }` for the filesystem holding `path`. */
export function diskUsage(path, statfs = statfsSync) {
  try {
    const s = statfs(path);
    return {
      disk_used_bytes: (s.blocks - s.bfree) * s.bsize,
      disk_total_bytes: s.blocks * s.bsize,
    };
  } catch {
    return { disk_used_bytes: null, disk_total_bytes: null };
  }
}

/** Seconds since boot from `/proc/uptime`. */
export function parseUptime(text) {
  const n = Number(text?.trim().split(/\s+/)[0]);
  return Number.isFinite(n) ? Math.round(n) : null;
}

function listDir(path) {
  try {
    return readdirSync(path);
  } catch {
    return [];
  }
}

/**
 * CPU temperature in °C from the AMD `k10temp` hwmon (Tctl, what `sensors`
 * shows). Strix Halo firmware leaves the per-core temperatures in gpu_metrics
 * at zero, so this is the primary source.
 */
export function cpuTempC({ read = readText, list = listDir, root = "/sys/class/hwmon" } = {}) {
  for (const h of list(root)) {
    if (read(`${root}/${h}/name`)?.trim() !== "k10temp") continue;
    const milli = Number(read(`${root}/${h}/temp1_input`)?.trim());
    return Number.isFinite(milli) && milli > 0 ? Math.round(milli / 100) / 10 : null;
  }
  return null;
}

/** One read of every node counter. `cpu_times` feeds the next `cpuBusySince`. */
export function readHostMetrics({
  diskPath = ".",
  read = readText,
  statfs = statfsSync,
  list = listDir,
} = {}) {
  return {
    cpu_times: parseCpuTimes(read("/proc/stat")),
    cpu_temp_c: cpuTempC({ read, list }),
    ...parseMeminfo(read("/proc/meminfo")),
    ...diskUsage(diskPath, statfs),
    uptime_s: parseUptime(read("/proc/uptime")),
  };
}
