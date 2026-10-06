// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// NPU and throttle counters from the amdgpu `gpu_metrics` sysfs file.
//
// `<device>/gpu_metrics` is a binary SMU table, world-readable, the same one
// `amd-smi metric` decodes. Only the APU layout (format 3, content 0:
// `struct gpu_metrics_v3_0` in the kernel's kgd_pp_interface.h, Strix Halo /
// Strix Point) is decoded; any other layout reads as null.
//
// Throttle residency counters are cumulative and their unit is ASIC dependent,
// so they are only compared between two samples: a reason is reported when its
// counter grew.

import { readFileSync } from "node:fs";
import { join } from "node:path";

const V3_SIZE = 264;
const IPU_ACTIVITY = 46; // uint16[8], % per NPU column
const IPU_POWER = 116; // uint16, mW
const THROTTLE = [
  ["prochot", 228],
  ["spl", 232],
  ["fppt", 236],
  ["sppt", 240],
  ["thm_core", 244],
  ["thm_gfx", 248],
  ["thm_soc", 252],
];
const NA16 = 0xffff;
const NA32 = 0xffffffff;

/** Decode an APU gpu_metrics buffer. Returns null for any other layout. */
export function decodeApuMetrics(buf) {
  if (!buf || buf.length < V3_SIZE) return null;
  if (buf.readUInt8(2) !== 3 || buf.readUInt8(3) !== 0) return null;

  const cols = [];
  for (let i = 0; i < 8; i++) {
    const v = buf.readUInt16LE(IPU_ACTIVITY + 2 * i);
    if (v !== NA16) cols.push(v);
  }
  const ipuPower = buf.readUInt16LE(IPU_POWER);
  const throttle = {};
  for (const [name, off] of THROTTLE) {
    const v = buf.readUInt32LE(off);
    if (v !== NA32) throttle[name] = v;
  }
  return {
    npu_busy_percent: cols.length ? Math.round(cols.reduce((a, b) => a + b, 0) / cols.length) : null,
    npu_power_w: ipuPower !== NA16 ? ipuPower / 1000 : null,
    throttle,
  };
}

/** Read and decode `<devDir>/gpu_metrics`. Null when absent or not an APU table. */
export function readApuMetrics(devDir) {
  if (!devDir) return null;
  try {
    return decodeApuMetrics(readFileSync(join(devDir, "gpu_metrics")));
  } catch {
    return null;
  }
}

/** Reasons whose counter grew between two samples, comma-separated; "" when
 *  none did, null when either sample is missing. */
export function throttledSince(prev, cur) {
  if (!prev || !cur) return null;
  return Object.keys(cur)
    .filter((k) => k in prev && cur[k] > prev[k])
    .join(",");
}
