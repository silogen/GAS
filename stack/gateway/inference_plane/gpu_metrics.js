// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// NPU, CPU-core and throttle counters from the amdgpu `gpu_metrics` sysfs file.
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
const CORE_TEMP = 8; // uint16[16], centi-°C per CPU core
const IPU_ACTIVITY = 46; // uint16[8], % per NPU column
const IPU_POWER = 116; // uint16, mW
const ALL_CORE_POWER = 132; // uint32, mW, sum over CPU cores
const CORE_CLK = 190; // uint16[16], MHz per CPU core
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

/** uint16 array entries, skipping unsupported ones (and zeros when `nonZero`). */
function u16s(buf, off, n, nonZero = false) {
  const out = [];
  for (let i = 0; i < n; i++) {
    const v = buf.readUInt16LE(off + 2 * i);
    if (v !== NA16 && !(nonZero && v === 0)) out.push(v);
  }
  return out;
}

const mean = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : null);

/** Decode an APU gpu_metrics buffer. Returns null for any other layout. */
export function decodeApuMetrics(buf) {
  if (!buf || buf.length < V3_SIZE) return null;
  if (buf.readUInt8(2) !== 3 || buf.readUInt8(3) !== 0) return null;

  const cols = u16s(buf, IPU_ACTIVITY, 8);
  const ipuPower = buf.readUInt16LE(IPU_POWER);
  const corePower = buf.readUInt32LE(ALL_CORE_POWER);
  // Cores that are absent on this SKU read 0 as well as 0xffff.
  const coreTemps = u16s(buf, CORE_TEMP, 16, true);
  const coreClks = u16s(buf, CORE_CLK, 16, true);
  const throttle = {};
  for (const [name, off] of THROTTLE) {
    const v = buf.readUInt32LE(off);
    if (v !== NA32) throttle[name] = v;
  }
  const npuBusy = mean(cols);
  const cpuMhz = mean(coreClks);
  return {
    npu_busy_percent: npuBusy == null ? null : Math.round(npuBusy),
    npu_power_w: ipuPower !== NA16 ? ipuPower / 1000 : null,
    cpu_power_w: corePower !== NA32 ? corePower / 1000 : null,
    cpu_temp_c: coreTemps.length ? Math.max(...coreTemps) / 100 : null,
    cpu_mhz: cpuMhz == null ? null : Math.round(cpuMhz),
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
