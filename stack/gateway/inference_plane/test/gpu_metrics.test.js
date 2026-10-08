// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { decodeApuMetrics, readApuMetrics, throttledSince } from "../gpu_metrics.js";

/** A gpu_metrics_v3_0 table: 264 bytes, format 3, content 0. */
function apuTable({
  ipu = [0, 0, 0, 0, 0, 0, 0, 0],
  ipuPowerMw = 0,
  coreTemps = [],
  coreClks = [],
  corePowerMw = 0,
  throttle = {},
} = {}) {
  const b = Buffer.alloc(264);
  b.writeUInt16LE(264, 0);
  b.writeUInt8(3, 2);
  b.writeUInt8(0, 3);
  coreTemps.forEach((v, i) => b.writeUInt16LE(v, 8 + 2 * i));
  ipu.forEach((v, i) => b.writeUInt16LE(v, 46 + 2 * i));
  b.writeUInt16LE(ipuPowerMw, 116);
  b.writeUInt32LE(corePowerMw, 132);
  coreClks.forEach((v, i) => b.writeUInt16LE(v, 190 + 2 * i));
  const offs = { prochot: 228, spl: 232, fppt: 236, sppt: 240, thm_core: 244, thm_gfx: 248, thm_soc: 252 };
  for (const [k, off] of Object.entries(offs)) b.writeUInt32LE(throttle[k] ?? 0, off);
  return b;
}

test("decodes NPU activity, NPU power and throttle counters from an APU table", () => {
  const m = decodeApuMetrics(apuTable({ ipu: [10, 20, 30, 40, 0, 0, 0, 0], ipuPowerMw: 1500, throttle: { fppt: 7 } }));
  assert.equal(m.npu_busy_percent, 13);
  assert.equal(m.npu_power_w, 1.5);
  assert.equal(m.throttle.fppt, 7);
  assert.equal(m.throttle.thm_gfx, 0);
});

test("decodes CPU core power, hottest core, and mean core clock, skipping absent cores", () => {
  const m = decodeApuMetrics(
    apuTable({
      coreTemps: [5125, 6150, 0xffff, 0],
      coreClks: [3000, 0, 4000, 0xffff],
      corePowerMw: 9500,
    }),
  );
  assert.equal(m.cpu_power_w, 9.5);
  assert.equal(m.cpu_temp_c, 61.5);
  assert.equal(m.cpu_mhz, 3500);
});

test("unsupported counters read as null or are left out", () => {
  const m = decodeApuMetrics(
    apuTable({
      ipu: Array(8).fill(0xffff),
      ipuPowerMw: 0xffff,
      coreTemps: Array(16).fill(0xffff),
      coreClks: Array(16).fill(0xffff),
      corePowerMw: 0xffffffff,
      throttle: { spl: 0xffffffff },
    }),
  );
  assert.equal(m.npu_busy_percent, null);
  assert.equal(m.npu_power_w, null);
  assert.equal(m.cpu_power_w, null);
  assert.equal(m.cpu_temp_c, null);
  assert.equal(m.cpu_mhz, null);
  assert.equal("spl" in m.throttle, false);
});

test("any other layout is null", () => {
  const dgpu = apuTable();
  dgpu.writeUInt8(1, 2);
  assert.equal(decodeApuMetrics(dgpu), null);
  assert.equal(decodeApuMetrics(Buffer.alloc(100)), null);
  assert.equal(decodeApuMetrics(null), null);
});

test("readApuMetrics reads <device>/gpu_metrics and is null when it is missing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gpu-metrics-"));
  try {
    assert.equal(readApuMetrics(dir), null);
    await writeFile(join(dir, "gpu_metrics"), apuTable({ ipuPowerMw: 250 }));
    assert.equal(readApuMetrics(dir).npu_power_w, 0.25);
    assert.equal(readApuMetrics(null), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("throttledSince lists the reasons whose counter grew", () => {
  assert.equal(throttledSince(null, { fppt: 1 }), null);
  assert.equal(throttledSince({ fppt: 1 }, null), null);
  assert.equal(throttledSince({ fppt: 1, sppt: 5 }, { fppt: 1, sppt: 5 }), "");
  assert.equal(throttledSince({ fppt: 1, sppt: 5, thm_gfx: 0 }, { fppt: 4, sppt: 5, thm_gfx: 2 }), "fppt,thm_gfx");
});
