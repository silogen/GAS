// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  cpuBusySince,
  cpuTempC,
  diskUsage,
  parseCpuTimes,
  parseMeminfo,
  parseUptime,
  readHostMetrics,
} from "../host_metrics.js";

const STAT = `cpu  100 0 50 800 50 0 0 0 0 0
cpu0 50 0 25 400 25 0 0 0 0 0
intr 1 2 3
`;

const MEMINFO = `MemTotal:       131072000 kB
MemFree:         1000000 kB
MemAvailable:   98304000 kB
`;

test("parseCpuTimes reads the aggregate line; idle includes iowait", () => {
  assert.deepEqual(parseCpuTimes(STAT), { idle: 850, total: 1000 });
  assert.equal(parseCpuTimes("intr 1 2\n"), null);
  assert.equal(parseCpuTimes(null), null);
});

test("cpuBusySince is the busy share of CPU time between two reads", () => {
  assert.equal(cpuBusySince({ idle: 850, total: 1000 }, { idle: 900, total: 1200 }), 75);
  assert.equal(cpuBusySince(null, { idle: 1, total: 2 }), null);
  assert.equal(cpuBusySince({ idle: 1, total: 2 }, { idle: 1, total: 2 }), null, "no elapsed time");
});

test("parseMeminfo: used is total minus available, in bytes", () => {
  assert.deepEqual(parseMeminfo(MEMINFO), {
    mem_used_bytes: (131072000 - 98304000) * 1024,
    mem_total_bytes: 131072000 * 1024,
  });
  assert.deepEqual(parseMeminfo(null), { mem_used_bytes: null, mem_total_bytes: null });
});

test("diskUsage from statfs; null when the path cannot be read", () => {
  const statfs = () => ({ bsize: 4096, blocks: 1000, bfree: 250 });
  assert.deepEqual(diskUsage("/x", statfs), { disk_used_bytes: 750 * 4096, disk_total_bytes: 1000 * 4096 });
  assert.deepEqual(diskUsage("/nope", () => { throw new Error("ENOENT"); }), {
    disk_used_bytes: null,
    disk_total_bytes: null,
  });
});

test("parseUptime rounds seconds since boot", () => {
  assert.equal(parseUptime("12345.67 99999.00\n"), 12346);
  assert.equal(parseUptime(null), null);
});

test("cpuTempC reads k10temp Tctl in °C; null without k10temp", () => {
  const files = {
    "/h/hwmon3/name": "amdgpu\n",
    "/h/hwmon3/temp1_input": "33000\n",
    "/h/hwmon4/name": "k10temp\n",
    "/h/hwmon4/temp1_input": "76750\n",
  };
  const read = (p) => files[p] ?? null;
  assert.equal(cpuTempC({ read, list: () => ["hwmon3", "hwmon4"], root: "/h" }), 76.8);
  assert.equal(cpuTempC({ read, list: () => ["hwmon3"], root: "/h" }), null);
  assert.equal(cpuTempC({ read: () => null, list: () => [] }), null);
});

test("readHostMetrics combines every counter and tolerates missing files", () => {
  const files = { "/proc/stat": STAT, "/proc/meminfo": MEMINFO, "/proc/uptime": "60.2 1.0" };
  const h = readHostMetrics({
    read: (p) => files[p] ?? null,
    statfs: () => ({ bsize: 1, blocks: 10, bfree: 4 }),
  });
  assert.deepEqual(h.cpu_times, { idle: 850, total: 1000 });
  assert.equal(h.mem_total_bytes, 131072000 * 1024);
  assert.equal(h.disk_used_bytes, 6);
  assert.equal(h.uptime_s, 60);
  const none = readHostMetrics({ read: () => null, statfs: () => { throw new Error("x"); }, list: () => [] });
  assert.deepEqual(none, {
    cpu_times: null,
    cpu_temp_c: null,
    mem_used_bytes: null,
    mem_total_bytes: null,
    disk_used_bytes: null,
    disk_total_bytes: null,
    uptime_s: null,
  });
});
