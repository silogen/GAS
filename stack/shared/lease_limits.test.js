// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { leaseLimitDefinitions, leaseLimitsPath, leaseLimitsRequired, loadLeaseLimits } from "./lease_limits.js";
import { digestFile } from "./policy_digest.js";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "..", "platforms", "halo");
const SET = { tasks: 64, memory_mb: 512, cpus: 1.5 };
const doc = (envelopes) => ({ version: 1, envelopes });
const ALL = { ReadOnly: SET, ExecuteLocal: SET };

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "lease-limits-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function writeLimits(dir, text, { pin = true } = {}) {
  writeFileSync(leaseLimitsPath(dir), text);
  if (pin) writeFileSync(join(dir, "lease-limits.digest"), `${digestFile(leaseLimitsPath(dir))}\n`);
}

const YAML = `version: 1
envelopes:
  ReadOnly: { tasks: 64, memory_mb: 512, cpus: 1.5 }
  ExecuteLocal: { tasks: 128, memory_mb: 1024, cpus: 2 }
`;

test("leaseLimitDefinitions: one set of tasks, memory_mb and cpus for each envelope, WriteCapable ExecuteLocal's", () => {
  const limits = leaseLimitDefinitions(doc({ ReadOnly: SET, ExecuteLocal: { ...SET, tasks: 128 } }));
  assert.deepEqual([...limits.keys()].sort(), ["ExecuteLocal", "ReadOnly", "WriteCapable"]);
  assert.deepEqual(limits.get("ReadOnly"), SET);
  assert.deepEqual(limits.get("WriteCapable"), { ...SET, tasks: 128 });
});

test("leaseLimitDefinitions refuses anything but a full, well-formed set per envelope", () => {
  const bad = [
    [{ version: 2, envelopes: ALL }, /version 1/],
    [doc({ ...ALL, Admin: SET }), /unknown envelope Admin/],
    [doc({ ReadOnly: SET }), /no limits for ExecuteLocal/],
    [doc({ ...ALL, WriteCapable: SET }), /WriteCapable takes ExecuteLocal's limits/],
    [doc({ ...ALL, ReadOnly: { tasks: 64, memory_mb: 512 } }), /exactly tasks, memory_mb and cpus/],
    [doc({ ...ALL, ReadOnly: { ...SET, devices: 1 } }), /exactly tasks, memory_mb and cpus/],
    [doc({ ...ALL, ReadOnly: { ...SET, tasks: 0 } }), /tasks must be a positive integer/],
    [doc({ ...ALL, ReadOnly: { ...SET, memory_mb: 1.5 } }), /memory_mb must be a positive integer/],
    [doc({ ...ALL, ReadOnly: { ...SET, cpus: 0 } }), /cpus must be positive/],
    [doc({ ...ALL, ReadOnly: { ...SET, cpus: "4" } }), /cpus must be positive/],
  ];
  for (const [d, message] of bad) assert.throws(() => leaseLimitDefinitions(d), message);
});

test("loadLeaseLimits: a platform without the file limits nothing", () => {
  withDir((dir) => {
    const loaded = loadLeaseLimits(dir);
    assert.equal(loaded.ok, true);
    assert.equal(loaded.limits.size, 0);
    assert.equal(leaseLimitsRequired(loaded, {}), false);
  });
});

test("loadLeaseLimits: a pinned file loads, and its leases must run under it", () => {
  withDir((dir) => {
    writeLimits(dir, YAML);
    const loaded = loadLeaseLimits(dir);
    assert.equal(loaded.ok, true);
    assert.deepEqual(loaded.limits.get("ExecuteLocal"), { tasks: 128, memory_mb: 1024, cpus: 2 });
    assert.equal(leaseLimitsRequired(loaded, {}), true);
    assert.equal(leaseLimitsRequired(loaded, { GAS_LEASE_LIMITS: "off" }), false);
  });
});

test("loadLeaseLimits: an unpinned, edited or malformed file is not ok, and still requires limits", () => {
  withDir((dir) => {
    writeLimits(dir, YAML, { pin: false });
    assert.equal(loadLeaseLimits(dir).reason, "lease_limits_skipped");

    writeLimits(dir, YAML);
    writeFileSync(leaseLimitsPath(dir), YAML.replace("tasks: 64", "tasks: 100000"));
    const edited = loadLeaseLimits(dir);
    assert.equal(edited.ok, false);
    assert.equal(edited.reason, "lease_limits_mismatch");
    assert.equal(edited.limits.size, 0);
    assert.equal(leaseLimitsRequired(edited, {}), true);

    writeLimits(dir, "version: 1\nenvelopes:\n  ReadOnly: { tasks: 64 }\n");
    const malformed = loadLeaseLimits(dir);
    assert.equal(malformed.reason, "lease_limits_invalid");
    assert.match(malformed.error, /exactly tasks, memory_mb and cpus/);
  });
});

test("the Halo limits load against their pin, ReadOnly the tightest", () => {
  const loaded = loadLeaseLimits(HALO);
  assert.equal(loaded.ok, true, loaded.reason);
  const ro = loaded.limits.get("ReadOnly");
  for (const envelope of ["ExecuteLocal", "WriteCapable"]) {
    const set = loaded.limits.get(envelope);
    assert.ok(ro.tasks <= set.tasks && ro.memory_mb <= set.memory_mb && ro.cpus <= set.cpus, envelope);
  }
  assert.equal(loaded.limits.get("WriteCapable"), loaded.limits.get("ExecuteLocal"));
});
