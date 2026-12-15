// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A catalog row's limits (catalog.js): only at schema_version 2, only cpus
// (at least 0.01), memory_mb and tasks (positive integers). They only lower the platform's
// (gateway/tool_plane/lease_cgroups.js leaseLimitsFor).

import { test } from "node:test";
import assert from "node:assert/strict";

import { assertCatalog, loadCatalogFile, normalizeRowLimits, rowLimits, shippedCatalogPath } from "./catalog.js";

const row = (extra = {}) => ({
  role_id: 0,
  label: "Development",
  description: "d",
  envelope: "ExecuteLocal",
  authority_boundary: true,
  project: "local",
  approval: "allow",
  egress: [],
  ...extra,
});
const v2 = (...rows) => ({ schema_version: 2, rows });

test("limits: any of cpus, memory_mb and tasks loads at schema_version 2", () => {
  for (const limits of [{ cpus: 2 }, { cpus: 0.5 }, { cpus: 0.01 }, { memory_mb: 4096 }, { tasks: 64 }, { cpus: 2, memory_mb: 4096, tasks: 64 }]) {
    const c = assertCatalog(v2(row({ limits })));
    assert.deepEqual(rowLimits(c.rows[0]), limits, JSON.stringify(limits));
  }
  assert.equal(rowLimits(assertCatalog(v2(row())).rows[0]), null, "a row without limits has none");
});

test("any other limits are refused, and the error names the row", () => {
  const bad = [
    [{}, /limits names none of cpus, memory_mb and tasks/],
    [null, /limits must be an object/],
    [[], /limits must be an object/],
    [4, /limits must be an object/],
    [{ cpu: 2 }, /limits cpu is not one of cpus, memory_mb and tasks/],
    [{ gpus: 1 }, /limits gpus is not one of/],
    [{ cpus: 0 }, /limits cpus must be a number of at least 0\.01/],
    [{ cpus: 0.0001 }, /limits cpus must be a number of at least 0\.01/],
    [{ cpus: -1 }, /limits cpus must be a number of at least 0\.01/],
    [{ cpus: "2" }, /limits cpus must be a number of at least 0\.01/],
    [{ cpus: Infinity }, /limits cpus must be a number of at least 0\.01/],
    [{ memory_mb: 1.5 }, /limits memory_mb must be a positive integer/],
    [{ memory_mb: 0 }, /limits memory_mb must be a positive integer/],
    [{ tasks: "64" }, /limits tasks must be a positive integer/],
  ];
  for (const [limits, want] of bad) {
    assert.throws(() => assertCatalog(v2(row({ limits }))), new RegExp(`catalog Development: ${want.source}`), JSON.stringify(limits));
  }
});

test("limits need schema_version 2", () => {
  assert.throws(() => assertCatalog({ rows: [row({ limits: { cpus: 2 } })] }), /catalog Development limits needs schema_version 2/);
  assert.throws(() => assertCatalog({ schema_version: 1, rows: [row({ limits: { cpus: 2 } })] }), /limits needs schema_version 2/);
});

test("rowLimits reads none from a row whose limits do not check, and normalizeRowLimits takes undefined as none", () => {
  assert.equal(rowLimits({ limits: { cpus: -1 } }), null);
  assert.equal(rowLimits(null), null);
  assert.equal(normalizeRowLimits(undefined), null);
});

test("the shipped catalogs set no limits", () => {
  for (const name of ["interactive", "production"]) {
    assert.ok(loadCatalogFile(shippedCatalogPath(name)).rows.every((r) => rowLimits(r) === null), name);
  }
});
