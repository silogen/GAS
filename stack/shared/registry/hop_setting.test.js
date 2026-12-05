// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { loadCatalogFile, shippedCatalogPath } from "../catalog.js";
import { catalogHasRegistry, resolveRegistryHop } from "./hop_setting.js";

const INTERACTIVE = shippedCatalogPath("interactive");
const PRODUCTION = shippedCatalogPath("production");
const SCRIPT = fileURLToPath(new URL("../../scripts/registry_hop_setting.mjs", import.meta.url));
const linux = { platform: "linux" };

test("the interactive catalog names a registry; the production catalog does not", () => {
  assert.equal(catalogHasRegistry(loadCatalogFile(INTERACTIVE)), true);
  assert.equal(catalogHasRegistry(loadCatalogFile(PRODUCTION)), false);
  assert.equal(catalogHasRegistry(null), false);
});

test("auto, the default, follows the catalog", () => {
  assert.deepEqual(resolveRegistryHop({ AXIS_CATALOG: INTERACTIVE }, linux), { value: "on", reason: "catalog_has_registry" });
  assert.deepEqual(resolveRegistryHop({ GAS_REGISTRY_HOP: "auto", AXIS_CATALOG: PRODUCTION }, linux), { value: "off", reason: "catalog_has_no_registry" });
  assert.equal(resolveRegistryHop({}, linux).value, "off", "no AXIS_CATALOG: the gateway's own, the production catalog");
});

test("on and off are taken as they are, whatever the catalog", () => {
  assert.deepEqual(resolveRegistryHop({ GAS_REGISTRY_HOP: "off", AXIS_CATALOG: INTERACTIVE }, linux), { value: "off", reason: "set" });
  assert.deepEqual(resolveRegistryHop({ GAS_REGISTRY_HOP: " on ", AXIS_CATALOG: PRODUCTION }, linux), { value: "on", reason: "set" });
});

test("auto is off on Windows, and for a catalog that does not load", () => {
  assert.deepEqual(resolveRegistryHop({ AXIS_CATALOG: INTERACTIVE }, { platform: "win32" }), { value: "off", reason: "windows" });
  const dir = mkdtempSync(join(tmpdir(), "hop-setting-"));
  try {
    const bad = join(dir, "catalog.json");
    writeFileSync(bad, "{ not json");
    const r = resolveRegistryHop({ AXIS_CATALOG: bad }, linux);
    assert.equal(r.value, "off");
    assert.match(r.reason, /^catalog_unreadable: /);
    assert.equal(resolveRegistryHop({ AXIS_CATALOG: join(dir, "missing.json") }, linux).value, "off");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("any other value is refused", () => {
  for (const v of ["yes", "1", "ON", "true"]) {
    assert.throws(() => resolveRegistryHop({ GAS_REGISTRY_HOP: v }, linux), /on, off or auto/, v);
  }
});

test("registry_hop_setting.mjs prints the value, and exits 2 for a bad one", { skip: process.platform === "win32" }, () => {
  const run = (env) => spawnSync(process.execPath, [SCRIPT], { encoding: "utf8", env: { PATH: process.env.PATH, ...env } });
  const on = run({ AXIS_CATALOG: INTERACTIVE });
  assert.equal(on.status, 0);
  assert.equal(on.stdout, "on\n");
  assert.match(on.stderr, /catalog_has_registry/);
  assert.equal(run({ AXIS_CATALOG: PRODUCTION }).stdout, "off\n");
  const bad = run({ GAS_REGISTRY_HOP: "yes" });
  assert.equal(bad.status, 2);
  assert.equal(bad.stdout, "");
});
