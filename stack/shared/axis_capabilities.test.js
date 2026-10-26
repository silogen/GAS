// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

import {
  assertCatalogCapabilities,
  capabilityDefinitions,
  composePolicyText,
  loadCapabilities,
  rowCapabilities,
} from "./axis_capabilities.js";
import { assertCatalog } from "./catalog.js";

const HALO = fileURLToPath(new URL("../platforms/halo/", import.meta.url));
const DEFS = capabilityDefinitions({
  version: 1,
  capabilities: {
    rocm: { read_only: ["/opt/rocm"] },
    gpu: { devices: ["/dev/kfd", "/dev/dri"], read_only: ["/sys/class/kfd"] },
  },
});

function row(over) {
  return { role_id: 0, label: "Testing", description: "d", envelope: "ExecuteLocal", authority_boundary: true, approval: "allow", egress: [], ...over };
}

test("a capability may add only read-only paths and devices under /dev", () => {
  assert.deepEqual(DEFS.get("gpu"), { read_only: ["/sys/class/kfd"], devices: ["/dev/kfd", "/dev/dri"] });
  const bad = [
    [{ version: 2, capabilities: {} }, /version 1/],
    [{ version: 1, capabilities: { x: { deny: ["/srv"] } } }, /deny is not allowed/],
    [{ version: 1, capabilities: { x: { read_write: ["/srv"] } } }, /read_write is not allowed/],
    [{ version: 1, capabilities: { x: { limits: { max_processes: 4 } } } }, /limits is not allowed/],
    [{ version: 1, capabilities: { x: { read_only: ["srv"] } } }, /plain absolute/],
    [{ version: 1, capabilities: { x: { read_only: ["{workspace}/x"] } } }, /plain absolute/],
    [{ version: 1, capabilities: { x: { read_only: ["~/data"] } } }, /plain absolute/],
    [{ version: 1, capabilities: { x: { read_only: ["/opt/../home"] } } }, /plain absolute/],
    [{ version: 1, capabilities: { x: { devices: ["/opt/rocm"] } } }, /under \/dev\//],
    [{ version: 1, capabilities: { x: {} } }, /grants nothing/],
    [{ version: 1, capabilities: { Bad_Name: { read_only: ["/opt"] } } }, /not a capability name/],
  ];
  for (const [doc, pattern] of bad) assert.throws(() => capabilityDefinitions(doc), pattern);
});

test("the platform's capability file loads against its pin; a changed or unpinned one does not", async () => {
  const halo = loadCapabilities(HALO);
  assert.equal(halo.ok, true, halo.reason);
  assert.deepEqual([...halo.defs.keys()].sort(), ["gpu", "rocm"]);
  const dir = await mkdtemp(join(tmpdir(), "axis-caps-"));
  try {
    assert.deepEqual(loadCapabilities(dir), { ok: true, reason: "none", defs: new Map(), digest: null });
    await writeFile(join(dir, "axis-capabilities.yaml"), `${await readFile(join(HALO, "axis-capabilities.yaml"), "utf8")}  extra:\n    read_only: [/srv]\n`);
    assert.equal(loadCapabilities(dir).reason, "capabilities_skipped");
    await copyFile(join(HALO, "axis-capabilities.digest"), join(dir, "axis-capabilities.digest"));
    assert.equal(loadCapabilities(dir).reason, "capabilities_mismatch");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a catalog row names only defined capabilities, and none with devices on ReadOnly", () => {
  assert.doesNotThrow(() => assertCatalogCapabilities({ rows: [row({ axis: ["gpu", "rocm"] })] }, DEFS));
  assert.doesNotThrow(() => assertCatalogCapabilities({ rows: [row({ envelope: "ReadOnly", axis: ["rocm"] })] }, DEFS));
  assert.throws(() => assertCatalogCapabilities({ rows: [row({ axis: ["logs"] })] }, DEFS), /unknown AXIS capability logs/);
  assert.throws(
    () => assertCatalogCapabilities({ rows: [row({ envelope: "ReadOnly", axis: ["gpu"] })] }, DEFS),
    /grants devices, which a ReadOnly row cannot have/,
  );
});

test("the catalog's axis is a list of capability names, sorted and unique", () => {
  const catalog = assertCatalog({ rows: [row({ axis: ["rocm", "gpu", "rocm"] }), row({ role_id: 1, label: "Other" })] });
  assert.deepEqual(catalog.rows.map((r) => r.axis), [["gpu", "rocm"], []]);
  assert.throws(() => assertCatalog({ rows: [row({ axis: "gpu" })] }), /catalog Testing: axis must be an array/);
  assert.throws(() => assertCatalog({ rows: [row({ axis: ["/dev/kfd"] })] }), /not a capability name/);
});

test("a row grants its capabilities only to a lease at the row's own envelope", () => {
  const catalog = { rows: [row({ axis: ["rocm", "gpu"] })] };
  assert.deepEqual(rowCapabilities(catalog, "Testing", "ExecuteLocal"), ["gpu", "rocm"]);
  assert.deepEqual(rowCapabilities(catalog, "Testing", "ReadOnly"), []);
  assert.deepEqual(rowCapabilities(catalog, "Nope", "ExecuteLocal"), []);
  assert.deepEqual(rowCapabilities(null, "Testing", "ExecuteLocal"), []);
});

test("composition adds the capabilities' paths to the envelope policy and nothing else", async () => {
  const base = await readFile(join(HALO, "axis-policy-execlocal.yaml"), "utf8");
  const text = composePolicyText(base, ["rocm", "gpu"], DEFS, { envelope: "ExecuteLocal", capabilitiesDigest: "sha256:abc" });
  assert.equal(text, composePolicyText(base, ["gpu", "rocm", "gpu"], DEFS, { envelope: "ExecuteLocal", capabilitiesDigest: "sha256:abc" }));
  assert.match(text, /^# ExecuteLocal policy with AXIS capabilities gpu, rocm \(axis-capabilities sha256:abc\)\.\n/);
  const doc = parseYaml(text);
  const was = parseYaml(base);
  assert.deepEqual(doc.filesystem.read_only, [...was.filesystem.read_only, "/sys/class/kfd", "/opt/rocm"]);
  assert.deepEqual(doc.filesystem.read_write, [...was.filesystem.read_write, "/dev/kfd", "/dev/dri"]);
  assert.deepEqual(doc.filesystem.deny, was.filesystem.deny);
  assert.deepEqual(doc.network, was.network);
  assert.deepEqual(doc.process, was.process);

  const ro = parseYaml(composePolicyText(await readFile(join(HALO, "axis-policy-readonly.yaml"), "utf8"), ["gpu"], DEFS, { envelope: "ReadOnly" }));
  assert.equal(ro.filesystem.read_write.includes("/dev/kfd"), false);
  assert.equal(ro.filesystem.read_only.includes("/sys/class/kfd"), true);
  assert.throws(() => composePolicyText(base, ["logs"], DEFS, { envelope: "ExecuteLocal" }), /unknown AXIS capability logs/);
});
