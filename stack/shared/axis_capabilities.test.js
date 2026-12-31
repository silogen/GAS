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
  everyLeaseNames,
  loadCapabilities,
  rowCapabilities,
} from "./axis_capabilities.js";
import { assertCatalog } from "./catalog.js";
import { assertCatalogCapabilitiesFromEnv, selectPolicyForLease } from "./envelope_policy.js";
import { digestFile } from "./policy_digest.js";

const HALO = fileURLToPath(new URL("../platforms/halo/", import.meta.url));
const DEFS = capabilityDefinitions({
  version: 1,
  capabilities: {
    rocm: { read_only: ["/opt/rocm"] },
    gpu: { devices: ["/dev/kfd", "/dev/dri"], read_only: ["/sys/class/kfd"], gpu_passthrough: true },
    dri: { devices: ["/dev/dri"] },
  },
});

function row(over) {
  return { role_id: 0, label: "Testing", description: "d", envelope: "ExecuteLocal", project: "local", approval: "allow", egress: [], ...over };
}

test("a capability may add only read-only paths, devices under /dev and with them GPU passthrough", () => {
  assert.deepEqual(DEFS.get("gpu"), { read_only: ["/sys/class/kfd"], devices: ["/dev/kfd", "/dev/dri"], gpu_passthrough: true });
  assert.deepEqual(DEFS.get("rocm"), { read_only: ["/opt/rocm"], devices: [], gpu_passthrough: false });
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
    [{ version: 1, capabilities: { x: { gpu_passthrough: true } } }, /grants nothing/],
    [{ version: 1, capabilities: { x: { read_only: ["/opt/rocm"], gpu_passthrough: true } } }, /gpu_passthrough needs devices/],
    [{ version: 1, capabilities: { x: { devices: ["/dev/kfd"], gpu_passthrough: false } } }, /gpu_passthrough may only be true/],
    [{ version: 1, capabilities: { x: { devices: ["/dev/kfd"], gpu_passthrough: "yes" } } }, /gpu_passthrough may only be true/],
    [{ version: 1, capabilities: { x: { devices: ["/dev/kfd"], amd: { gpu_passthrough: true } } } }, /amd is not allowed/],
    [{ version: 1, capabilities: { Bad_Name: { read_only: ["/opt"] } } }, /not a capability name/],
  ];
  for (const [doc, pattern] of bad) assert.throws(() => capabilityDefinitions(doc), pattern);
});

test("the platform's capability file loads against its pin; a changed or unpinned one does not", async () => {
  const halo = loadCapabilities(HALO);
  assert.equal(halo.ok, true, halo.reason);
  assert.deepEqual([...halo.defs.keys()].sort(), ["gpu", "rocm"]);
  assert.deepEqual(halo.defs.get("gpu"), {
    read_only: ["/sys/devices/virtual/kfd/kfd", "/sys/module/amdgpu"],
    devices: ["/dev/kfd", "/dev/dri/renderD128"],
    gpu_passthrough: true,
  });
  const dir = await mkdtemp(join(tmpdir(), "axis-caps-"));
  try {
    assert.deepEqual(loadCapabilities(dir), { ok: true, reason: "none", defs: new Map(), everyLease: [], digest: null });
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

test("the catalog refuses GPU passthrough when tool calls use the session sandbox", () => {
  const host = { AXIS_POLICY_DIR: HALO };
  const sandbox = { ...host, SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock", HARNESS_IN_VM: "0" };
  const gpu = { rows: [row({ axis: ["gpu", "rocm"] })] };
  const mixed = { rows: [row({ label: "Other", axis: ["unknown"] }), ...gpu.rows] };
  assert.doesNotThrow(() => assertCatalogCapabilitiesFromEnv(gpu, host, { gpuProblem: () => null }));
  assert.throws(() => assertCatalogCapabilitiesFromEnv(gpu, sandbox), /Testing: gpu.*requires host AXIS/);
  assert.throws(() => assertCatalogCapabilitiesFromEnv(mixed, sandbox), /Testing: gpu.*requires host AXIS/);
  assert.doesNotThrow(() => assertCatalogCapabilitiesFromEnv({ rows: [row({ axis: ["rocm"] })] }, sandbox));
});

test("the catalog refuses a GPU this host does not have, naming the row and why; other rows ask for none", () => {
  const env = { AXIS_POLICY_DIR: HALO };
  const asked = [];
  const gpuProblem = (devices) => {
    asked.push(devices);
    return "/dev/kfd is not there";
  };
  const gpu = { rows: [row({ axis: ["gpu", "rocm"] })] };
  assert.throws(() => assertCatalogCapabilitiesFromEnv(gpu, env, { gpuProblem }), /catalog Testing: gpu cannot be granted on this host: \/dev\/kfd is not there/);
  assert.deepEqual(asked, [["/dev/kfd", "/dev/dri/renderD128"]]);
  assert.doesNotThrow(() => assertCatalogCapabilitiesFromEnv({ rows: [row({ axis: ["rocm"] })] }, env, { gpuProblem }));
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
  assert.deepEqual(doc.amd, { gpu_passthrough: true });
  assert.equal(parseYaml(composePolicyText(base, ["rocm"], DEFS, { envelope: "ExecuteLocal" })).amd, undefined);
  assert.equal(parseYaml(composePolicyText(base, ["dri"], DEFS, { envelope: "ExecuteLocal" })).amd, undefined, "devices alone pass no GPU through");

  const ro = parseYaml(composePolicyText(await readFile(join(HALO, "axis-policy-readonly.yaml"), "utf8"), ["gpu"], DEFS, { envelope: "ReadOnly" }));
  assert.equal(ro.filesystem.read_write.includes("/dev/kfd"), false);
  assert.equal(ro.filesystem.read_only.includes("/sys/class/kfd"), true);
  assert.equal(ro.amd, undefined, "no GPU passthrough on ReadOnly");
  assert.throws(() => composePolicyText(base, ["logs"], DEFS, { envelope: "ExecuteLocal" }), /unknown AXIS capability logs/);
});

test("on Halo a lease granted gpu runs with the GPU's devices and passthrough, and a ReadOnly one without them", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-gpu-"));
  try {
    const env = { AXIS_POLICY_DIR: HALO, AUDIT_DB: join(dir, "audit.db") };
    const gpu = selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["gpu", "rocm"] }, env);
    assert.equal(gpu.verified, true, gpu.reason);
    assert.deepEqual(gpu.axis, ["gpu", "rocm"]);
    const doc = parseYaml(await readFile(gpu.policy, "utf8"));
    assert.deepEqual(doc.amd, { gpu_passthrough: true });
    for (const p of ["/dev/kfd", "/dev/dri/renderD128"]) assert.ok(doc.filesystem.read_write.includes(p), p);
    assert.equal(doc.filesystem.read_write.includes("/dev/dri"), false, "the render node, not the display node beside it");
    for (const p of ["/opt/rocm", "/sys/devices/virtual/kfd/kfd", "/sys/module/amdgpu"]) assert.ok(doc.filesystem.read_only.includes(p), p);

    const ro = selectPolicyForLease({ envelope: "ReadOnly", axis: ["gpu"] }, env);
    const roDoc = parseYaml(await readFile(ro.policy, "utf8"));
    assert.equal(roDoc.amd, undefined);
    assert.equal((roDoc.filesystem.read_write ?? []).includes("/dev/kfd"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the session sandbox cannot select a GPU policy even for an already granted lease", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "axis-gpu-sandbox-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = {
    AXIS_POLICY_DIR: HALO,
    AUDIT_DB: join(dir, "audit.db"),
    SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock",
  };
  const lease = { envelope: "ExecuteLocal", axis: ["gpu", "rocm"] };
  for (const write of [true, false]) {
    const gpu = selectPolicyForLease(lease, env, { write });
    assert.equal(gpu.verified, false);
    assert.equal(gpu.reason, "gpu_passthrough_requires_host_axis");
    assert.equal(gpu.policy, null);
    assert.equal(gpu.policyDigest, null);
  }
  const rocm = selectPolicyForLease({ ...lease, axis: ["rocm"] }, env);
  assert.equal(rocm.verified, true, rocm.reason);
  assert.deepEqual(rocm.axis, ["rocm"]);
});

test("every_lease names defined capabilities that grant no devices", () => {
  assert.deepEqual(everyLeaseNames({}, DEFS), []);
  assert.deepEqual(everyLeaseNames({ every_lease: ["rocm", "rocm"] }, DEFS), ["rocm"]);
  assert.throws(() => everyLeaseNames({ every_lease: ["skills"] }, DEFS), /skills is not defined/);
  assert.throws(() => everyLeaseNames({ every_lease: ["gpu"] }, DEFS), /grants devices/);
  assert.throws(() => everyLeaseNames({ every_lease: "rocm" }, DEFS), /axis must be an array/);
});

// A policy folder like the platform's, with the capability file `caps`.
async function policyFolder(caps) {
  const dir = await mkdtemp(join(tmpdir(), "axis-every-"));
  for (const stem of ["axis-policy-readonly", "axis-policy-execlocal"]) {
    await copyFile(join(HALO, `${stem}.yaml`), join(dir, `${stem}.yaml`));
    await copyFile(join(HALO, `${stem}.digest`), join(dir, `${stem}.digest`));
  }
  if (caps !== null) {
    await writeFile(join(dir, "axis-capabilities.yaml"), caps);
    await writeFile(join(dir, "axis-capabilities.digest"), `${digestFile(join(dir, "axis-capabilities.yaml"))}\n`);
  }
  return dir;
}

test("every_lease: a lease granted nothing gets the platform's every-lease paths; without it, its envelope's policy as before", async () => {
  const skills = "version: 1\ncapabilities:\n  skills:\n    read_only: [/opt/gas/skills]\n  rocm:\n    read_only: [/opt/rocm]\nevery_lease: [skills]\n";
  const withEvery = await policyFolder(skills);
  const without = await policyFolder(skills.replace("every_lease: [skills]\n", ""));
  try {
    const env = (dir) => ({ AXIS_POLICY_DIR: dir, AUDIT_DB: join(dir, "audit.db") });
    const plain = selectPolicyForLease({ envelope: "ReadOnly" }, env(without));
    assert.equal(plain.policy, join(without, "axis-policy-readonly.yaml"), "no every_lease: the envelope's own file");
    assert.equal(plain.axis, undefined);

    const every = selectPolicyForLease({ envelope: "ReadOnly" }, env(withEvery));
    assert.equal(every.verified, true);
    assert.deepEqual(every.axis, ["skills"]);
    const doc = parseYaml(await readFile(every.policy, "utf8"));
    assert.ok(doc.filesystem.read_only.includes("/opt/gas/skills"));
    assert.ok(!(doc.filesystem.read_write ?? []).includes("/opt/gas/skills"));

    const both = selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["rocm", "skills"] }, env(withEvery));
    assert.deepEqual(both.axis, ["rocm", "skills"], "a row's own and the platform's, once each");
    const again = selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["rocm"] }, env(withEvery));
    assert.equal(again.policyDigest, both.policyDigest, "the same names give the same policy");

    // A capability file that fails its pin: a lease granted nothing keeps its envelope's policy.
    await writeFile(join(withEvery, "axis-capabilities.yaml"), `${skills}# changed\n`);
    const unpinned = selectPolicyForLease({ envelope: "ReadOnly" }, env(withEvery));
    assert.equal(unpinned.policy, join(withEvery, "axis-policy-readonly.yaml"));
  } finally {
    await rm(withEvery, { recursive: true, force: true });
    await rm(without, { recursive: true, force: true });
  }
});
