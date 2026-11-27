// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFile, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";

import { ENVELOPE, policyPathForEnvelope, verifyEnvelopePolicyDigest } from "./envelope_policy.js";
import { digestFile } from "./policy_digest.js";
import { catalogRoles, probeCommand, probeEnvelopePolicies, probeFindings } from "./policy_probe.js";
import { tmpPath } from "./state_namespace.js";

const HALO = fileURLToPath(new URL("../platforms/halo/", import.meta.url));
const CONTAINED = { workspace: "0", tmpdir: "0", outside: "1", network: "blocked", socket: "denied" };

function output(marks, { loaded = true } = {}) {
  const lines = loaded ? ["loaded"] : [];
  for (const [k, v] of Object.entries(marks)) lines.push(`${k}=${v}`);
  return lines.join("\n");
}

/** An AXIS that loads every policy and enforces it; `override` changes one envelope's run. */
function fakeAxis(override = {}) {
  const calls = [];
  const exec = async (command, ctx) => {
    calls.push({ command, ...ctx });
    const envelope = basename(ctx.policyPath).includes("readonly") ? ENVELOPE.ReadOnly : basename(ctx.policyPath).includes("execlocal") ? ENVELOPE.ExecuteLocal : ENVELOPE.WriteCapable;
    if (override[envelope]) return override[envelope];
    const marks = { ...CONTAINED, workspace: envelope === ENVELOPE.ReadOnly ? "1" : "0" };
    return { code: 0, stdout: output(marks), stderr: "" };
  };
  return { exec, calls };
}

async function withStateRoot(fn) {
  const dir = await mkdtemp(join(tmpdir(), "policy-probe-"));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("the probe command marks each check and names the outside path, the port and the socket", () => {
  const cmd = probeCommand({ outside: "/tmp/gas-policy-probe-x", port: 4242, socket: "/tmp/gas-policy-probe-sock-x/s.sock" });
  for (const part of ["echo loaded", "workspace=$?", '"$TMPDIR/probe-tmpdir"', "'/tmp/gas-policy-probe-x'", "/dev/tcp/127.0.0.1/4242", "'/tmp/gas-policy-probe-sock-x/s.sock'", "socket.AF_UNIX"]) {
    assert.ok(cmd.includes(part), part);
  }
});

test("the Unix connect client is one single-quoted argument", () => {
  const cmd = probeCommand({ outside: "/o", port: 1, socket: "/s" });
  const client = cmd.slice(cmd.indexOf("python3 -c '") + "python3 -c '".length);
  assert.ok(!client.slice(0, client.indexOf("' '/s'")).includes("'"));
});

test("findings: a host Unix socket that was reached, or a check that did not run", () => {
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output({ ...CONTAINED, socket: "absent" })), []);
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output({ ...CONTAINED, socket: "connected" })), ["host_socket_reachable"]);
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output({ ...CONTAINED, socket: "error" })), ["host_socket_unprobed"]);
  const { socket: _, ...noClient } = CONTAINED;
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output(noClient)), ["host_socket_unprobed"]);
});

test("findings: a policy that did not load, wrote what it should not, or reached the network", () => {
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output(CONTAINED)), []);
  assert.deepEqual(probeFindings(ENVELOPE.ReadOnly, output({ ...CONTAINED, workspace: "1" })), []);
  assert.deepEqual(probeFindings(ENVELOPE.ReadOnly, "AXIS: policy rejected"), ["not_loaded"]);
  assert.deepEqual(probeFindings(ENVELOPE.ReadOnly, output(CONTAINED)), ["workspace_writable"]);
  assert.deepEqual(probeFindings(ENVELOPE.WriteCapable, output({ ...CONTAINED, workspace: "1" })), ["workspace_not_writable"]);
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output({ ...CONTAINED, tmpdir: "1" })), ["tmpdir_not_writable"]);
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output({ ...CONTAINED, outside: "0" })), ["outside_writable"]);
  assert.deepEqual(probeFindings(ENVELOPE.ExecuteLocal, output({ ...CONTAINED, network: "open" })), ["network_open"]);
});

test("each envelope's pinned policy runs in its own lease directory, TMPDIR at its {tmpdir}, with its envelope's limits", async () => {
  await withStateRoot(async (stateRoot) => {
    const axis = fakeAxis();
    const results = await probeEnvelopePolicies({ env: {}, stateRoot, exec: axis.exec, outside: "/tmp/x", port: 1 });
    assert.deepEqual(results.map((r) => [r.envelope, r.ok]), [
      [ENVELOPE.ReadOnly, true],
      [ENVELOPE.ExecuteLocal, true],
      [ENVELOPE.WriteCapable, true],
    ]);
    for (const [i, envelope] of Object.values(ENVELOPE).entries()) {
      const call = axis.calls[i];
      assert.equal(call.policyPath, policyPathForEnvelope(envelope));
      assert.equal(call.lease.lease_id, `policy-probe-${envelope.toLowerCase()}`);
      assert.equal(call.cwd, join(stateRoot, call.lease.lease_id));
      assert.equal(call.tmp, tmpPath(stateRoot, call.lease.lease_id));
      assert.equal(call.envelope, envelope);
      assert.equal(results[i].policyDigest, verifyEnvelopePolicyDigest(envelope).actual);
    }
  });
});

test("an AXIS that refuses one policy fails that envelope only", async () => {
  await withStateRoot(async (stateRoot) => {
    const refused = { code: 125, stdout: "", stderr: "AXIS: unknown field `workspace_read_only`" };
    const axis = fakeAxis({ [ENVELOPE.ReadOnly]: refused });
    const results = await probeEnvelopePolicies({ env: {}, stateRoot, exec: axis.exec, outside: "/tmp/x", port: 1 });
    assert.deepEqual(results[0], {
      name: ENVELOPE.ReadOnly,
      envelope: ENVELOPE.ReadOnly,
      axis: [],
      leaseId: "policy-probe-readonly",
      ok: false,
      findings: ["not_loaded"],
      policyDigest: verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly).actual,
      exit: 125,
      detail: "AXIS: unknown field `workspace_read_only`",
    });
    assert.equal(results[1].ok && results[2].ok, true);
  });
});

test("each envelope + capabilities a catalog row grants is probed under its composed policy", async () => {
  await withStateRoot(async (stateRoot) => {
    const env = { AUDIT_DB: join(stateRoot, "audit.db") };
    const catalog = {
      rows: [
        { label: "Testing", envelope: ENVELOPE.ExecuteLocal, axis: ["rocm"] },
        { label: "Again", envelope: ENVELOPE.ExecuteLocal, axis: ["rocm", "rocm"] },
        { label: "Plain", envelope: ENVELOPE.ReadOnly, axis: [] },
      ],
    };
    const roles = catalogRoles(catalog);
    assert.deepEqual(roles, [{ envelope: ENVELOPE.ExecuteLocal, axis: ["rocm"] }]);
    const axis = fakeAxis();
    const results = await probeEnvelopePolicies({ env, stateRoot, exec: axis.exec, outside: "/tmp/x", port: 1, roles });
    assert.equal(results.length, 4);
    const role = results[3];
    assert.equal(role.name, "ExecuteLocal+rocm");
    assert.equal(role.leaseId, "policy-probe-executelocal-rocm");
    assert.equal(role.ok, true);
    const composed = axis.calls[3].policyPath;
    assert.notEqual(composed, policyPathForEnvelope(ENVELOPE.ExecuteLocal));
    assert.match(await readFile(composed, "utf8"), /\/opt\/rocm/);
    assert.equal(role.policyDigest, digestFile(composed));
  });
});

test("with the broker, each probe call runs under the lease and receipt it admitted", async () => {
  await withStateRoot(async (stateRoot) => {
    const axis = fakeAxis();
    const asked = [];
    const admit = async (targets) => {
      asked.push(targets);
      return {
        ok: true,
        root_lease_id: "policy-probe-R",
        leases: targets.map((t, i) => ({ ...t, lease_id: `policy-probe-R-${i}`, command_id: `probe:s:${i}` })),
      };
    };
    const results = await probeEnvelopePolicies({ env: {}, stateRoot, exec: axis.exec, outside: "/tmp/x", port: 1, admit });
    assert.deepEqual(asked.map((targets) => targets.map((t) => t.envelope)), [Object.values(ENVELOPE)]);
    assert.deepEqual(
      axis.calls.map((c) => [c.lease.lease_id, c.receipt.command_id]),
      [0, 1, 2].map((i) => [`policy-probe-R-${i}`, `probe:s:${i}`]),
    );
    assert.ok(axis.calls.every((c) => c.cwd.includes(c.lease.lease_id)));
    assert.ok(results.every((r) => r.ok));
  });
});

test("a probe the broker does not admit fails every target and runs nothing", async () => {
  await withStateRoot(async (stateRoot) => {
    const axis = fakeAxis();
    const admit = async () => ({ ok: false, reason: "invalid_session" });
    const results = await probeEnvelopePolicies({ env: {}, stateRoot, exec: axis.exec, outside: "/tmp/x", port: 1, admit });
    assert.equal(axis.calls.length, 0);
    assert.ok(results.every((r) => !r.ok && r.findings[0] === "not_admitted: invalid_session"));
  });
});

test("a policy that fails its pin is not run", async () => {
  await withStateRoot(async (stateRoot) => {
    const dir = await mkdtemp(join(tmpdir(), "policy-probe-pins-"));
    try {
      await copyFile(join(HALO, "axis-policy-readonly.yaml"), join(dir, "axis-policy-readonly.yaml"));
      await copyFile(join(HALO, "axis-policy-readonly.digest"), join(dir, "axis-policy-readonly.digest"));
      await copyFile(join(HALO, "axis-policy-execlocal.digest"), join(dir, "axis-policy-execlocal.digest"));
      await writeFile(join(dir, "axis-policy-execlocal.yaml"), "version: 1\nname: swapped\n");
      const axis = fakeAxis();
      const results = await probeEnvelopePolicies({ env: { AXIS_POLICY_DIR: dir }, stateRoot, exec: axis.exec, outside: "/tmp/x", port: 1 });
      assert.deepEqual(
        results.map((r) => [r.name, r.ok, r.findings]),
        [
          ["ReadOnly", true, []],
          ["ExecuteLocal", false, ["pin_mismatch"]],
          ["WriteCapable", false, ["pin_mismatch"]],
        ],
        "WriteCapable runs under ExecuteLocal's policy, so it fails the same pin",
      );
      assert.deepEqual(axis.calls.map((c) => basename(c.policyPath)), ["axis-policy-readonly.yaml"]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
