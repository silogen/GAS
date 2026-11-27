// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm, copyFile, readdir, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { digestFile } from "../../../shared/policy_digest.js";
import {
  ENVELOPE,
  DEFAULT_ENVELOPE,
  composedPolicyDir,
  normalizeEnvelope,
  policyForEnvelope,
  policyPathForEnvelope,
  selectPolicyForLease,
  verifyEnvelopePolicyDigest,
} from "../../../shared/envelope_policy.js";
import { parse as parseYaml } from "yaml";

const HALO = fileURLToPath(new URL("../../../platforms/halo/", import.meta.url));

test("normalizeEnvelope fails closed to ReadOnly on unknown/missing", () => {
  assert.equal(normalizeEnvelope("ReadOnly"), ENVELOPE.ReadOnly);
  assert.equal(normalizeEnvelope("ExecuteLocal"), ENVELOPE.ExecuteLocal);
  assert.equal(normalizeEnvelope("WriteCapable"), ENVELOPE.WriteCapable);
  assert.equal(normalizeEnvelope("bogus"), DEFAULT_ENVELOPE);
  assert.equal(normalizeEnvelope(undefined), DEFAULT_ENVELOPE);
  assert.equal(normalizeEnvelope(null), ENVELOPE.ReadOnly);
});

test("each real envelope resolves to a policy file that matches its pin; WriteCapable to ExecuteLocal's", () => {
  for (const env of [ENVELOPE.ReadOnly, ENVELOPE.ExecuteLocal, ENVELOPE.WriteCapable]) {
    assert.ok(policyForEnvelope(env), `${env} policy file should exist`);
    const v = verifyEnvelopePolicyDigest(env);
    assert.equal(v.ok, true, `${env} digest should match its pin (${v.reason})`);
    assert.equal(v.envelope, env);
  }
  assert.notEqual(policyForEnvelope(ENVELOPE.ReadOnly), policyForEnvelope(ENVELOPE.ExecuteLocal));
  assert.equal(policyForEnvelope(ENVELOPE.WriteCapable), policyForEnvelope(ENVELOPE.ExecuteLocal));
  assert.equal(
    selectPolicyForLease({ envelope: ENVELOPE.WriteCapable }).policyDigest,
    selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal }).policyDigest,
    "nothing in the sandbox tells a WriteCapable lease from an ExecuteLocal one",
  );
});

test("every Halo policy uses only the placeholders AXIS expands", async () => {
  const files = (await readdir(HALO)).filter((f) => /^axis-policy-.*\.ya?ml$/.test(f));
  assert.ok(files.length >= 3);
  for (const f of files) {
    const body = (await readFile(join(HALO, f), "utf8")).replace(/#.*$/gm, "");
    for (const [placeholder] of body.matchAll(/\{[^}\s]*\}/g)) {
      assert.ok(["{workspace}", "{tmpdir}"].includes(placeholder), `${f} uses ${placeholder}`);
    }
  }
});

test("an unknown envelope selects the ReadOnly policy (fail-closed)", () => {
  assert.equal(
    policyPathForEnvelope("nonsense"),
    policyPathForEnvelope(ENVELOPE.ReadOnly),
  );
});

test("a tampered policy file fails the digest gate (H0 per policy)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "env-pol-"));
  try {
    // Copy the real ReadOnly policy + its pin, then tamper the yaml so its hash
    // no longer matches the committed pin.
    await copyFile(
      join(HALO, "axis-policy-readonly.digest"),
      join(dir, "axis-policy-readonly.digest"),
    );
    await writeFile(
      join(dir, "axis-policy-readonly.yaml"),
      "version: 1\nname: tampered\n",
    );
    const env = { AXIS_POLICY_DIR: dir };
    const v = verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env);
    assert.equal(v.ok, false);
    assert.equal(v.reason, "mismatch");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// Not a sandbox policy: the outer wrap of a host harness (HARNESS_IN_VM=0).
const HOST_WRAP = "axis-policy-agent-host.yaml";

test("no Halo policy opens the sandbox's network", async () => {
  const files = (await readdir(HALO)).filter((f) => /^axis-policy-.*\.ya?ml$/.test(f) && f !== HOST_WRAP);
  assert.ok(files.length >= 3);
  for (const f of files) {
    const doc = parseYaml(await readFile(join(HALO, f), "utf8"));
    assert.equal(doc?.network?.mode, "block", `${f} network.mode`);
  }
});

test("the host harness wrap reaches the gateway on loopback and nothing else", async () => {
  const doc = parseYaml(await readFile(join(HALO, HOST_WRAP), "utf8"));
  assert.equal(doc?.network?.mode, "proxy");
  const endpoints = (doc.network.policies ?? []).flatMap((p) => p.endpoints ?? []);
  assert.deepEqual(endpoints, [{ host: "127.0.0.1", port: 13400 }]);
});

test("a lease with an egress claim runs under its envelope's policy, network blocked", () => {
  const egress = [{ audience: "github", scopes: ["repo.push"] }];
  const sel = selectPolicyForLease({ envelope: ENVELOPE.WriteCapable, egress });
  assert.equal(sel.policy, policyPathForEnvelope(ENVELOPE.WriteCapable));
  assert.equal(sel.verified, true);
  const fail = selectPolicyForLease({ envelope: "nonsense", egress });
  assert.equal(fail.envelope, DEFAULT_ENVELOPE);
  assert.equal(fail.policy, policyPathForEnvelope(ENVELOPE.ReadOnly));
  assert.equal(fail.verified, true);
});

test("a lease without an envelope runs under ReadOnly, never AXIS_POLICY", () => {
  const env = { AXIS_POLICY: join(HALO, "axis-policy-native.yaml") };
  for (const lineage of [{ envelope: null }, {}, null]) {
    const sel = selectPolicyForLease(lineage, env);
    assert.equal(sel.policy, policyPathForEnvelope(ENVELOPE.ReadOnly, env));
    assert.equal(sel.envelope, ENVELOPE.ReadOnly);
    assert.equal(sel.verified, true);
    assert.equal(sel.policyDigest, verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env).actual);
  }
});

test("a lease whose policy fails its pin gets ReadOnly; with ReadOnly failing too it gets none", async () => {
  const dir = await mkdtemp(join(tmpdir(), "env-pol-lease-"));
  try {
    for (const f of ["axis-policy-readonly.yaml", "axis-policy-readonly.digest", "axis-policy-execlocal.digest"]) {
      await copyFile(join(HALO, f), join(dir, f));
    }
    await writeFile(join(dir, "axis-policy-execlocal.yaml"), "version: 1\nname: tampered\n");
    const env = { AXIS_POLICY_DIR: dir, AXIS_POLICY: join(HALO, "axis-policy-native.yaml") };
    const narrowed = selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal }, env);
    assert.equal(narrowed.policy, join(dir, "axis-policy-readonly.yaml"));
    assert.equal(narrowed.envelope, ENVELOPE.ReadOnly);
    assert.equal(narrowed.verified, false);

    await writeFile(join(dir, "axis-policy-readonly.yaml"), "version: 1\nname: tampered\n");
    for (const lineage of [{ envelope: ENVELOPE.ExecuteLocal }, { envelope: null }]) {
      const none = selectPolicyForLease(lineage, env);
      assert.equal(none.policy, null);
      assert.equal(none.policyDigest, null);
      assert.equal(none.verified, false);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a lease with AXIS capabilities runs under its envelope policy plus them, content-addressed", async () => {
  const dir = await mkdtemp(join(tmpdir(), "env-pol-caps-"));
  try {
    const env = { AUDIT_DB: join(dir, "audit.db") };
    const sel = selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: ["rocm"] }, env);
    assert.equal(sel.verified, true);
    assert.equal(sel.envelope, ENVELOPE.ExecuteLocal);
    assert.deepEqual(sel.axis, ["rocm"]);
    assert.equal(dirname(sel.policy), composedPolicyDir(env));
    assert.equal(sel.policyDigest, digestFile(sel.policy));
    assert.notEqual(sel.policyDigest, verifyEnvelopePolicyDigest(ENVELOPE.ExecuteLocal).actual);
    assert.match(await readFile(sel.policy, "utf8"), /- \/opt\/rocm/);
    assert.equal(selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: ["rocm", "rocm"] }, env).policy, sel.policy);
    assert.equal(selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: [] }, env).policy, policyPathForEnvelope(ENVELOPE.ExecuteLocal));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("capabilities that cannot be applied give the lease ReadOnly without them", async () => {
  const dir = await mkdtemp(join(tmpdir(), "env-pol-caps-bad-"));
  try {
    for (const f of ["readonly", "execlocal"]) {
      await copyFile(join(HALO, `axis-policy-${f}.yaml`), join(dir, `axis-policy-${f}.yaml`));
      await copyFile(join(HALO, `axis-policy-${f}.digest`), join(dir, `axis-policy-${f}.digest`));
    }
    await copyFile(join(HALO, "axis-capabilities.digest"), join(dir, "axis-capabilities.digest"));
    await writeFile(join(dir, "axis-capabilities.yaml"), `${await readFile(join(HALO, "axis-capabilities.yaml"), "utf8")}# edited\n`);
    const env = { AXIS_POLICY_DIR: dir, AUDIT_DB: join(dir, "audit.db") };
    const changed = selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: ["rocm"] }, env);
    assert.equal(changed.envelope, ENVELOPE.ReadOnly);
    assert.equal(changed.policy, join(dir, "axis-policy-readonly.yaml"));
    assert.equal(changed.verified, false);
    assert.equal(changed.reason, "capabilities_mismatch");
    const unknown = selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: ["logs"] }, { AUDIT_DB: env.AUDIT_DB });
    assert.equal(unknown.envelope, ENVELOPE.ReadOnly);
    assert.equal(unknown.reason, "capabilities_invalid");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a missing pin is a skipped abort when required (default)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "env-pol-nopin-"));
  try {
    await writeFile(join(dir, "axis-policy-readonly.yaml"), "version: 1\n");
    const v = verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, { AXIS_POLICY_DIR: dir });
    assert.equal(v.ok, false);
    assert.equal(v.reason, "skipped");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
