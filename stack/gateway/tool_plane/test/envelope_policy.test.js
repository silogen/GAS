// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm, copyFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ENVELOPE,
  DEFAULT_ENVELOPE,
  normalizeEnvelope,
  policyForEnvelope,
  policyPathForEnvelope,
  selectPolicyForEnvelope,
  verifyEnvelopePolicyDigest,
} from "../../../shared/envelope_policy.js";
import { NETWORK_MODE } from "../../../shared/network_mode.js";

const HALO = fileURLToPath(new URL("../../../platforms/halo/", import.meta.url));

test("normalizeEnvelope fails closed to ReadOnly on unknown/missing", () => {
  assert.equal(normalizeEnvelope("ReadOnly"), ENVELOPE.ReadOnly);
  assert.equal(normalizeEnvelope("ExecuteLocal"), ENVELOPE.ExecuteLocal);
  assert.equal(normalizeEnvelope("WriteCapable"), ENVELOPE.WriteCapable);
  assert.equal(normalizeEnvelope("bogus"), DEFAULT_ENVELOPE);
  assert.equal(normalizeEnvelope(undefined), DEFAULT_ENVELOPE);
  assert.equal(normalizeEnvelope(null), ENVELOPE.ReadOnly);
});

test("each real envelope resolves to a distinct policy file that matches its pin", () => {
  const paths = new Set();
  for (const env of [ENVELOPE.ReadOnly, ENVELOPE.ExecuteLocal, ENVELOPE.WriteCapable]) {
    const p = policyForEnvelope(env);
    assert.ok(p, `${env} policy file should exist`);
    paths.add(p);
    const v = verifyEnvelopePolicyDigest(env);
    assert.equal(v.ok, true, `${env} digest should match its pin (${v.reason})`);
    assert.equal(v.envelope, env);
  }
  assert.equal(paths.size, 3, "the three envelopes map to three distinct files");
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

test("gateway-only selects pinned *-gateway.yaml for each envelope", () => {
  const paths = new Set();
  for (const env of [ENVELOPE.ReadOnly, ENVELOPE.ExecuteLocal, ENVELOPE.WriteCapable]) {
    const p = policyForEnvelope(env, {}, NETWORK_MODE.gatewayOnly);
    assert.ok(p, `${env} gateway policy should exist`);
    assert.match(p.replaceAll("\\", "/"), /-gateway\.yaml$/);
    paths.add(p);
    const v = verifyEnvelopePolicyDigest(env, {}, { networkMode: NETWORK_MODE.gatewayOnly });
    assert.equal(v.ok, true, `${env} gateway digest (${v.reason})`);
    const block = policyPathForEnvelope(env);
    assert.notEqual(p, block);
  }
  assert.equal(paths.size, 3);
  const fail = selectPolicyForEnvelope("nonsense", {}, { networkMode: NETWORK_MODE.gatewayOnly });
  assert.equal(fail.envelope, DEFAULT_ENVELOPE);
  assert.match(fail.policy.replaceAll("\\", "/"), /axis-policy-readonly\.yaml$/);
  assert.equal(fail.policy.includes("-gateway.yaml"), false);
  assert.equal(fail.verified, true);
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
