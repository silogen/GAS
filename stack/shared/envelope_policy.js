// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Envelope -> AXIS policy selection, with the H0 digest pin per policy.
//
// Each catalog envelope (ReadOnly | ExecuteLocal | WriteCapable) maps to its own
// AXIS policy file under platforms/halo/, each with a sibling .digest pin (same
// convention as require_policy_digest.sh: foo.yaml -> foo.digest). A lease with
// any egress claim selects the sibling *-gateway.yaml (loopback proxy). Empty
// egress keeps the block files. The connector selects the acting lease's
// envelope policy per call instead of one fixed process-wide policy, and
// verifies the selected file against its pin (H0) before use.
//
// Fail-closed: an unknown/missing envelope resolves to ReadOnly — the narrowest
// policy — so a lease with no classification can never get more than read power.
// This is the opposite of the inference router's fail-open: authority narrows on
// doubt, capability does not.

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { digestFile, productionAbortIfDigestMismatch } from "./policy_digest.js";
import { NETWORK_MODE } from "./network_mode.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DEFAULT_POLICY_DIR = resolve(HERE, "../platforms/halo");

export const ENVELOPE = {
  ReadOnly: "ReadOnly",
  ExecuteLocal: "ExecuteLocal",
  WriteCapable: "WriteCapable",
};

/** Narrowest envelope — the fail-closed default. */
export const DEFAULT_ENVELOPE = ENVELOPE.ReadOnly;

const POLICY_BASENAME = {
  [ENVELOPE.ReadOnly]: "axis-policy-readonly",
  [ENVELOPE.ExecuteLocal]: "axis-policy-execlocal",
  [ENVELOPE.WriteCapable]: "axis-policy-writecapable",
};

const KNOWN = new Set(Object.values(ENVELOPE));

function policyStem(envelope, networkMode) {
  const base = POLICY_BASENAME[normalizeEnvelope(envelope)];
  return networkMode === NETWORK_MODE.gatewayOnly ? `${base}-gateway` : base;
}

/** Resolve the directory holding the envelope policy files. AXIS_POLICY_DIR
 *  overrides (for non-Halo platforms and tests). */
export function policyDir(env = process.env) {
  const override = String(env.AXIS_POLICY_DIR || "").trim();
  return override ? resolve(override) : DEFAULT_POLICY_DIR;
}

/** Map any input to a known envelope, defaulting to ReadOnly (fail-closed). */
export function normalizeEnvelope(envelope) {
  return KNOWN.has(envelope) ? envelope : DEFAULT_ENVELOPE;
}

/** Absolute path to the AXIS policy yaml for an envelope (fail-closed). */
export function policyPathForEnvelope(envelope, env = process.env, networkMode = NETWORK_MODE.block) {
  return join(policyDir(env), `${policyStem(envelope, networkMode)}.yaml`);
}

/** Absolute path to the sibling .digest pin for an envelope. */
export function digestPathForEnvelope(envelope, env = process.env, networkMode = NETWORK_MODE.block) {
  return join(policyDir(env), `${policyStem(envelope, networkMode)}.digest`);
}

/** The agreed sha256 pin for an envelope, read from its .digest file, or null. */
export function expectedDigestForEnvelope(envelope, env = process.env, networkMode = NETWORK_MODE.block) {
  const pin = digestPathForEnvelope(envelope, env, networkMode);
  if (!existsSync(pin)) return null;
  const line = readFileSync(pin, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .find((l) => /^sha256:[0-9a-f]{64}$/.test(l));
  return line || null;
}

/** Policy path for an envelope if the file exists, else null (caller may fall
 *  back to the process default policy). Does not verify the digest — use
 *  verifyEnvelopePolicyDigest for the H0 gate. */
export function policyForEnvelope(envelope, env = process.env, networkMode = NETWORK_MODE.block) {
  const path = policyPathForEnvelope(envelope, env, networkMode);
  return existsSync(path) ? path : null;
}

/**
 * Fail-closed policy selection for an acting lease's envelope. Verifies the
 * envelope's policy against its pin (H0, required by default — a missing pin is
 * NOT a silent pass). On ANY failure it falls back to the NARROWEST policy
 * (ReadOnly), never to a broad caller default. Only if ReadOnly itself cannot be
 * verified does it return the caller's `defaultPolicy` as a last resort.
 * Returns { policy, policyDigest, envelope, verified, reason }.
 */
export function selectPolicyForEnvelope(envelope, env = process.env, { defaultPolicy = null, networkMode = NETWORK_MODE.block } = {}) {
  const mode = KNOWN.has(envelope) ? networkMode : NETWORK_MODE.block;
  const v = verifyEnvelopePolicyDigest(envelope, env, { required: true, networkMode: mode });
  if (v.ok && v.policyPath) {
    return { policy: v.policyPath, policyDigest: v.actual, envelope: normalizeEnvelope(envelope), verified: true, reason: "ok" };
  }
  // fail closed: ReadOnly + block (never keep gateway-only, never widen).
  const ro = verifyEnvelopePolicyDigest(DEFAULT_ENVELOPE, env, { required: true, networkMode: NETWORK_MODE.block });
  if (ro.ok && ro.policyPath) {
    return { policy: ro.policyPath, policyDigest: ro.actual, envelope: DEFAULT_ENVELOPE, verified: false, reason: v.reason };
  }
  // even ReadOnly is unverifiable — last resort is the caller default (which in a
  // correct deployment is already the narrowest policy).
  return { policy: defaultPolicy, policyDigest: null, envelope: DEFAULT_ENVELOPE, verified: false, reason: v.reason };
}

/**
 * The policy for the lease making a call. A lease without an envelope (the
 * root, so every call while turn classification is off) runs under ReadOnly
 * like an unknown one; no call falls back to a process-wide AXIS_POLICY.
 * `policy` is null when even ReadOnly fails its pin: refuse the call.
 */
export function selectPolicyForLease(lineage, env = process.env) {
  return selectPolicyForEnvelope(lineage?.envelope ?? null, env, {
    networkMode: lineage?.network_mode,
  });
}

/**
 * H0 for a per-envelope policy: hash the selected file and compare to its pin.
 * Returns { ok, envelope, policyPath, actual, expected, reason }.
 * reason ∈ ok | mismatch | skipped | unavailable (from productionAbortIfDigestMismatch).
 * required=true (default): a missing pin is a skipped abort, same as H0.
 */
export function verifyEnvelopePolicyDigest(envelope, env = process.env, { required = true, networkMode = NETWORK_MODE.block } = {}) {
  const canonical = normalizeEnvelope(envelope);
  const policyPath = policyPathForEnvelope(canonical, env, networkMode);
  const expected = expectedDigestForEnvelope(canonical, env, networkMode);
  if (!existsSync(policyPath)) {
    return {
      ok: false,
      envelope: canonical,
      policyPath,
      actual: null,
      expected,
      reason: "policy_missing",
    };
  }
  const actual = digestFile(policyPath);
  const r = productionAbortIfDigestMismatch({
    actualDigest: actual,
    expectedDigest: expected,
    required,
  });
  return {
    ok: !r.abort,
    envelope: canonical,
    policyPath,
    actual: r.actual,
    expected: r.expected,
    reason: r.reason,
  };
}
