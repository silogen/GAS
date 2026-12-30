// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Envelope -> AXIS policy selection, with the H0 digest pin per policy.
//
// Each catalog envelope (ReadOnly | ExecuteLocal | WriteCapable) maps to an
// AXIS policy file under platforms/halo/, each with a sibling .digest pin (same
// convention as require_policy_digest.sh: foo.yaml -> foo.digest), or, with an
// authority manifest configured, the digest the manifest names. WriteCapable
// is ExecuteLocal plus an approval and the effect grants its catalog row names
// (a push, a file, SQL, mail), all applied outside the sandbox, so it runs
// under ExecuteLocal's policy and nothing in the sandbox tells them apart.
// Every policy keeps the sandbox's network blocked: a lease's egress claim is carried out by
// the gateway's egress hop on the host (the parsed git push), never by opening
// the sandbox's network. The connector selects the acting lease's envelope
// policy per call instead of one fixed process-wide policy, and verifies the
// selected file against its pin (H0) before use.
//
// Fail-closed: an unknown/missing envelope resolves to ReadOnly — the narrowest
// policy — so a lease with no classification can never get more than read power.
// This is the opposite of the inference router's fail-open: authority narrows on
// doubt, capability does not.

import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, parse as parsePath, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { authorityDigest } from "./authority_manifest.js";
import { assertCatalogCapabilities, composePolicyText, loadCapabilities } from "./axis_capabilities.js";
import { gpuDeviceProblem } from "./gpu_devices.js";
import { normalizeAxis } from "./catalog.js";
import { digestFile, digestText, productionAbortIfDigestMismatch } from "./policy_digest.js";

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
  [ENVELOPE.WriteCapable]: "axis-policy-execlocal",
};

const KNOWN = new Set(Object.values(ENVELOPE));

function policyStem(envelope) {
  return POLICY_BASENAME[normalizeEnvelope(envelope)];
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
export function policyPathForEnvelope(envelope, env = process.env) {
  return join(policyDir(env), `${policyStem(envelope)}.yaml`);
}

/** Absolute path to the sibling .digest pin for an envelope. */
export function digestPathForEnvelope(envelope, env = process.env) {
  return join(policyDir(env), `${policyStem(envelope)}.digest`);
}

/** The agreed sha256 for an envelope: the authority manifest's when one is
 *  configured, else its .digest pin's; null when there is none. */
export function expectedDigestForEnvelope(envelope, env = process.env) {
  const signed = authorityDigest(`envelope/${normalizeEnvelope(envelope)}`, env);
  if (signed !== undefined) return signed;
  const pin = digestPathForEnvelope(envelope, env);
  if (!existsSync(pin)) return null;
  const line = readFileSync(pin, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .find((l) => /^sha256:[0-9a-f]{64}$/.test(l));
  return line || null;
}

/** Policy path for an envelope if the file exists, else null. Does not verify
 *  the digest — use verifyEnvelopePolicyDigest for the H0 gate. */
export function policyForEnvelope(envelope, env = process.env) {
  const path = policyPathForEnvelope(envelope, env);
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
export function selectPolicyForEnvelope(envelope, env = process.env, { defaultPolicy = null } = {}) {
  const v = verifyEnvelopePolicyDigest(envelope, env, { required: true });
  if (v.ok && v.policyPath) {
    return { policy: v.policyPath, policyDigest: v.actual, envelope: normalizeEnvelope(envelope), verified: true, reason: "ok" };
  }
  // fail closed: ReadOnly, never wider.
  const ro = verifyEnvelopePolicyDigest(DEFAULT_ENVELOPE, env, { required: true });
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
 * A lease granted AXIS capabilities (lineage.axis), or on a platform whose
 * capability file grants some to every lease (every_lease), runs under its
 * envelope's policy plus those (shared/axis_capabilities.js), written to
 * composedPolicyDir; when they cannot be applied (the capability file fails
 * its pin, a name is undefined) a lease granted its own gets ReadOnly without
 * them, and one granted none keeps its envelope's policy.
 * `policy` is null if even ReadOnly fails its pin, or a lease asks for GPU
 * passthrough in a session sandbox: refuse the call.
 * `write: false` gives the digest without writing the composed file (its
 * `policy` is then null).
 */
export function selectPolicyForLease(lineage, env = process.env, { write = true } = {}) {
  const sel = selectPolicyForEnvelope(lineage?.envelope ?? null, env);
  if (!sel.verified) return sel;
  const own = Array.isArray(lineage?.axis) ? lineage.axis : [];
  const caps = loadCapabilities(policyDir(env), env);
  const names = caps.ok ? [...own, ...caps.everyLease] : own;
  if (names.length === 0) return sel;
  if (caps.ok) {
    // SANDBOX_SOCKET routes tool calls through the helper, even with a host
    // harness. Do not send a GPU policy there, including for a carried lease.
    if (env.SANDBOX_SOCKET && names.some((name) => caps.defs.get(name)?.gpu_passthrough)) {
      return { policy: null, policyDigest: null, envelope: DEFAULT_ENVELOPE, verified: false, reason: "gpu_passthrough_requires_host_axis" };
    }
    try {
      const text = composePolicyText(readFileSync(sel.policy, "utf8"), names, caps.defs, {
        envelope: sel.envelope,
        capabilitiesDigest: caps.digest,
      });
      const policyDigest = digestText(text);
      const policy = write ? writeComposedPolicy(env, policyDigest, text) : null;
      return { ...sel, policy, policyDigest, axis: normalizeAxis(names) };
    } catch {
      // an undefined name: fall through to ReadOnly
    }
  }
  const ro = selectPolicyForEnvelope(DEFAULT_ENVELOPE, env);
  return { ...ro, verified: false, reason: caps.ok ? "capabilities_invalid" : caps.reason };
}

/** A catalog requiring GPU passthrough must not start on the session sandbox. */
export class GpuPassthroughBackendError extends Error {}

/** Check the capability file's pin, and the catalog's grants against the
 * configured execution backend and, for a GPU, this host's devices. */
export function assertCatalogCapabilitiesFromEnv(catalog, env = process.env, { gpuProblem = gpuDeviceProblem } = {}) {
  const caps = loadCapabilities(policyDir(env), env);
  if (!caps.ok) throw new Error(`axis-capabilities ${caps.reason}${caps.error ? `: ${caps.error}` : ""}`);
  if (env.SANDBOX_SOCKET) {
    // Check this even if another row has a capability error that dev mode
    // would otherwise log and tolerate.
    for (const row of catalog?.rows ?? []) {
      const gpu = normalizeAxis(row.axis).find((name) => caps.defs.get(name)?.gpu_passthrough);
      if (gpu) throw new GpuPassthroughBackendError(`catalog ${row.label}: ${gpu} requires host AXIS; calls use the session sandbox`);
    }
  }
  assertCatalogCapabilities(catalog, caps.defs);
  for (const row of catalog?.rows ?? []) {
    for (const name of normalizeAxis(row.axis)) {
      const def = caps.defs.get(name);
      const problem = def?.gpu_passthrough ? gpuProblem(def.devices) : null;
      if (problem) throw new Error(`catalog ${row.label}: ${name} cannot be granted on this host: ${problem}`);
    }
  }
}

/** Where composed lease policies live: beside the audit DB, outside the state
 *  root and so outside every lease's writable paths. */
export function composedPolicyDir(env = process.env) {
  const db = parsePath(resolve(env.AUDIT_DB || "./audit.db"));
  return join(db.dir, `${db.name}.policies`);
}

/** Content-addressed, so a lease's policy file is never rewritten in place. */
function writeComposedPolicy(env, policyDigest, text) {
  const dir = composedPolicyDir(env);
  const path = join(dir, `${policyDigest.slice("sha256:".length)}.yaml`);
  if (existsSync(path) && digestFile(path) === policyDigest) return path;
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  const tmp = `${path}.${process.pid}.${randomUUID()}`;
  writeFileSync(tmp, text, { mode: 0o644 });
  renameSync(tmp, path);
  return path;
}

/**
 * H0 for a per-envelope policy: hash the selected file and compare to its pin.
 * Returns { ok, envelope, policyPath, actual, expected, reason }.
 * reason ∈ ok | mismatch | skipped | unavailable (from productionAbortIfDigestMismatch).
 * required=true (default): a missing pin is a skipped abort, same as H0.
 */
export function verifyEnvelopePolicyDigest(envelope, env = process.env, { required = true } = {}) {
  const canonical = normalizeEnvelope(envelope);
  const policyPath = policyPathForEnvelope(canonical, env);
  const expected = expectedDigestForEnvelope(canonical, env);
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
