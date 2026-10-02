// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Door check (t=0). Whole-job proof remains check_stream_json_gating.py.
// Production jobs abort on failed | skipped — omitting the field is skipped.

export const CHOKEPOINT = {
  verified: "verified",
  failed: "failed",
  skipped: "skipped",
};

const VALUES = new Set(Object.values(CHOKEPOINT));

export function gatingAttestedFromEnv(env = process.env) {
  const v = env.GATING_ATTESTED;
  if (v === "1" || v === "true") return true;
  if (v === "0" || v === "false") return false;
  return undefined;
}

/** verified | failed | skipped | undefined (omit — probes only). */
export function resolveChokepoint(env = process.env) {
  const raw = (env.ATTESTATION_CHOKEPOINT || "").trim();
  if (VALUES.has(raw)) return raw;
  const g = gatingAttestedFromEnv(env);
  if (g === true) return CHOKEPOINT.verified;
  if (g === false) return CHOKEPOINT.failed;
  return undefined;
}

/**
 * Production jobs must not start unless the door is verified.
 * Missing / empty chokepoint is skipped (the silent hole).
 */
export function productionAbortIfUnverified(env = process.env) {
  const chokepoint = resolveChokepoint(env) ?? CHOKEPOINT.skipped;
  if (chokepoint !== CHOKEPOINT.verified) {
    return { abort: true, chokepoint };
  }
  return { abort: false, chokepoint };
}

export function parseChokepointArg(arg) {
  if (arg === "true" || arg === "verified") return CHOKEPOINT.verified;
  if (arg === "false" || arg === "failed") return CHOKEPOINT.failed;
  if (arg === "skipped") return CHOKEPOINT.skipped;
  return null;
}
