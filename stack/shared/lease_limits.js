// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Resource limits per lease. The platform's pinned lease-limits.yaml, beside
// the envelope policies, names one set per envelope; each lease gets its own
// cgroup with its envelope's set (gateway/tool_plane/lease_cgroups.js). A
// catalog row's `limits` may only lower them, never raise them (catalog.js
// normalizeRowLimits, lease_cgroups.js leaseLimitsFor). WriteCapable runs in the sandbox as
// ExecuteLocal does (shared/envelope_policy.js), so it takes ExecuteLocal's
// set and the file cannot give it one of its own.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";

import { authorityDigest } from "./authority_manifest.js";
import { digestFile, pinnedDigest, productionAbortIfDigestMismatch } from "./policy_digest.js";

const ENVELOPES = new Set(["ReadOnly", "ExecuteLocal"]);
const KEYS = ["cpus", "memory_mb", "tasks"];

export function leaseLimitsPath(dir) {
  return join(dir, "lease-limits.yaml");
}

/** Validate a parsed lease-limits.yaml; envelope -> { tasks, memory_mb, cpus }. Throws. */
export function leaseLimitDefinitions(doc) {
  if (doc?.version !== 1 || !doc.envelopes || typeof doc.envelopes !== "object" || Array.isArray(doc.envelopes)) {
    throw new Error("lease-limits: version 1 and an envelopes map are required");
  }
  const limits = new Map();
  for (const [envelope, set] of Object.entries(doc.envelopes)) {
    if (envelope === "WriteCapable") throw new Error("lease-limits: WriteCapable takes ExecuteLocal's limits; remove its entry");
    if (!ENVELOPES.has(envelope)) throw new Error(`lease-limits: unknown envelope ${envelope}`);
    if (!set || typeof set !== "object" || Object.keys(set).sort().join() !== KEYS.join()) {
      throw new Error(`lease-limits ${envelope}: needs exactly tasks, memory_mb and cpus`);
    }
    if (!Number.isInteger(set.tasks) || set.tasks < 1) throw new Error(`lease-limits ${envelope}: tasks must be a positive integer`);
    if (!Number.isInteger(set.memory_mb) || set.memory_mb < 1) throw new Error(`lease-limits ${envelope}: memory_mb must be a positive integer`);
    if (typeof set.cpus !== "number" || !(set.cpus > 0)) throw new Error(`lease-limits ${envelope}: cpus must be positive`);
    limits.set(envelope, { tasks: set.tasks, memory_mb: set.memory_mb, cpus: set.cpus });
  }
  const missing = [...ENVELOPES].filter((e) => !limits.has(e));
  if (missing.length > 0) throw new Error(`lease-limits: no limits for ${missing.join(", ")}`);
  limits.set("WriteCapable", limits.get("ExecuteLocal"));
  return limits;
}

/**
 * The limits in `dir`, checked against the authority manifest when one is
 * configured, else their pin (the sibling lease-limits.digest, required).
 * { ok, reason, limits, digest }; a missing file is ok with none, so a
 * platform without one limits nothing.
 */
export function loadLeaseLimits(dir, env = process.env) {
  const path = leaseLimitsPath(dir);
  if (!existsSync(path)) return { ok: true, reason: "none", limits: new Map(), digest: null };
  const actual = digestFile(path);
  const signed = authorityDigest("lease-limits", env);
  const pin = productionAbortIfDigestMismatch({
    actualDigest: actual,
    expectedDigest: signed !== undefined ? signed : pinnedDigest(path.replace(/\.yaml$/, ".digest")),
    required: true,
  });
  if (pin.abort) return { ok: false, reason: `lease_limits_${pin.reason}`, limits: new Map(), digest: actual };
  try {
    return { ok: true, reason: "ok", limits: leaseLimitDefinitions(parseYaml(readFileSync(path, "utf8"))), digest: actual };
  } catch (e) {
    return { ok: false, reason: "lease_limits_invalid", error: e.message, limits: new Map(), digest: actual };
  }
}

/** Whether leases must run under limits here: the platform defines some and
 *  GAS_LEASE_LIMITS is not off (production refuses off, shared/gas_profile.js).
 *  A limits file that fails its pin counts as defining some. */
export function leaseLimitsRequired(loaded, env = process.env) {
  if (String(env.GAS_LEASE_LIMITS || "").trim() === "off") return false;
  return !loaded.ok || loaded.limits.size > 0;
}
