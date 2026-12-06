#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The start-up gate of run_unified.sh without bash: every envelope policy and
// the catalog must match their committed pins, or, with GAS_AUTHORITY_MANIFEST
// set, the signed manifest (verify_authority_manifest.mjs), or the gateway
// does not start. Same checks as require_envelope_policy_digests and
// require_catalog_digest.
//
// Usage: node scripts/start_gate.mjs   (exit 0 pass, 1 refuse)
// Env:   AXIS_POLICY_DIR, AXIS_CATALOG, AXIS_CATALOG_DIGEST, GAS_PROFILE,
//        GAS_AUTHORITY_MANIFEST, GAS_AUTHORITY_ANCHORS

import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { digestFile, digestsMatch } from "../shared/policy_digest.js";
import { gasProfile } from "../shared/profile_env.js";
import { verifyAuthorityEnv } from "./verify_authority_manifest.mjs";

// WriteCapable runs under execlocal's (shared/envelope_policy.js).
const ENVELOPES = ["readonly", "execlocal"];
const LEASE_PINS = ["axis-capabilities", "lease-limits"];

function readPin(path) {
  const line = readFileSync(path, "utf8")
    .split(/\r?\n/)
    .find((l) => /^sha256:[0-9a-f]{64}/.test(l));
  return line ? line.slice(0, 71) : "";
}

export function startGate(env = process.env, stack = resolve(dirname(fileURLToPath(import.meta.url)), "..")) {
  let profile;
  try {
    profile = gasProfile(env);
  } catch (e) {
    return { ok: false, problems: [e.message], passed: [] };
  }
  const production = profile === "production";
  if (String(env.GAS_AUTHORITY_MANIFEST || "").trim()) return { ...verifyAuthorityEnv(env), profile };
  const problems = [];
  const ok = [];
  const dir = env.AXIS_POLICY_DIR || join(stack, "platforms", "halo");
  for (const p of ENVELOPES) {
    const yaml = join(dir, `axis-policy-${p}.yaml`);
    const pin = join(dir, `axis-policy-${p}.digest`);
    if (!existsSync(yaml) || !existsSync(pin)) {
      problems.push(`envelope policy or pin missing for '${p}' (${yaml})`);
      continue;
    }
    const expected = readPin(pin);
    if (!expected || !digestsMatch(digestFile(yaml), expected)) {
      problems.push(`envelope '${p}' digest mismatch`);
      continue;
    }
    ok.push(`envelope=${p} ${expected}`);
  }
  for (const p of LEASE_PINS) {
    const yaml = join(dir, `${p}.yaml`);
    if (!existsSync(yaml)) continue;
    const pin = join(dir, `${p}.digest`);
    const expected = existsSync(pin) ? readPin(pin) : "";
    if (!expected || !digestsMatch(digestFile(yaml), expected)) {
      problems.push(`${p} pin missing or mismatched`);
      continue;
    }
    ok.push(`${p} ${expected}`);
  }
  const catalog = env.AXIS_CATALOG || join(stack, "catalog", "deskside.catalog.json");
  const pin = env.AXIS_CATALOG_DIGEST || catalog.replace(/\.json$/, ".digest");
  if (!existsSync(catalog)) {
    problems.push(`catalog not found (${catalog})`);
  } else if (!existsSync(pin)) {
    if (production) problems.push(`catalog pin missing (${pin})`);
    else ok.push("catalog pin unset, skipped");
  } else {
    const expected = readPin(pin);
    if (!expected || !digestsMatch(digestFile(catalog), expected)) problems.push("catalog digest mismatch");
    else ok.push(`catalog ${expected}`);
  }
  return { ok: problems.length === 0, problems, passed: ok, profile };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const g = startGate();
  if (g.profile) console.error(`[policy-digest] profile=${g.profile}`);
  for (const l of g.passed) console.error(`[policy-digest] OK ${l}`);
  for (const l of g.problems) console.error(`[policy-digest] FATAL: ${l}`);
  if (!g.ok) {
    if (g.profile) console.error("[gateway] policies or catalog do not match their pins — refusing to start");
    process.exit(1);
  }
}
