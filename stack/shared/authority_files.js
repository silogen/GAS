// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The files an authority manifest names, where this process reads them: the
// catalog at AXIS_CATALOG, and the envelope policies, AXIS capabilities and
// lease limits in AXIS_POLICY_DIR (shared/authority_manifest.js).

import { existsSync, readFileSync } from "node:fs";

import { capabilitiesPath } from "./axis_capabilities.js";
import { catalogSchemaVersion, defaultCatalogPath } from "./catalog.js";
import { ENVELOPE, policyDir, policyPathForEnvelope } from "./envelope_policy.js";
import { leaseLimitsPath } from "./lease_limits.js";
import { digestFile } from "./policy_digest.js";
import { MANIFEST_KIND, OPTIONAL_FILES, loadAuthority } from "./authority_manifest.js";

/** name -> path, for every file a manifest can name. envelope/WriteCapable
 *  names ExecuteLocal's policy, which WriteCapable leases run under. */
export function authorityFilePaths(env = process.env) {
  const dir = policyDir(env);
  return new Map([
    ["catalog", String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath()],
    ["envelope/ReadOnly", policyPathForEnvelope(ENVELOPE.ReadOnly, env)],
    ["envelope/ExecuteLocal", policyPathForEnvelope(ENVELOPE.ExecuteLocal, env)],
    ["envelope/WriteCapable", policyPathForEnvelope(ENVELOPE.WriteCapable, env)],
    ["axis-capabilities", capabilitiesPath(dir)],
    ["lease-limits", leaseLimitsPath(dir)],
  ]);
}

/**
 * Each authority file against this process's manifest:
 * [{ name, path, ok, reason, expected, actual }]. reason is ok, mismatch,
 * missing (listed, not on disk), unlisted (on disk, not listed), absent (an
 * optional file neither listed nor on disk) or the manifest's own refusal.
 */
export function checkAuthorityFiles(env = process.env) {
  const authority = loadAuthority(env);
  const out = [];
  for (const [name, path] of authorityFilePaths(env)) {
    const expected = authority.ok ? authority.files.get(name) ?? null : null;
    const actual = existsSync(path) ? digestFile(path) : null;
    let reason;
    if (!authority.ok) reason = authority.reason;
    else if (!actual) reason = expected || !OPTIONAL_FILES.includes(name) ? "missing" : "absent";
    else if (!expected) reason = "unlisted";
    else reason = actual === expected ? "ok" : "mismatch";
    out.push({ name, path, ok: reason === "ok" || reason === "absent", reason, expected, actual });
  }
  return out;
}

/** The manifest JSON for the authority files as they are now, keys in order. */
export function buildManifest(env, { version, created_by, created_at = new Date().toISOString() }) {
  const files = {};
  const missing = [];
  for (const [name, path] of [...authorityFilePaths(env)].sort(([a], [b]) => (a < b ? -1 : 1))) {
    if (existsSync(path)) files[name] = digestFile(path);
    else if (!OPTIONAL_FILES.includes(name)) missing.push(`${name} (${path})`);
  }
  if (missing.length) throw new Error(`cannot sign: missing ${missing.join(", ")}`);
  const catalog = JSON.parse(readFileSync(authorityFilePaths(env).get("catalog"), "utf8"));
  const manifest = { schema_version: catalogSchemaVersion(catalog), kind: MANIFEST_KIND, version, created_at, created_by, files };
  return `${JSON.stringify(manifest, null, 2)}\n`;
}
