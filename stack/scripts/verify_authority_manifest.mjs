#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Check the authority manifest this environment names (GAS_AUTHORITY_MANIFEST,
// GAS_AUTHORITY_ANCHORS) and every file it lists, where a process here reads
// them (AXIS_CATALOG, AXIS_POLICY_DIR). Exit 0 when all hold, 1 when not. The
// floor checked is the anchors' min_version: the ledger's is the broker's.
//
// Usage: node scripts/verify_authority_manifest.mjs

import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { authorityConfigured, loadAuthority } from "../shared/authority_manifest.js";
import { checkAuthorityFiles } from "../shared/authority_files.js";

/** { ok, problems, passed }, the shape of scripts/start_gate.mjs. */
export function verifyAuthorityEnv(env = process.env) {
  if (!authorityConfigured(env)) return { ok: false, problems: ["GAS_AUTHORITY_MANIFEST unset"], passed: [] };
  const authority = loadAuthority(env);
  if (!authority.ok) return { ok: false, problems: [`authority manifest ${authority.error || authority.reason}`], passed: [] };
  const passed = [`authority manifest v${authority.version} ${authority.digest} key=${authority.key_id}`];
  const problems = [];
  for (const f of checkAuthorityFiles(env)) {
    if (f.reason === "absent") continue;
    if (f.ok) passed.push(`${f.name} ${f.actual}`);
    else problems.push(`${f.name} ${f.reason} (${f.path})${f.actual ? ` actual=${f.actual}` : ""}${f.expected ? ` expected=${f.expected}` : ""}`);
  }
  return { ok: problems.length === 0, problems, passed };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const g = verifyAuthorityEnv();
  for (const l of g.passed) console.error(`[authority] OK ${l}`);
  for (const l of g.problems) console.error(`[authority] FATAL: ${l}`);
  process.exit(g.ok ? 0 : 1);
}
