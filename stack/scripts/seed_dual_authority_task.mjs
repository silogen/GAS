#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Work request (jobs[]) -> authority builder -> authorities[] + verdict.
// Then seed each lease workspace. Act I harness still requires exactly two.
// The builder itself is N-job. AXIS mint is unchanged.

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ensureLeaseWorkspace,
  stateRootFromAuditDb,
} from "../shared/state_namespace.js";
import { buildAuthorityRecord } from "./build_authorities.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const STACK = join(HERE, "..");
const TASK_DIR = join(STACK, "demos", "dual_authority_task");
const TASK_PATH = join(TASK_DIR, "task.json");
const WORKSPACE = join(TASK_DIR, "workspace");

const outDir = process.argv[2];
const dbPath = process.argv[3];
if (!outDir || !dbPath) {
  console.error("usage: node seed_dual_authority_task.mjs <outdir> <audit.db>");
  process.exit(2);
}

const request = JSON.parse(readFileSync(TASK_PATH, "utf8"));
let record;
try {
  record = buildAuthorityRecord(request);
} catch (e) {
  console.error(`[d4-task] FATAL: ${e.message}`);
  process.exit(1);
}

if (!record.prompt || record.authorities.length !== 2) {
  console.error("[d4-task] FATAL: Act I harness expects prompt and exactly two authorities");
  process.exit(1);
}

const byRole = Object.fromEntries(record.authorities.map((a) => [a.role, a]));
const targetRole = record.verdict?.target_role;
const target = byRole[targetRole];
if (!target?.lease_id) {
  console.error(`[d4-task] FATAL: verdict.target_role ${targetRole} missing from authorities`);
  process.exit(1);
}

const sibling = record.authorities.find((a) => a.role !== targetRole);
if (!sibling) {
  console.error("[d4-task] FATAL: need a sibling authority besides the verdict target");
  process.exit(1);
}

mkdirSync(outDir, { recursive: true });
const stateRoot = stateRootFromAuditDb(dbPath);
for (const auth of record.authorities) {
  const cwd = ensureLeaseWorkspace(stateRoot, auth.lease_id);
  if (!cwd) {
    console.error(`[d4-task] FATAL: cannot seed workspace for ${auth.lease_id}`);
    process.exit(1);
  }
  for (const rel of auth.files || []) {
    copyFileSync(join(WORKSPACE, rel), join(cwd, rel));
  }
}

const derived = {
  prompt: record.prompt,
  campaign_id: record.campaign_id,
  why: record.why,
  producer: record.producer,
  verdict_reason: record.verdict.reason,
  revoke_lease_id: target.lease_id,
  interpretation: target,
  review: target,
  engineering: sibling,
};
writeFileSync(join(outDir, "derived.json"), JSON.stringify(derived, null, 2));

console.log("[d4-task] work request:");
console.log(`  ${record.prompt}`);
console.log(`[d4-task] authority builder: jobs[] -> authorities[] producer=${record.producer}`);
console.log(`[d4-task] campaign ${record.campaign_id} (sibling roots unless a job names parent)`);
console.log("[d4-task] derived authorities:");
for (const auth of record.authorities) {
  const parent = auth.parent_lease_id ? ` parent=${auth.parent_lease_id}` : " parent=NULL";
  console.log(`  ${auth.lease_id}  ${auth.role}${parent}`);
  console.log(`    ${auth.work}`);
}
console.log(`[d4-task] ${record.verdict.reason}`);
console.log(`[d4-task] -> revoke(${target.lease_id})`);
console.log("[d4-task] Interpretation authority removed. Engineering authority remains valid.");
