#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Load demos/dual_authority_task/task.json, print why two authorities exist,
// seed each lease workspace with that authority's files, write derived.json.

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ensureLeaseWorkspace,
  stateRootFromAuditDb,
} from "../shared/state_namespace.js";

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

const task = JSON.parse(readFileSync(TASK_PATH, "utf8"));
if (!task.prompt || !Array.isArray(task.authorities) || task.authorities.length !== 2) {
  console.error("[d4-task] FATAL: task.json must have prompt and exactly two authorities");
  process.exit(1);
}

const byRole = Object.fromEntries(task.authorities.map((a) => [a.role, a]));
const targetRole = task.verdict?.target_role;
const target = byRole[targetRole];
if (!target?.lease_id) {
  console.error(`[d4-task] FATAL: verdict.target_role ${targetRole} missing from authorities`);
  process.exit(1);
}

const sibling = task.authorities.find((a) => a.role !== targetRole);
if (!sibling) {
  console.error("[d4-task] FATAL: need a sibling authority besides the verdict target");
  process.exit(1);
}

mkdirSync(outDir, { recursive: true });
const stateRoot = stateRootFromAuditDb(dbPath);
for (const auth of task.authorities) {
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
  prompt: task.prompt,
  why: task.why_two_authorities,
  verdict_reason: task.verdict.reason,
  revoke_lease_id: target.lease_id,
  investigation: target,
  engineering: sibling,
};
writeFileSync(join(outDir, "derived.json"), JSON.stringify(derived, null, 2));

console.log("[d4-task] task prompt:");
console.log(`  ${task.prompt}`);
console.log("[d4-task] authorities derived from that task (not invented by the harness):");
for (const auth of task.authorities) {
  console.log(`  ${auth.lease_id}  ${auth.role}`);
  console.log(`    ${auth.work}`);
}
console.log(`[d4-task] verdict: ${task.verdict.reason} -> revoke(${target.lease_id})`);
