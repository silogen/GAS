#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Work request (jobs[]) -> authority builder -> authorities[] + verdict.
// Then mint those lease_ids into STATE and seed each lease workspace.
// Connector lookup of AXIS_LEASE_ID is not a mint. Act I still wants two authorities.

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteEventSink } from "../axis_mcp_connector/src/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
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

const sink = new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error(`[d4-task] FATAL: cannot open ${dbPath}`);
  process.exit(1);
}
const ordered = [...record.authorities].sort((a, b) => {
  const ap = a.parent_lease_id ? 1 : 0;
  const bp = b.parent_lease_id ? 1 : 0;
  return ap - bp;
});
for (const auth of ordered) {
  const mint = sink.applyLeaseCommand({
    command_id: `mint:${auth.lease_id}`,
    op: LEASE_OP.mint,
    lease_id: auth.lease_id,
    parent_lease_id: auth.parent_lease_id || null,
  });
  if (!mint.ok) {
    console.error(
      `[d4-task] FATAL: mint ${auth.lease_id} failed code=${mint.code || "unknown"}`,
    );
    sink.close();
    process.exit(1);
  }
}
sink.close();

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
