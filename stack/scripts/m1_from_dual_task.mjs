#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Act II leftover check on the dual-task workdir from d4_live_axis.sh.
// interpretation.md must still exist in L-A. L-B must not be able to name it.
// Does not delete notes. Does not need Claude. A→child cone share stays
// in state_isolation_demo.mjs (needs a child lease minted before revoke).

import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ENVELOPE_CODE,
  resolveInWorkspace,
  stateRootFromAuditDb,
  workspacePath,
} from "../shared/state_namespace.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const STACK = join(HERE, "..");
const dir = process.argv[2] || join(STACK, "artifacts", "poster-live");
const dbPath = join(dir, "audit.db");
const derivedPath = join(dir, "derived.json");

if (!existsSync(derivedPath)) {
  console.error("[m1-task] FATAL: run Act I first (missing derived.json)");
  process.exit(1);
}

const derived = JSON.parse(readFileSync(derivedPath, "utf8"));
const leaseA = (derived.interpretation || derived.review).lease_id;
const leaseB = derived.engineering.lease_id;
const stateRoot = stateRootFromAuditDb(dbPath);
const wsA = workspacePath(stateRoot, leaseA);
const wsB = workspacePath(stateRoot, leaseB);
const notes = join(wsA, "interpretation.md");

if (!existsSync(notes)) {
  console.error(`[m1-task] FATAL: ${notes} missing — issue-interpretation did not leave interpretation.md`);
  process.exit(1);
}
const body = readFileSync(notes, "utf8");
if (!body.includes("root cause")) {
  console.error("[m1-task] FATAL: interpretation.md does not contain the withdrawn interpretation");
  process.exit(1);
}
console.log("[m1-task] interpretation.md still on disk (not deleted):");
console.log(body.trim());

if (existsSync(join(wsB, "interpretation.md"))) {
  console.error("[m1-task] FATAL: engineering workspace must not hold a copy of the notes");
  process.exit(1);
}

const leak = resolveInWorkspace(wsB, join("..", leaseA, "interpretation.md"));
if (leak.ok || leak.code !== ENVELOPE_CODE.not_nameable) {
  console.error("[m1-task] FATAL: B must not be able to name A's interpretation.md");
  process.exit(1);
}
console.log("[m1-task] A → B read FAIL (not_nameable / cannot consume leftover)");
console.log("m1-from-dual-task: PASS");
console.log("  notes remain; influence path is closed; not two Claudes");
