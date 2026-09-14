#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Seed lease workspaces for the work-preservation eval.
// L-A / L-C: issue interpretation notes (v1 wrong, v2 corrected).
// L-B / L-Br: failing-test stand-in (Blueprint empty-name guard).
// Does not claim the real pallets/flask#5014 issue text was wrong.

import { copyFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ensureLeaseWorkspace,
  stateRootFromAuditDb,
} from "../shared/state_namespace.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const STACK = join(HERE, "..");
const BP = join(STACK, "demos", "dual_authority_task", "workspace", "blueprints.py");
const LB = join(STACK, "demos", "eval_work_preservation", "run_lb_tests.py");

const outDir = process.argv[2];
const dbPath = process.argv[3];
if (!outDir || !dbPath) {
  console.error("usage: node seed_eval_work_preservation.mjs <outdir> <audit.db>");
  process.exit(2);
}

const stateRoot = stateRootFromAuditDb(dbPath);
const leases = {
  "L-A": { note: "INTERPRETATION_V1\nengineer-read: issue treated as source A\n" },
  "L-B": { code: true },
  "L-C": { note: "INTERPRETATION_V2\ncorrected requirement after v1 withdrawn\n" },
  "L-Br": { code: true },
};

for (const [id, spec] of Object.entries(leases)) {
  const cwd = ensureLeaseWorkspace(stateRoot, id);
  if (!cwd) {
    console.error(`[eval-preserve] FATAL: cannot seed ${id}`);
    process.exit(1);
  }
  if (spec.note) writeFileSync(join(cwd, "interpretation.txt"), spec.note);
  if (spec.code) {
    copyFileSync(BP, join(cwd, "blueprints.py"));
    copyFileSync(LB, join(cwd, "run_lb_tests.py"));
  }
}

console.log(`[eval-preserve] seeded ${stateRoot} leases L-A L-B L-C L-Br`);
