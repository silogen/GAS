#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Copy a file into every lease's workspace as the broker mints the lease, until
// killed. For scripts/halo_claude_ingress_e2e.sh: the agent's commands run in
// the acting lease's own directory under AXIS_STATE_ROOT, and the AXIS policies
// let them read nothing else of the user's, so a repo file has to be there.
//
//   AUDIT_DB=... AXIS_STATE_ROOT=... node scripts/seed_lease_workspaces.mjs <file>

import { createRequire } from "node:module";
import { copyFileSync, existsSync, mkdirSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { workspacePath } from "../shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const [file] = process.argv.slice(2);
const { AUDIT_DB, AXIS_STATE_ROOT } = process.env;
if (!file || !existsSync(file) || !AUDIT_DB || !AXIS_STATE_ROOT) {
  console.error("usage: AUDIT_DB=... AXIS_STATE_ROOT=... node scripts/seed_lease_workspaces.mjs <file>");
  process.exit(64);
}

const seeded = new Set();
setInterval(() => {
  if (!existsSync(AUDIT_DB)) return;
  let leases = [];
  try {
    const db = new Database(AUDIT_DB, { readonly: true, fileMustExist: true });
    leases = db.prepare("SELECT lease_id FROM leases").all();
    db.close();
  } catch {
    return; // the gateway has not created the ledger yet
  }
  for (const { lease_id } of leases) {
    const dir = seeded.has(lease_id) ? null : workspacePath(AXIS_STATE_ROOT, lease_id);
    if (!dir) continue;
    mkdirSync(dir, { recursive: true });
    copyFileSync(file, join(dir, basename(file)));
    seeded.add(lease_id);
  }
}, 100);
