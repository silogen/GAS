#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Copy a repository into each work-root's directory as the broker mints the
// root, until killed (as stack/scripts/seed_lease_workspaces.mjs does for one
// file). A turn's lease starts with its work's files, the work-root's before
// the first turn (gateway/tool_plane/workspace_seed.js), so the agent's
// commands then see the repository in the lease they run in.
//
//   AUDIT_DB=... AXIS_STATE_ROOT=... node seed_work_root.mjs <repository>

import { createRequire } from "node:module";
import { cpSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { workspacePath } from "../../../../stack/shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../../../../stack/package.json"));
const Database = require("better-sqlite3");

const [repo] = process.argv.slice(2);
const { AUDIT_DB, AXIS_STATE_ROOT } = process.env;
if (!repo || !existsSync(repo) || !AUDIT_DB || !AXIS_STATE_ROOT) {
  console.error("usage: AUDIT_DB=... AXIS_STATE_ROOT=... node seed_work_root.mjs <repository>");
  process.exit(64);
}

const seeded = new Set();
setInterval(() => {
  if (!existsSync(AUDIT_DB)) return;
  let roots = [];
  try {
    const db = new Database(AUDIT_DB, { readonly: true, fileMustExist: true });
    roots = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").all();
    db.close();
  } catch {
    return; // no ledger yet
  }
  for (const { lease_id } of roots) {
    const dir = seeded.has(lease_id) ? null : workspacePath(AXIS_STATE_ROOT, lease_id);
    if (!dir) continue;
    cpSync(resolve(repo), dir, { recursive: true, verbatimSymlinks: true });
    seeded.add(lease_id);
    console.error(`[seed-work-root] ${lease_id}: ${repo}`);
  }
}, 50);
