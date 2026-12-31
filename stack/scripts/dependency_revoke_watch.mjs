#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Wait, while a live turn runs, until the ledger records that its Testing
// lease depends on its Remediation sibling (Testing was brought up to
// Remediation's fix), then stop Remediation as an operator would
// (revoke_lease.mjs), inside the turn. Prints {"testing","remediation","revoked"}.
//   node dependency_revoke_watch.mjs <audit.db> [--pid <harness pid>] [--timeout-s 300]
// Exit 1: the harness exited, or the time ran out, before that dependency.

import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { dependsOn, rowLeases } from "../shared/dependency_revoke_trial.js";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, "../package.json"));
const Database = require("better-sqlite3");

const args = process.argv.slice(2);
const dbPath = args[0];
const value = (name, fallback) => {
  const i = args.indexOf(name);
  return i > 0 && args[i + 1] !== undefined ? args[i + 1] : fallback;
};
if (!dbPath) {
  console.error("usage: node dependency_revoke_watch.mjs <audit.db> [--pid <pid>] [--timeout-s 300]");
  process.exit(2);
}
const pid = Number(value("--pid", 0)) || 0;
const deadline = Date.now() + Number(value("--timeout-s", 300)) * 1000;

function alive(p) {
  try {
    process.kill(p, 0);
    return true;
  } catch {
    return false;
  }
}

function look() {
  if (!existsSync(dbPath)) return null;
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    const admits = db.prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id`).all().map((r) => JSON.parse(r.data));
    const toolcalls = db
      .prepare(`SELECT json_extract(data,'$.lease_id') AS lease_id, json_extract(data,'$.decision') AS decision FROM events WHERE event='axis.toolcall' ORDER BY id`)
      .all();
    const ids = rowLeases({ admits, toolcalls });
    if (!ids) return null;
    const depends = db
      .prepare(
        `SELECT lease_id, json_extract(payload,'$.source_lease_id') AS source FROM authority_log
          WHERE type='admission' AND json_extract(payload,'$.kind')='lease.depends'`,
      )
      .all();
    return dependsOn(depends, ids.Testing, ids.Remediation) ? ids : null;
  } finally {
    db.close();
  }
}

for (;;) {
  let ids = null;
  try {
    ids = look();
  } catch {}
  if (ids) {
    const r = spawnSync(process.execPath, [join(here, "revoke_lease.mjs"), dbPath, ids.Remediation], { stdio: ["ignore", 2, 2] });
    const revoked = r.status === 0;
    console.log(JSON.stringify({ testing: ids.Testing, remediation: ids.Remediation, revoked }));
    process.exit(revoked ? 0 : 1);
  }
  if ((pid && !alive(pid)) || Date.now() > deadline) {
    console.error(`[dependency-revoke-watch] Testing never depended on Remediation ${pid && !alive(pid) ? "before the harness exited" : "in time"}`);
    process.exit(1);
  }
  await new Promise((r) => setTimeout(r, 200));
}
