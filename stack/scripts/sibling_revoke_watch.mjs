#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Wait, while a live turn runs, for its first allowed Investigation call (a
// catalog child of the turn), then with --revoke revoke that child as an
// operator would, inside the turn. Prints {"turn","investigation","revoked"}.
//   node sibling_revoke_watch.mjs <audit.db> [--revoke] [--pid <harness pid>] [--timeout-s 300]
// Exit 1: the harness exited, or the time ran out, before that call.

import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { siblingIds } from "../shared/liveb_sibling_revoke.js";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, "../package.json"));
const Database = require("better-sqlite3");

const args = process.argv.slice(2);
const dbPath = args[0];
const flag = (name) => args.includes(name);
const value = (name, fallback) => {
  const i = args.indexOf(name);
  return i > 0 && args[i + 1] !== undefined ? args[i + 1] : fallback;
};
if (!dbPath) {
  console.error("usage: node sibling_revoke_watch.mjs <audit.db> [--revoke] [--pid <pid>] [--timeout-s 300]");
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
  if (!existsSync(dbPath)) return { turn: null, inv: null };
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    const admits = db
      .prepare(`SELECT data FROM events WHERE event='axis.catalog.admit' ORDER BY id`)
      .all()
      .map((r) => JSON.parse(r.data));
    const toolcalls = db
      .prepare(
        `SELECT json_extract(data,'$.lease_id') AS lease_id, json_extract(data,'$.decision') AS decision
           FROM events WHERE event='axis.toolcall' ORDER BY id`,
      )
      .all();
    return siblingIds({ admits, toolcalls });
  } finally {
    db.close();
  }
}

for (;;) {
  let ids = { turn: null, inv: null };
  try {
    ids = look();
  } catch {}
  if (ids.inv) {
    let revoked = false;
    if (flag("--revoke")) {
      const r = spawnSync(process.execPath, [join(here, "revoke_lease.mjs"), dbPath, ids.inv], { stdio: ["ignore", 2, 2] });
      revoked = r.status === 0;
      if (!revoked) {
        console.log(JSON.stringify({ turn: ids.turn, investigation: ids.inv, revoked }));
        process.exit(1);
      }
    }
    console.log(JSON.stringify({ turn: ids.turn, investigation: ids.inv, revoked }));
    process.exit(0);
  }
  if ((pid && !alive(pid)) || Date.now() > deadline) {
    console.error(`[sibling-revoke-watch] no allowed Investigation call ${pid && !alive(pid) ? "before the harness exited" : "in time"}`);
    process.exit(1);
  }
  await new Promise((r) => setTimeout(r, 200));
}
