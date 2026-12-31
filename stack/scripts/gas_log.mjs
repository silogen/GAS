#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas log: what your sessions did, from the ledger (shared/session_story.js).
// Opens the ledger read-only; on an installed desk `gas log` points it at the
// gas-audit snapshot, which the broker refreshes after its checkpoints, so the
// newest minutes may not be in it yet: the last line says when it was written.
//
//   node scripts/gas_log.mjs [--db PATH] [--user NAME | --all] [--limit N] [--json]
//   node scripts/gas_log.mjs [--db PATH] [--json] SESSION | --last
//
// SESSION is a session id or its start. --db defaults to AUDIT_DB, then
// ./audit.db. GAS_COMMAND names the command the hints print (default gas).

import { createRequire } from "node:module";
import { realpathSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { hasUnshown, shown } from "../approver/show.js";
import { findSessions, formatSessions, formatStory, listSessions, sessionStory } from "../shared/session_story.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const USAGE = "usage: gas log [--user NAME | --all] [--limit N] [--json] [SESSION | --last] [--db PATH]";

function fail(code, message) {
  process.stderr.write(`gas log: ${message}\n`);
  process.exit(code);
}

// JSON.stringify leaves DEL, the C1 controls and the invisible characters as
// they are, and a terminal acts on some: they go out as \u escapes, the same JSON.
const json = (value) =>
  JSON.stringify(value, null, 2).replace(/[^\n\x20-\x7e]/gu, (c) =>
    hasUnshown(c) ? [...Array(c.length)].map((_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`).join("") : c,
  );

const when = (ms) => new Date(ms).toLocaleString("sv-SE");

/** How current the ledger read is: a snapshot says when it was taken. */
export function freshness(db, path) {
  let at = null;
  try {
    at = Number(db.prepare("SELECT value FROM ledger_meta WHERE key = 'snapshot_at'").get()?.value) || null;
  } catch {
    /* no ledger_meta: not a snapshot */
  }
  if (at) return `snapshot ${path}, taken ${when(at * 1000)}; the broker refreshes it after its checkpoints (every 15 minutes by default) and when the session stops`;
  return `ledger ${path}, last written ${when(statSync(path).mtimeMs)}`;
}

export function parseArgs(argv, env = process.env) {
  const o = { db: env.AUDIT_DB || "./audit.db", user: null, all: false, limit: 10, json: false, last: false, session: null };
  const value = (i, flag) => {
    const v = argv[i + 1];
    if (v === undefined || v === "" || v.startsWith("--")) throw new Error(`${flag} needs a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--db") o.db = value(i++, a);
    else if (a === "--user") o.user = value(i++, a);
    else if (a === "--limit") {
      o.limit = Number(value(i++, a));
      if (!Number.isInteger(o.limit) || o.limit < 1) throw new Error("--limit must be a whole number above 0");
    } else if (a === "--all") o.all = true;
    else if (a === "--json") o.json = true;
    else if (a === "--last") o.last = true;
    else if (a === "-h" || a === "--help") throw new Error("help");
    else if (a.startsWith("-")) throw new Error(`unknown option ${a}`);
    else if (o.session !== null) throw new Error(`one SESSION (${a} is extra)`);
    else o.session = a;
  }
  if (o.session !== null && o.last) throw new Error("SESSION or --last, not both");
  if (o.all && o.user) throw new Error("--user NAME or --all, not both");
  return o;
}

function main() {
  let o;
  try {
    o = parseArgs(process.argv.slice(2));
  } catch (e) {
    if (e.message === "help") {
      process.stdout.write(`${USAGE}\n`);
      process.exit(0);
    }
    fail(2, `${e.message}\n${USAGE}`);
  }
  const gas = process.env.GAS_COMMAND || "gas";
  const user = o.all ? null : o.user;
  let db;
  try {
    db = new Database(o.db, { readonly: true, fileMustExist: true });
  } catch (e) {
    fail(1, `cannot read the ledger at ${o.db} (${e.message || e})`);
  }
  try {
    let session = null;
    if (o.last) {
      session = listSessions(db, { user, limit: 1 })[0]?.session ?? null;
      if (!session) fail(2, user ? `no session of ${user} in ${o.db}; --all shows everyone's` : `no session in ${o.db}`);
    } else if (o.session !== null) {
      const found = findSessions(db, o.session);
      if (!found.length) fail(2, `no session starts with ${o.session}`);
      if (found.length > 1 && !found.includes(o.session)) fail(2, `${o.session} could be any of ${found.slice(0, 8).map(shown).join(", ")}${found.length > 8 ? ", …" : ""}: give more of the id`);
      session = found.includes(o.session) ? o.session : found[0];
    }
    if (session) {
      const story = sessionStory(db, session);
      process.stdout.write(o.json ? `${json(story)}\n` : `${formatStory(story, { gas }).join("\n")}\n`);
    } else {
      const list = listSessions(db, { user, limit: o.limit });
      if (o.json) process.stdout.write(`${json(list)}\n`);
      else if (!list.length && user) process.stdout.write(`No sessions of ${user} in this ledger yet; ${gas} log --all shows everyone's.\n`);
      else process.stdout.write(`${formatSessions(list, { gas }).join("\n")}\n`);
    }
    if (!o.json) process.stdout.write(`\n(${freshness(db, o.db)})\n`);
  } catch (e) {
    // Opening reads nothing: a damaged file, or one that is no ledger, fails here.
    if (e?.name !== "SqliteError") throw e;
    fail(1, `cannot read the ledger at ${o.db} (${e.message})`);
  } finally {
    db.close();
  }
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isMain) main();
