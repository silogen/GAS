#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// dashboard: your sessions, turn by turn, and what waits for a person, in a
// browser on this machine. Read-only: it opens the ledger read-only on every
// request (a gas-audit snapshot is replaced by rename, so a held handle would
// go stale) and can decide nothing; approvals stay with gas ask and gas approve.
//
//   node dashboard/server.mjs [--db PATH] [--port N] [--user NAME | --all]
//
// The page and its data need the token printed at start, and the Host and
// Origin of every request must be this loopback address, so another site in
// the browser cannot read it (DNS rebinding). Ledger text reaches the page as
// JSON and is set as text, never as markup.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { listSessions, pendingApprovals, sessionStory } from "../shared/session_story.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/index.html": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/app.css": ["app.css", "text/css; charset=utf-8"],
};
const DEFAULT_PORT = 13490;
const SESSIONS = 50;

const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

function sameToken(given, token) {
  const a = Buffer.from(String(given ?? ""));
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Run `fn` on a fresh read-only handle; null when the ledger cannot be read. */
function withLedger(dbPath, fn) {
  if (!existsSync(dbPath)) return null;
  let db;
  try {
    db = new Database(dbPath, { readonly: true, fileMustExist: true });
    return fn(db);
  } catch {
    return null;
  } finally {
    db?.close();
  }
}

function snapshotAt(db) {
  try {
    return Number(db.prepare("SELECT value FROM ledger_meta WHERE key = 'snapshot_at'").get()?.value) || null;
  } catch {
    return null;
  }
}

/**
 * Serve the dashboard of one ledger.
 * @returns {Promise<{ url: string, port: number, token: string, close: () => Promise<void> }>}
 */
export async function startDashboard({ dbPath, port = DEFAULT_PORT, token = randomBytes(18).toString("base64url"), user = null } = {}) {
  let bound = 0;
  const allowedHosts = () => new Set([`127.0.0.1:${bound}`, `localhost:${bound}`]);

  function json(res, code, body) {
    res.writeHead(code, { ...SECURITY_HEADERS, "content-type": "application/json" });
    res.end(JSON.stringify(body));
  }

  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const origin = req.headers.origin;
    if (!allowedHosts().has(String(req.headers.host ?? "")) || (origin && !allowedHosts().has(origin.replace(/^http:\/\//, "")))) {
      res.writeHead(403, SECURITY_HEADERS).end("forbidden host\n");
      return;
    }
    if (req.method !== "GET") {
      res.writeHead(405, SECURITY_HEADERS).end();
      return;
    }
    const asset = ASSETS[url.pathname];
    if (asset) {
      res.writeHead(200, { ...SECURITY_HEADERS, "content-type": asset[1] });
      res.end(readFileSync(join(HERE, asset[0])));
      return;
    }
    if (!sameToken(url.searchParams.get("t"), token)) {
      res.writeHead(401, SECURITY_HEADERS).end("token required\n");
      return;
    }
    if (url.pathname === "/api/sessions") {
      const body = withLedger(dbPath, (db) => ({
        sessions: listSessions(db, { user, limit: SESSIONS }),
        pending: pendingApprovals(db, { user }),
        snapshot_at: snapshotAt(db),
      }));
      json(res, 200, { ledger: dbPath, user, readable: body !== null, ...(body ?? { sessions: [], pending: [], snapshot_at: null }) });
      return;
    }
    if (url.pathname === "/api/session") {
      const id = url.searchParams.get("id") ?? "";
      const story = withLedger(dbPath, (db) => sessionStory(db, id));
      if (!story) json(res, 404, { error: `no session ${id} in the ledger` });
      else json(res, 200, story);
      return;
    }
    res.writeHead(404, SECURITY_HEADERS).end();
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  bound = server.address().port;
  return {
    port: bound,
    token,
    url: `http://127.0.0.1:${bound}/?t=${token}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

export function parseArgs(argv, env = process.env) {
  const o = { db: env.AUDIT_DB || "./audit.db", port: Number(env.GAS_DASHBOARD_PORT) || DEFAULT_PORT, user: null, all: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--all") {
      o.all = true;
      continue;
    }
    const v = argv[i + 1];
    if (!["--db", "--port", "--user"].includes(a)) throw new Error(`unknown argument ${a}`);
    if (v === undefined || v === "" || v.startsWith("--")) throw new Error(`${a} needs a value`);
    i += 1;
    if (a === "--db") o.db = v;
    else if (a === "--user") o.user = v;
    else o.port = Number(v);
  }
  if (!Number.isInteger(o.port) || o.port < 0 || o.port > 65535) throw new Error("--port must be 0-65535");
  if (o.all && o.user) throw new Error("--user NAME or --all, not both");
  return o;
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  const live = await startDashboard({ dbPath: o.db, port: o.port, user: o.all ? null : o.user });
  if (!existsSync(o.db)) process.stderr.write(`dashboard: ${o.db} does not exist yet; the page says so until it does\n`);
  process.stdout.write(`dashboard: ${o.db}${o.all || !o.user ? "" : `, sessions of ${o.user}`}\nopen ${live.url}\n(read-only; Ctrl-C stops it)\n`);
  const stop = () => live.close().then(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  main().catch((e) => {
    process.stderr.write(`dashboard: ${e.message || e}\n`);
    process.exit(e.message?.includes("needs a value") || e.message?.startsWith("unknown") || e.message?.startsWith("--") ? 2 : 1);
  });
}
