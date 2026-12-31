#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// arch_live: GAS's architecture, drawn live from the ledger.
//
//   node arch_live/server.mjs [--db PATH] [--port N] [--backlog N]
//   node arch_live/server.mjs --snapshot FILE [--db PATH] [--backlog N] [--with-commands]
//
// Serve: opens AUDIT_DB read-only, follows new events rows and streams each,
// as map.js routes it, to the page on 127.0.0.1. The ledger is never written.
// The page and its stream need the token printed at start; the Host and Origin
// of every request must be this loopback address, so another site in the
// browser cannot read the stream (DNS rebinding).
//
// Snapshot: writes one self-contained HTML file with the map and the last
// --backlog events, which replays with no server. Command lines are left out
// unless --with-commands: the file is meant to be shared.

import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { mapDocument, route, withoutCommand } from "./map.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const ASSETS = {
  "/": ["index.html", "text/html; charset=utf-8"],
  "/index.html": ["index.html", "text/html; charset=utf-8"],
  "/app.js": ["app.js", "text/javascript; charset=utf-8"],
  "/app.css": ["app.css", "text/css; charset=utf-8"],
};
const DEFAULT_PORT = 13480;
const DEFAULT_BACKLOG = 500;
const BATCH = 500;
const HEARTBEAT_MS = 15_000;

/** Read-only view of one ledger's events table. Opens lazily, so it can be
 *  started before the gateway has created the ledger. */
export class LedgerTail {
  #path;
  #db = null;
  #after;
  #tail;
  #last;

  constructor(dbPath) {
    this.#path = dbPath;
  }

  get path() {
    return this.#path;
  }

  #open() {
    if (this.#db) return true;
    if (!existsSync(this.#path)) return false;
    try {
      this.#db = new Database(this.#path, { readonly: true, fileMustExist: true });
      this.#after = this.#db.prepare("SELECT id, data FROM events WHERE id > ? ORDER BY id LIMIT ?");
      this.#tail = this.#db.prepare("SELECT id, data FROM events ORDER BY id DESC LIMIT ?");
      this.#last = this.#db.prepare("SELECT MAX(id) AS id FROM events");
      return true;
    } catch {
      this.close();
      return false;
    }
  }

  #rows(stmt, ...args) {
    if (!this.#open()) return null;
    try {
      return stmt().all(...args);
    } catch {
      // The file was replaced or is mid-migration: reopen on the next poll.
      this.close();
      return null;
    }
  }

  /** Routed events after row `id`, oldest first; null when the ledger cannot be read. */
  after(id, limit = BATCH) {
    const rows = this.#rows(() => this.#after, Number(id) || 0, limit);
    return rows && rows.map(toRouted);
  }

  /** The last `n` routed events, oldest first. */
  tail(n) {
    const rows = this.#rows(() => this.#tail, n);
    return rows && rows.reverse().map(toRouted);
  }

  /** The newest row id, 0 when empty, null when unreadable. */
  lastId() {
    const rows = this.#rows(() => this.#last);
    return rows ? (rows[0]?.id ?? 0) : null;
  }

  close() {
    try {
      this.#db?.close();
    } catch {
      /* already closed */
    }
    this.#db = null;
  }
}

function toRouted(row) {
  let data;
  try {
    data = JSON.parse(row.data);
  } catch {
    data = { event: "unreadable" };
  }
  return route(data, row.id);
}

function sameToken(given, token) {
  const a = Buffer.from(String(given ?? ""));
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

const SECURITY_HEADERS = {
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

/**
 * Serve the map and the live stream of one ledger.
 * @returns {Promise<{ url: string, port: number, token: string, close: () => Promise<void> }>}
 */
export async function startArchLive({
  dbPath,
  port = DEFAULT_PORT,
  token = randomBytes(18).toString("base64url"),
  backlog = DEFAULT_BACKLOG,
  pollMs = 500,
} = {}) {
  const ledger = new LedgerTail(dbPath);
  const clients = new Set();
  let cursor = null;
  let bound = 0;

  const allowedHosts = () => new Set([`127.0.0.1:${bound}`, `localhost:${bound}`]);

  function send(res, ev) {
    res.write(`id: ${ev.id}\ndata: ${JSON.stringify(ev)}\n\n`);
  }

  function status() {
    const last = ledger.lastId();
    return { ledger: ledger.path, readable: last !== null, last_id: last };
  }

  const poll = setInterval(() => {
    if (!clients.size || cursor === null) return;
    let batch;
    while ((batch = ledger.after(cursor)) && batch.length) {
      cursor = batch[batch.length - 1].id;
      for (const ev of batch) for (const res of clients) send(res, ev);
      if (batch.length < BATCH) break;
    }
  }, pollMs);
  const heartbeat = setInterval(() => {
    const s = JSON.stringify(status());
    for (const res of clients) res.write(`event: status\ndata: ${s}\n\n`);
  }, HEARTBEAT_MS);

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
    if (url.pathname === "/map.json") {
      res.writeHead(200, { ...SECURITY_HEADERS, "content-type": "application/json" });
      res.end(JSON.stringify({ ...mapDocument(), ...status() }));
      return;
    }
    if (url.pathname === "/events") {
      res.writeHead(200, { ...SECURITY_HEADERS, "content-type": "text/event-stream", connection: "keep-alive" });
      res.write(`event: status\ndata: ${JSON.stringify(status())}\n\n`);
      const resumeFrom = Number(req.headers["last-event-id"]);
      const first = Number.isFinite(resumeFrom) && resumeFrom > 0 ? ledger.after(resumeFrom, backlog) : ledger.tail(backlog);
      for (const ev of first ?? []) send(res, ev);
      res.write("event: live\ndata: {}\n\n");
      // The poller starts after the newest row the first client was sent; a
      // ledger that is not there yet is followed from its first row. A later
      // client can be sent a row twice; the page drops ids it has.
      if (cursor === null) cursor = first?.length ? first[first.length - 1].id : (ledger.lastId() ?? 0);
      clients.add(res);
      req.on("close", () => clients.delete(res));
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
    close: () =>
      new Promise((resolve) => {
        clearInterval(poll);
        clearInterval(heartbeat);
        for (const res of clients) res.end();
        clients.clear();
        ledger.close();
        server.close(() => resolve());
      }),
  };
}

/** One HTML file: the page, the map and the last `backlog` events. */
export function buildSnapshot({ dbPath, backlog = DEFAULT_BACKLOG, withCommands = false } = {}) {
  const ledger = new LedgerTail(dbPath);
  const events = ledger.tail(backlog);
  ledger.close();
  if (events === null) throw new Error(`cannot read the ledger at ${dbPath}`);
  const payload = {
    ...mapDocument(),
    ledger: null,
    snapshot: { taken: Date.now() / 1000, events: withCommands ? events : events.map(withoutCommand) },
  };
  const json = JSON.stringify(payload).replace(/</g, "\\u003c");
  const css = readFileSync(join(HERE, "app.css"), "utf8");
  const js = readFileSync(join(HERE, "app.js"), "utf8").replace(/<\/script/gi, "<\\/script");
  return readFileSync(join(HERE, "index.html"), "utf8")
    .replace('<link rel="stylesheet" href="app.css">', `<style>\n${css}</style>`)
    .replace(
      '<script src="app.js"></script>',
      `<script id="snapshot" type="application/json">${json}</script>\n<script>\n${js}</script>`,
    );
}

function parseArgs(argv, env) {
  const opts = {
    db: env.AUDIT_DB || "./audit.db",
    port: Number(env.ARCH_LIVE_PORT) || DEFAULT_PORT,
    backlog: DEFAULT_BACKLOG,
    snapshot: null,
    withCommands: false,
  };
  const flags = {
    "--db": (v) => (opts.db = v),
    "--port": (v) => (opts.port = Number(v)),
    "--backlog": (v) => (opts.backlog = Number(v)),
    "--snapshot": (v) => (opts.snapshot = v),
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--with-commands") {
      opts.withCommands = true;
      continue;
    }
    const set = flags[argv[i]];
    if (!set || i + 1 >= argv.length) throw new Error(`unknown or incomplete argument ${argv[i]}`);
    set(argv[++i]);
  }
  if (!Number.isInteger(opts.port) || opts.port < 0 || opts.port > 65535) throw new Error("--port must be 0-65535");
  if (!Number.isInteger(opts.backlog) || opts.backlog < 0) throw new Error("--backlog must be a whole number");
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2), process.env);
  if (opts.snapshot) {
    writeFileSync(opts.snapshot, buildSnapshot({ dbPath: opts.db, backlog: opts.backlog, withCommands: opts.withCommands }), { mode: 0o600 });
    process.stderr.write(`arch_live: wrote ${opts.snapshot} (${opts.withCommands ? "with" : "without"} command lines)\n`);
    return;
  }
  const live = await startArchLive({ dbPath: opts.db, port: opts.port, backlog: opts.backlog });
  if (!existsSync(opts.db)) process.stderr.write(`arch_live: ${opts.db} does not exist yet; waiting for the gateway to create it\n`);
  process.stdout.write(`arch_live: following ${opts.db}\n${live.url}\n`);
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
    process.stderr.write(`arch_live: ${e.message || e}\n`);
    process.exit(1);
  });
}
