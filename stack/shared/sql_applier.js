// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SQL hop. Operator starts this process with a catalog. The catalog maps
// slot → bound statement + param schema + dest_root. The unix-socket API
// accepts a slot index, a resource, and caller params — never statement
// text, never a DSN. sql/statement/query on the request is sql_not_allowed.
// dest_root/db/dsn is dest_root_not_allowed. version = ? is refused at
// catalog load; the statement must use version = version + 1.
//
// SQLite cannot put UPDATE … RETURNING in a CTE (RETURNING is not a
// subquery). Apply is one transaction: UPDATE … RETURNING, then SELECT
// version/last_lease_id. SQLITE_BUSY is busy, not stale. The database is
// opened and closed per apply; that is what makes journal_mode=DELETE
// conversion reliable — do not hold a connection "for performance".
// Exception: prepare() at load opens each dest to validate the live
// schema, then closes before listen. That startup handle must not be
// kept, or the DELETE assertion races a second connection. A missing
// or renamed dest table is a startup failure (fail closed at deploy),
// not not_found mid-apply — unlike the file applier.
// Dest schema contract: every destination table has version and
// last_lease_id. Recovery matches last_lease_id, not version==expected+1.
// resource is a bound value, never an identifier. prepare() at load is
// the identifier check (SQLite is the parser). last_lease_id is filled
// from the redeemed ticket (source: applier), not from caller params.
// One bad catalog row refuses to start (not skip → unknown_slot).
// Same-uid is not a boundary.
// SQLite 3.35.0+ (RETURNING).

import http from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import {
  appendFileSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assertCatalog, isPinnedDestRoot, normalizeEgress } from "./catalog.js";
import { APPLY_STATUS } from "./effect_grant.js";

const require = createRequire(import.meta.url);

export const SQL_TICKET_TTL_MS = 60 * 1000;
export const SQL_BUSY_TIMEOUT_MS = 5000;
export const MIN_SQLITE_VERSION = "3.35.0";
export const SQL_EMPTY = "0";
export const SQL_DB_NAME = "effects.sqlite";
const JOURNAL_DIR = ".gas-sql-journal";
const SLOT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RESOURCE = /^[A-Za-z0-9._-]+$/;
const MAX_BODY = 12 * 1024 * 1024;

export function loadSqlNative() {
  try {
    return require("better-sqlite3");
  } catch {
    return null;
  }
}

export function sqliteVersionAtLeast(ver, min = MIN_SQLITE_VERSION) {
  const a = String(ver || "")
    .split(".")
    .map((n) => parseInt(n, 10) || 0);
  const b = String(min)
    .split(".")
    .map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const x = a[i] || 0;
    const y = b[i] || 0;
    if (x !== y) return x > y;
  }
  return true;
}

function assertBoundStatement(statement, params, slot) {
  const text = String(statement || "").trim().replace(/\s+/g, " ");
  if (!text) throw new Error(`catalog sql empty (${slot})`);
  if (text.includes(";") || /--|\/\*/.test(text)) throw new Error(`catalog sql hygiene (${slot})`);
  if (!/^(insert|update)\b/i.test(text)) throw new Error(`catalog sql not_update (${slot})`);
  if (/\b(drop|alter|grant|revoke|attach|detach)\b/i.test(text)) {
    throw new Error(`catalog sql hygiene (${slot})`);
  }
  if (/[:@$][A-Za-z_]/.test(text)) throw new Error(`catalog sql named params (${slot})`);
  const setPart = text.replace(/\bwhere\b[\s\S]*$/i, "");
  if (/version\s*=\s*\?/i.test(setPart)) throw new Error(`catalog sql version bind (${slot})`);
  for (const p of params) {
    if (!p?.type || (p.type !== "text" && p.type !== "int")) {
      throw new Error(`catalog sql param type (${slot})`);
    }
  }
  const sources = new Set(params.map((p) => p.source));
  if (!sources.has("applier")) throw new Error(`catalog sql last_lease_id (${slot})`);
  if (params.some((p) => p.source === "grant_id")) {
    throw new Error(`catalog sql last_lease_id must be applier-filled (${slot})`);
  }
  if (/^update\b/i.test(text) ? !/last_lease_id\s*=/i.test(text) : !/\blast_lease_id\b/i.test(text)) {
    throw new Error(`catalog sql last_lease_id (${slot})`);
  }
  if (/^update\b/i.test(text)) {
    if (!/version\s*=\s*version\s*\+\s*1/i.test(text)) {
      throw new Error(`catalog sql version increment (${slot})`);
    }
    if (!sources.has("precondition")) throw new Error(`catalog sql expected_version (${slot})`);
  }
  return text;
}

export function sqlSlotsFromCatalog(catalog) {
  assertCatalog(catalog);
  const slots = new Map();
  for (const row of catalog.rows) {
    for (const item of normalizeEgress(row.egress)) {
      if (item.audience !== "sql") continue;
      if (!SLOT.test(item.slot) || !isPinnedDestRoot(item.dest_root)) {
        throw new Error(`catalog sql slot ${item.slot || "?"} dest_root must be absolute`);
      }
      const statement = assertBoundStatement(item.statement, item.params, item.slot);
      if (slots.has(item.slot)) throw new Error(`duplicate sql slot ${item.slot}`);
      slots.set(item.slot, {
        slot: item.slot,
        dest_root: item.dest_root,
        db: item.db || SQL_DB_NAME,
        statement,
        params: item.params,
      });
    }
  }
  return slots;
}

export const DEST_SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS gas_effect (
  resource TEXT PRIMARY KEY,
  body TEXT NOT NULL,
  version INTEGER NOT NULL,
  last_lease_id TEXT
)`;

/** Operator/test provision. Closes before return. Dest must exist before the applier starts. */
export function provisionSqlDest(destRoot, dbName = SQL_DB_NAME) {
  const Database = loadSqlNative();
  if (!Database) throw new Error("no_sqlite");
  mkdirSync(destRoot, { recursive: true, mode: 0o700 });
  const db = new Database(join(destRoot, dbName), { timeout: SQL_BUSY_TIMEOUT_MS });
  try {
    db.pragma(`busy_timeout = ${SQL_BUSY_TIMEOUT_MS}`);
    db.pragma("journal_mode = DELETE");
    db.exec(DEST_SCHEMA_SQL);
  } finally {
    db.close();
  }
}

function sqliteBindCount(stmt, statement) {
  if (Number.isInteger(stmt.parameterCount)) return stmt.parameterCount;
  return (String(statement).match(/\?/g) || []).length;
}

/** Live dest prepare at load, then close. Do not keep this connection. */
export function prepareCatalogStatements(slots, Database = loadSqlNative()) {
  if (!Database) throw new Error("no_sqlite");
  for (const [slot, row] of slots) {
    const dbPath = join(row.dest_root, row.db);
    let db;
    try {
      db = new Database(dbPath, { timeout: SQL_BUSY_TIMEOUT_MS, fileMustExist: true });
    } catch {
      throw new Error(`catalog sql dest missing (${slot})`);
    }
    try {
      db.pragma(`busy_timeout = ${SQL_BUSY_TIMEOUT_MS}`);
      db.pragma("journal_mode = DELETE");
      const mode = String(db.pragma("journal_mode")?.[0]?.journal_mode || "").toLowerCase();
      if (mode !== "delete") throw new Error(`catalog sql journal_mode (${slot})`);
      let stmt;
      try {
        stmt = db.prepare(row.statement);
      } catch {
        throw new Error(`catalog sql prepare (${slot})`);
      }
      if (sqliteBindCount(stmt, row.statement) !== row.params.length) {
        throw new Error(`catalog sql param count (${slot})`);
      }
    } finally {
      try {
        db.close();
      } catch {
        /* closed */
      }
    }
  }
}

export function writeRegistryFile(slots, path) {
  const lines = [];
  for (const [slot, row] of slots) {
    lines.push(
      [slot, row.dest_root, row.db, row.statement, JSON.stringify(row.params)].join("\t"),
    );
  }
  writeFileSync(path, lines.join("\n") + (lines.length ? "\n" : ""), { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    /* win32 */
  }
  return path;
}

export function catalogIdOf(registryPath) {
  return `sha256:${createHash("sha256").update(readFileSync(registryPath)).digest("hex")}`;
}

function ticketSockPath() {
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\gas-sql-${randomBytes(8).toString("hex")}`;
  }
  return join(tmpdir(), `gas-sql-${randomBytes(8).toString("hex")}.sock`);
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(data) });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > MAX_BODY) {
        req.destroy();
        reject(new Error("too_large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function rejectDestRoot(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return (
    json.dest_root != null ||
    json.destRoot != null ||
    json.root != null ||
    json.db != null ||
    json.dbPath != null ||
    json.dsn != null
  );
}

function rejectSqlText(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return json.sql != null || json.statement != null || json.query != null || json.text != null;
}

function rejectLeaseId(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return json.last_lease_id != null || json.lastLeaseId != null || json.lease_id != null || json.leaseId != null;
}

class SqlTickets {
  #tickets = new Map();
  #ttlMs;
  constructor({ ttlMs = SQL_TICKET_TTL_MS } = {}) {
    this.#ttlMs = ttlMs;
  }
  issue(slot) {
    const s = String(slot || "").trim();
    if (!SLOT.test(s)) return { ok: false, reason: "unknown_slot", ticket: null };
    this.#gc();
    const ticket = `tkt_${randomBytes(24).toString("hex")}`;
    this.#tickets.set(ticket, { slot: s, exp: Date.now() + this.#ttlMs, lease_id: ticket });
    return { ok: true, reason: null, ticket, slot: s };
  }
  redeem(ticket) {
    const t = String(ticket || "").trim();
    const row = this.#tickets.get(t);
    if (!row) return { ok: false, reason: "unknown_ticket", slot: null };
    if (Date.now() > row.exp) {
      this.#tickets.delete(t);
      return { ok: false, reason: "expired_ticket", slot: null };
    }
    return { ok: true, reason: null, slot: row.slot, lease_id: row.lease_id };
  }
  revoke(ticket) {
    return this.#tickets.delete(String(ticket || "").trim());
  }
  #gc() {
    const now = Date.now();
    for (const [k, v] of this.#tickets) {
      if (now > v.exp) this.#tickets.delete(k);
    }
  }
}

function isBusy(err) {
  const code = String(err?.code || "");
  const msg = String(err?.message || err || "");
  return code === "SQLITE_BUSY" || code === "SQLITE_LOCKED" || /SQLITE_BUSY|SQLITE_LOCKED|database is locked/i.test(msg);
}

function journalPaths(destRoot) {
  const dir = join(destRoot, JOURNAL_DIR);
  return { dir, log: join(dir, "log"), lock: join(dir, "lock") };
}

function appendLeaf(destRoot, leaf) {
  const paths = journalPaths(destRoot);
  mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
  appendFileSync(paths.log, `${JSON.stringify(leaf)}\n`, { mode: 0o600 });
}

function parseLock(raw) {
  try {
    const json = JSON.parse(String(raw || ""));
    if (!json || json.kind !== "intent") return null;
    if (!json.grant_id || json.from == null || json.to == null || !json.last_lease_id) return null;
    return json;
  } catch {
    return null;
  }
}

function leaseIdsForGrant(destRoot, grant_id) {
  const ids = new Set();
  const want = String(grant_id || "");
  if (!want) return ids;
  const log = journalPaths(destRoot).log;
  if (existsSync(log)) {
    for (const line of readFileSync(log, "utf8").split("\n")) {
      if (!line.trim()) continue;
      try {
        const j = JSON.parse(line);
        if (j.grant_id === want && j.last_lease_id) ids.add(String(j.last_lease_id));
      } catch {
        /* skip */
      }
    }
  }
  return ids;
}

function destHasOurLease(row, destRoot, grant_id) {
  if (!row?.last_lease_id) return false;
  return leaseIdsForGrant(destRoot, grant_id).has(String(row.last_lease_id));
}

function nextVersion(from) {
  return String((Number(from) || 0) + 1);
}

function bindParams(spec, { body, resource, lease_id, precondition }) {
  return spec.map((p) => {
    let value;
    if (p.source === "caller") {
      if (p.name !== "body") throw new Error("bad_params");
      value = body;
    } else if (p.source === "dest") value = resource;
    else if (p.source === "applier") value = lease_id;
    else if (p.source === "precondition") value = precondition;
    else throw new Error("bad_params");
    if (p.type === "int") {
      const n = Number(value);
      if (!Number.isInteger(n)) throw new Error("bad_params");
      return n;
    }
    return String(value);
  });
}

function withReturning(statement) {
  if (/\breturning\b/i.test(statement)) return statement;
  return `${statement} RETURNING resource, version, last_lease_id`;
}

function refuseSidecars(destRoot, dbName) {
  if (lstatSync(destRoot).isSymbolicLink()) return "symlink";
  if (!lstatSync(destRoot).isDirectory()) return "not_a_dir";
  for (const extra of [dbName, `${dbName}-wal`, `${dbName}-shm`, `${dbName}-journal`]) {
    const p = join(destRoot, extra);
    if (!existsSync(p)) continue;
    const st = lstatSync(p);
    if (st.isSymbolicLink()) return "symlink";
    if (st.isFile() && st.nlink > 1) return "hardlink";
  }
  return null;
}

function openDest(Database, slotRow) {
  const destRoot = slotRow.dest_root;
  const dbName = slotRow.db;
  const sidecar = refuseSidecars(destRoot, dbName);
  if (sidecar) {
    const err = new Error(sidecar);
    err.reason = sidecar;
    throw err;
  }
  let dirFd = null;
  try {
    if (process.platform !== "win32" && fsConstants.O_DIRECTORY && fsConstants.O_NOFOLLOW) {
      dirFd = openSync(destRoot, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW);
    }
  } catch (e) {
    const err = new Error("symlink");
    err.reason = "symlink";
    throw err;
  }
  const dbPath = join(destRoot, dbName);
  let db;
  try {
    db = new Database(dbPath, { timeout: SQL_BUSY_TIMEOUT_MS });
  } catch (e) {
    if (dirFd != null) closeSync(dirFd);
    if (isBusy(e)) {
      const err = new Error("busy");
      err.reason = "busy";
      throw err;
    }
    throw e;
  }
  if (dirFd != null) closeSync(dirFd);
  try {
    const ver = String(db.prepare("select sqlite_version() as v").get()?.v || "");
    if (!sqliteVersionAtLeast(ver)) {
      db.close();
      const err = new Error("sqlite_version");
      err.reason = "sqlite_version";
      throw err;
    }
    db.pragma(`busy_timeout = ${SQL_BUSY_TIMEOUT_MS}`);
    /* DELETE conversion is reliable because this connection is not held across applies. */
    db.pragma("journal_mode = DELETE");
    const modeRows = db.pragma("journal_mode");
    const mode = String(modeRows?.[0]?.journal_mode || "").toLowerCase();
    if (mode !== "delete") {
      db.close();
      const err = new Error("journal_mode");
      err.reason = "journal_mode";
      throw err;
    }
    /* Dest schema contract: version + last_lease_id on every destination table. */
    db.exec(DEST_SCHEMA_SQL);
  } catch (e) {
    try {
      db.close();
    } catch {
      /* closed */
    }
    if (e?.reason) throw e;
    if (isBusy(e)) {
      const err = new Error("busy");
      err.reason = "busy";
      throw err;
    }
    throw e;
  }
  return db;
}

function withDest(slotRow, fn) {
  const Database = loadSqlNative();
  if (!Database) {
    const err = new Error("no_sqlite");
    err.reason = "no_sqlite";
    throw err;
  }
  let db;
  try {
    db = openDest(Database, slotRow);
    return fn(db);
  } catch (e) {
    if (e?.reason) throw e;
    if (isBusy(e)) {
      const err = new Error("busy");
      err.reason = "busy";
      throw err;
    }
    throw e;
  } finally {
    try {
      db?.close();
    } catch {
      /* closed */
    }
  }
}

function readRow(db, resource) {
  return db.prepare("SELECT resource, body, version, last_lease_id FROM gas_effect WHERE resource = ?").get(resource) || null;
}

function hashDest(slotRow, resource) {
  try {
    return withDest(slotRow, (db) => {
      const row = readRow(db, resource);
      return {
        ok: true,
        reason: null,
        precondition: row ? String(row.version) : SQL_EMPTY,
        source: "applier",
        last_lease_id: row?.last_lease_id || null,
      };
    });
  } catch (e) {
    return { ok: false, reason: e?.reason || "io", precondition: null, source: null };
  }
}

function discriminate(row, expectedLease, expected) {
  if (row && expectedLease && String(row.last_lease_id || "") === String(expectedLease)) {
    return { ok: true, reason: null, status: APPLY_STATUS.applied, dest_hash: String(row.version) };
  }
  if (!row) {
    return { ok: false, reason: "not_found", status: null, dest_hash: SQL_EMPTY };
  }
  if (String(row.version) !== String(expected)) {
    return { ok: false, reason: "stale", status: APPLY_STATUS.stale, dest_hash: String(row.version) };
  }
  return { ok: false, reason: "unmatched", status: null, dest_hash: String(row.version) };
}

function resolveLock(slotRow, resource, grant_id, from) {
  return withDest(slotRow, (db) => {
    const row = readRow(db, resource);
    if (destHasOurLease(row, slotRow.dest_root, grant_id)) {
      return { ok: true, reason: null, status: APPLY_STATUS.applied, dest_hash: String(row.version) };
    }
    return discriminate(row, null, from);
  });
}

function reapLock(destRoot) {
  try {
    unlinkSync(journalPaths(destRoot).lock);
  } catch {
    /* gone */
  }
}

function handleExistingLock(slotRow, resource, grant_id, from, ttlMs) {
  const lockPath = journalPaths(slotRow.dest_root).lock;
  if (!existsSync(lockPath)) return { ok: true, reason: null };
  let st;
  try {
    st = lstatSync(lockPath);
  } catch {
    return { ok: true, reason: null };
  }
  const raw = readFileSync(lockPath, "utf8");
  const intent = parseLock(raw);
  if (!intent) return { ok: false, reason: "stale_lock" };
  const age = Date.now() - Number(st.mtimeMs || 0);
  const resolved = resolveLock(slotRow, resource, intent.grant_id, intent.from);
  if (resolved.ok && resolved.status === APPLY_STATUS.applied) {
    appendLeaf(slotRow.dest_root, {
      kind: "receipt",
      grant_id: intent.grant_id,
      slot: slotRow.slot,
      resource,
      from: intent.from,
      to: intent.to,
      dest_root: slotRow.dest_root,
      catalog_id: intent.catalog_id,
      last_lease_id: intent.last_lease_id,
      status: APPLY_STATUS.applied,
    });
    reapLock(slotRow.dest_root);
    if (intent.grant_id === grant_id) return { ...resolved, replay: true };
    return { ok: false, reason: "stale", status: APPLY_STATUS.stale };
  }
  if (age < ttlMs) return { ok: false, reason: "locked" };
  reapLock(slotRow.dest_root);
  if (intent.grant_id === grant_id && String(intent.from) === String(from)) return { ok: true, reason: null };
  return { ok: true, reason: null };
}

function runApply(slotRow, { resource, body, from, grant_id, lease_id, catalog_id, ttlMs }) {
  const destRoot = slotRow.dest_root;
  const lock = handleExistingLock(slotRow, resource, grant_id, from, ttlMs);
  if (lock.replay) return lock;
  if (!lock.ok) return lock;
  const to = nextVersion(from);
  const intent = {
    kind: "intent",
    grant_id,
    slot: slotRow.slot,
    resource,
    from: String(from),
    to,
    dest_root: destRoot,
    catalog_id,
    last_lease_id: lease_id,
  };
  const paths = journalPaths(destRoot);
  mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
  if (existsSync(paths.lock)) return { ok: false, reason: "locked" };
  writeFileSync(paths.lock, JSON.stringify(intent), { flag: "wx", mode: 0o600 });
  appendLeaf(destRoot, intent);
  let out;
  try {
    out = withDest(slotRow, (db) => {
      try {
        db.exec("BEGIN IMMEDIATE");
      } catch (e) {
        if (isBusy(e)) throw Object.assign(new Error("busy"), { reason: "busy" });
        throw e;
      }
      try {
        const existing = readRow(db, resource);
        if (destHasOurLease(existing, destRoot, grant_id)) {
          db.exec("COMMIT");
          return {
            ok: true,
            reason: null,
            status: APPLY_STATUS.applied,
            dest_hash: String(existing.version),
            source: "applier",
          };
        }
        const binds = bindParams(slotRow.params, {
          body,
          resource,
          lease_id,
          precondition: from,
        });
        let rows;
        try {
          rows = db.prepare(withReturning(slotRow.statement)).all(...binds);
        } catch (e) {
          if (isBusy(e)) throw Object.assign(new Error("busy"), { reason: "busy" });
          const msg = String(e?.message || "");
          if (/constraint/i.test(msg) || e?.code === "SQLITE_CONSTRAINT") {
            const after = readRow(db, resource);
            db.exec("COMMIT");
            return discriminate(after, lease_id, from);
          }
          throw e;
        }
        if (rows.length === 1) {
          db.exec("COMMIT");
          return {
            ok: true,
            reason: null,
            status: APPLY_STATUS.applied,
            dest_hash: String(rows[0].version),
            source: "applier",
          };
        }
        const after = readRow(db, resource);
        db.exec("COMMIT");
        return discriminate(after, lease_id, from);
      } catch (e) {
        try {
          db.exec("ROLLBACK");
        } catch {
          /* none */
        }
        throw e;
      }
    });
  } catch (e) {
    reapLock(destRoot);
    return { ok: false, reason: e?.reason || "io", status: e?.reason === "stale" ? APPLY_STATUS.stale : null };
  }
  if (out.ok) {
    appendLeaf(destRoot, {
      kind: "receipt",
      grant_id,
      slot: slotRow.slot,
      resource,
      from: String(from),
      to,
      dest_root: destRoot,
      catalog_id,
      last_lease_id: lease_id,
      status: APPLY_STATUS.applied,
    });
  } else {
    appendLeaf(destRoot, {
      kind: "receipt",
      grant_id,
      slot: slotRow.slot,
      resource,
      from: String(from),
      to,
      dest_root: destRoot,
      catalog_id,
      last_lease_id: lease_id,
      status: out.reason,
    });
  }
  reapLock(destRoot);
  return { ...out, source: "applier" };
}

function runResolve(slotRow, { resource, from, grant_id, catalog_id }) {
  try {
    const out = resolveLock(slotRow, resource, grant_id, from);
    if (out.ok) {
      appendLeaf(slotRow.dest_root, {
        kind: "receipt",
        grant_id,
        slot: slotRow.slot,
        resource,
        from: String(from),
        to: nextVersion(from),
        dest_root: slotRow.dest_root,
        catalog_id,
        last_lease_id: [...leaseIdsForGrant(slotRow.dest_root, grant_id)][0] || null,
        status: APPLY_STATUS.applied,
      });
    }
    reapLock(slotRow.dest_root);
    return { ...out, source: "applier" };
  } catch (e) {
    return { ok: false, reason: e?.reason || "io", source: "applier" };
  }
}

async function handle(req, res, ctx) {
  const url = String(req.url || "").split("?")[0];
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  let json = {};
  try {
    json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
  } catch (e) {
    sendJson(res, 400, { ok: false, reason: e?.message === "too_large" ? "too_large" : "invalid" });
    return;
  }
  if (rejectDestRoot(json)) {
    sendJson(res, 400, { ok: false, reason: "dest_root_not_allowed" });
    return;
  }
  if (rejectSqlText(json)) {
    sendJson(res, 400, { ok: false, reason: "sql_not_allowed" });
    return;
  }
  if (rejectLeaseId(json)) {
    sendJson(res, 400, { ok: false, reason: "last_lease_id_not_allowed" });
    return;
  }
  if (json.version != null) {
    sendJson(res, 400, { ok: false, reason: "version_not_allowed" });
    return;
  }
  if (url === "/ticket" || url.startsWith("/ticket")) {
    const slot = String(json.slot || "").trim();
    if (!ctx.slots.has(slot)) {
      sendJson(res, 403, { ok: false, reason: "unknown_slot" });
      return;
    }
    const issued = ctx.tickets.issue(slot);
    sendJson(res, issued.ok ? 200 : 403, issued);
    return;
  }
  if (url === "/revoke") {
    ctx.tickets.revoke(json.ticket);
    sendJson(res, 200, { ok: true });
    return;
  }
  const redeemed = ctx.tickets.redeem(json.ticket);
  if (!redeemed.ok) {
    sendJson(res, 401, { ok: false, reason: redeemed.reason });
    return;
  }
  const resource = String(json.resource || "").trim();
  if (!RESOURCE.test(resource)) {
    sendJson(res, 400, { ok: false, reason: "bad_dest" });
    return;
  }
  const slotFromBody = json.slot != null && String(json.slot).trim() !== "" ? String(json.slot).trim() : null;
  if (slotFromBody && slotFromBody !== redeemed.slot) {
    sendJson(res, 403, { ok: false, reason: "unknown_slot" });
    return;
  }
  const slotRow = ctx.slots.get(redeemed.slot);
  if (!slotRow) {
    sendJson(res, 403, { ok: false, reason: "unknown_slot" });
    return;
  }
  if (url === "/precondition") {
    const out = hashDest(slotRow, resource);
    sendJson(res, out.ok ? 200 : 400, out);
    return;
  }
  if (url === "/apply") {
    const from = json.from != null ? String(json.from) : String(json.precondition || SQL_EMPTY);
    const grant_id = String(json.grant_id || "").trim();
    const body = json.body == null ? "" : String(json.body);
    if (!grant_id) {
      sendJson(res, 400, { ok: false, reason: "invalid_grant" });
      return;
    }
    if (!redeemed.lease_id) {
      sendJson(res, 401, { ok: false, reason: "unknown_ticket" });
      return;
    }
    const out = runApply(slotRow, {
      resource,
      body,
      from,
      grant_id,
      lease_id: redeemed.lease_id,
      catalog_id: ctx.catalog_id,
      ttlMs: ctx.ttlMs,
    });
    const status =
      out.status === APPLY_STATUS.applied || out.status === APPLY_STATUS.stale ? out.status : null;
    sendJson(res, out.ok ? 200 : out.reason === "stale" ? 409 : out.reason === "busy" ? 503 : 400, {
      ok: Boolean(out.ok),
      reason: out.reason || null,
      status,
      source: out.source || "applier",
      dest_hash: out.dest_hash || null,
    });
    return;
  }
  if (url === "/resolve") {
    const out = runResolve(slotRow, {
      resource,
      from: String(json.from || SQL_EMPTY),
      grant_id: String(json.grant_id || ""),
      catalog_id: ctx.catalog_id,
    });
    sendJson(res, out.ok ? 200 : 400, out);
    return;
  }
  sendJson(res, 404, { ok: false, reason: "not_found" });
}

export async function startSqlApplier({ catalog, ttlMs = SQL_TICKET_TTL_MS } = {}) {
  if (!loadSqlNative()) return Promise.reject(new Error("no_sqlite"));
  /* One bad sql row throws here. Do not skip it into unknown_slot at apply. */
  const slots = sqlSlotsFromCatalog(catalog);
  /* Opens dest, prepare()s, closes. No handle is kept into listen/apply. */
  prepareCatalogStatements(slots);
  if (slots.size === 0) return Promise.reject(new Error("no_sql_slot"));
  const dir = join(tmpdir(), `gas-sql-run-${randomBytes(6).toString("hex")}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const registryPath = join(dir, "registry");
  writeRegistryFile(slots, registryPath);
  const catalog_id = catalogIdOf(registryPath);
  const tickets = new SqlTickets({ ttlMs });
  const ctx = { slots, registryPath, catalog_id, tickets, ttlMs };
  const path = ticketSockPath();
  if (process.platform !== "win32") {
    try {
      unlinkSync(path);
    } catch {
      /* fresh */
    }
  }
  const server = http.createServer((req, res) => {
    handle(req, res, ctx).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "applier_failed" });
    });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, () => {
      try {
        chmodSync(path, 0o600);
      } catch {
        /* win32 */
      }
      resolve({
        ticketSock: path,
        registryPath,
        catalog_id,
        close: () =>
          new Promise((done) => {
            server.close(() => {
              try {
                unlinkSync(path);
              } catch {
                /* gone */
              }
              done();
            });
          }),
      });
    });
  });
}

function sqlRequest(ticketSock, path, payload) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (sock.startsWith("http://") || sock.startsWith("https://")) {
      resolve({ ok: false, reason: "gateway_only" });
      return;
    }
    if (!sock) {
      resolve({ ok: false, reason: "no_sql_applier" });
      return;
    }
    const body = JSON.stringify(payload || {});
    const req = http.request(
      {
        socketPath: sock,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
        },
        timeout: 20_000,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            const json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
            resolve(json && typeof json === "object" ? json : { ok: false, reason: "io" });
          } catch {
            resolve({ ok: false, reason: "io" });
          }
        });
      },
    );
    req.on("error", () => resolve({ ok: false, reason: "no_sql_applier" }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_sql_applier" });
    });
    req.end(body);
  });
}

export function issueSqlTicket(ticketSock, slot) {
  return sqlRequest(ticketSock, "/ticket", { slot: String(slot || "") });
}

export function revokeSqlTicket(ticketSock, ticket) {
  return sqlRequest(ticketSock, "/revoke", { ticket: String(ticket || "") });
}

export function sqlApplierPrecondition(ticketSock, { ticket, resource, slot } = {}) {
  return sqlRequest(ticketSock, "/precondition", { ticket, resource, slot });
}

export function sqlApplierApply(ticketSock, args = {}) {
  return sqlRequest(ticketSock, "/apply", {
    ticket: args.ticket,
    resource: args.resource,
    slot: args.slot,
    from: args.from || args.precondition,
    grant_id: args.grant_id,
    body: args.body,
    dest_root: args.dest_root,
    destRoot: args.destRoot,
    sql: args.sql,
    statement: args.statement,
    query: args.query,
    text: args.text,
    version: args.version,
    last_lease_id: args.last_lease_id,
    lastLeaseId: args.lastLeaseId,
    lease_id: args.lease_id,
    leaseId: args.leaseId,
    db: args.db,
    dbPath: args.dbPath,
    dsn: args.dsn,
  });
}

export function sqlApplierResolve(ticketSock, args = {}) {
  return sqlRequest(ticketSock, "/resolve", {
    ticket: args.ticket,
    resource: args.resource,
    from: args.from,
    grant_id: args.grant_id,
  });
}

export function sqlApplierSock(env = process.env) {
  return String(env?.GATEWAY_SQL_APPLIER_SOCK || "").trim();
}
