// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SQL hop. Operator starts this process with a catalog. The catalog maps
// slot → named op (INSERT seed or UPDATE CAS) + param schema + dest_root.
// The unix-socket API accepts a slot index, a resource, and caller params —
// never statement text, never a DSN. sql/statement/query on the request is
// sql_not_allowed. dest_root/db/dsn is dest_root_not_allowed.
// Named ops: INSERT is seed-from-absent (from=0, version literal 1, no
// ON CONFLICT, no expected_version bind). UPDATE is CAS (version =
// version + 1 WHERE version = ?). RETURNING version must equal from+1;
// unmatched rolls back — the receipt is not rewritten to match.
//
// SQLite cannot put UPDATE … RETURNING in a CTE (RETURNING is not a
// subquery). Apply is one transaction: UPDATE … RETURNING, then SELECT
// version/last_lease_id (RETURNING is before AFTER triggers). SQLITE_BUSY is busy, not stale. The database is
// opened and closed per apply; that is what makes journal_mode=DELETE
// conversion reliable — do not hold a connection "for performance".
// Exception: prepare() at load opens each dest to validate the live
// schema, then closes before listen. That startup handle must not be
// kept, or the DELETE assertion races a second connection. A missing
// or renamed dest table is a startup failure (fail closed at deploy),
// not not_found mid-apply — unlike the file applier.
// Dest schema contract: the catalog statement names the table; every
// destination table has version and last_lease_id. Reads use that table,
// not a hardcoded gas_effect. CREATE, INSERT…SELECT, and ON CONFLICT are
// refused at load. Replay identity is ledger grant_id on gas_grant_receipt
// (resource-matched) in the same dest transaction as the named op — SQL
// has no dest to-hash. A leftover lock is a hint; unknown must not spend
// a grant. resource is a bound value, never an identifier. prepare() at
// load is the identifier check (SQLite is the parser). Sidecars are
// refused on a held dest dirfd before journal_mode=DELETE. AUDIT_DB is
// the same inode, not a string spelling. Nested dest_root is held-dirfd
// walk-up so a file grant cannot rewrite effects.sqlite.
// last_lease_id is an apply-scoped nonce (source: applier), not the
// reusable ticket, not a caller param, and not the replay key.
// RETURNING is appended when the prepared statement is not a reader —
// a quoted 'returning' literal is not a clause. Intent carries db so
// lock recovery opens the database that committed, not the caller's.
// Crash between link(lock) and unlink(tmp) is repairLockStaging before
// the hardlink sidecar check. destGrantApplied failures other than
// unmatched abort apply (symlink/busy), including a journal replaced
// after start.
// One bad catalog row refuses to start (not skip → unknown_slot).
// Same-uid is not a boundary.
// SQLite 3.35.0+ (RETURNING).
// With a broker (GAS_BROKER_PROXY_SOCKET), an apply runs only when the
// broker, asked immediately before the statement, confirms an sql grant for
// exactly this slot, resource, from and body whose publish and writer leases
// are live, and whose publish lease holds the very database, statement and
// parameters about to run: this process reads its own catalog, which can
// differ from the broker's. The ticket names the slot; it does not authorise the apply. The
// broker's check_id goes into the intent and the receipt. No answer is a no.
// A busy database is waited for before the broker is asked, never after: once
// it says yes, the apply runs at once or is asked about again. That wait, and
// every other one in this mode, leaves the event loop free, so no request
// holds back the broker's answer to another. An apply whose receipt is already
// in the database for this grant, resource, from and effect is reported as
// applied without asking: it writes nothing, and a lease that stopped since
// does not undo it.

import http from "node:http";
import { createHash, randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import {
  appendFileSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve as pathResolve } from "node:path";

import {
  assertCatalog,
  assertHeldCatalogDests,
  egressDestDigest,
  holdDestDir,
  isPinnedDestRoot,
  normalizeEgress,
  slotOnLease,
} from "./catalog.js";
import { APPLY_STATUS } from "./effect_grant.js";

const require = createRequire(import.meta.url);

export const SQL_TICKET_TTL_MS = 60 * 1000;
export const SQL_BUSY_TIMEOUT_MS = 5000;
const SQL_BUSY_POLL_MS = 25;
export const MIN_SQLITE_VERSION = "3.35.0";
export const SQL_EMPTY = "0";
export const SQL_DB_NAME = "effects.sqlite";
const JOURNAL_DIR = ".gas-sql-journal";
const SLOT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RESOURCE = /^[A-Za-z0-9._-]+$/;
const GRANT_ID = /^[a-f0-9]{8,64}$/;
const FROM_VERSION = /^\d{1,15}$/;

/** The effect an sql grant names: canonical JSON of { slot, resource, body }. */
export function sqlEffectId({ slot, resource, body }) {
  const payload = JSON.stringify({ slot: String(slot), resource: String(resource), body: String(body) });
  return `sha256:${createHash("sha256").update(payload).digest("hex")}`;
}
const DEST_TABLE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_BODY = 12 * 1024 * 1024;

export { slotOnLease };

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

export function destDbPath(destRoot, dbName = SQL_DB_NAME) {
  return pathResolve(String(destRoot || ""), String(dbName || SQL_DB_NAME));
}

function destDbHeldSameFile(destRoot, dbName, otherPath) {
  if (process.platform === "win32") return null;
  let dirFd = null;
  let destFd = null;
  let otherFd = null;
  try {
    dirFd = holdDestDir(destRoot);
    if (dirFd == null) return null;
    destFd = openSync(`/proc/self/fd/${dirFd}/${dbName}`, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    otherFd = openSync(String(otherPath), fsConstants.O_RDONLY);
    const dest = fstatSync(destFd);
    const other = fstatSync(otherFd);
    return dest.dev === other.dev && dest.ino === other.ino;
  } catch {
    return null;
  } finally {
    for (const fd of [otherFd, destFd, dirFd]) {
      if (fd == null) continue;
      try {
        closeSync(fd);
      } catch {
        /* closed */
      }
    }
  }
}

/** Startup: the SQL dest file must not be the ledger, under any name.
 *  Live dests compare inodes through a held dirfd. Path equality is only
 *  a pre-filter when the dest is not on disk yet. */
export function destIsAuditDb(destRoot, dbName = SQL_DB_NAME, env = process.env) {
  const raw = String(env?.AUDIT_DB || "").trim();
  if (!raw) return false;
  const held = destDbHeldSameFile(destRoot, dbName, raw);
  if (held != null) return held;
  const dest = destDbPath(destRoot, dbName);
  if (dest === pathResolve(raw)) return true;
  try {
    return dest === pathResolve(realpathSync(raw));
  } catch {
    return false;
  }
}

function destTableIdent(table, slot = "?") {
  const name = String(table || "");
  if (!DEST_TABLE.test(name) || name.toLowerCase() === "gas_grant_receipt" || /^sqlite_/i.test(name)) {
    throw new Error(`catalog sql table (${slot})`);
  }
  return name;
}

function tableFromStatement(statement, slot) {
  const text = String(statement || "").trim();
  const m = text.match(/^(?:insert\s+into|update)\s+([A-Za-z_][A-Za-z0-9_]*)\b/i);
  if (!m) throw new Error(`catalog sql table (${slot})`);
  return destTableIdent(m[1], slot);
}

function assertBoundStatement(statement, params, slot) {
  const text = String(statement || "").trim();
  if (!text) throw new Error(`catalog sql empty (${slot})`);
  if (text.includes(";") || /--|\/\*/.test(text)) throw new Error(`catalog sql hygiene (${slot})`);
  if (!/^(insert|update)\b/i.test(text)) throw new Error(`catalog sql not_update (${slot})`);
  if (/\b(create|drop|alter|grant|revoke|attach|detach)\b/i.test(text)) {
    throw new Error(`catalog sql hygiene (${slot})`);
  }
  if (/^insert\b/i.test(text) && /\bselect\b/i.test(text)) {
    throw new Error(`catalog sql multi_row (${slot})`);
  }
  if (/\bon\s+conflict\b/i.test(text)) throw new Error(`catalog sql on_conflict (${slot})`);
  if (/^update\b/i.test(text) && !/\bwhere\b/i.test(text)) {
    throw new Error(`catalog sql where (${slot})`);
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
  if (/^insert\b/i.test(text)) {
    if (sources.has("precondition")) throw new Error(`catalog sql insert expected_version (${slot})`);
    if (!/\bvalues\s*\(\s*\?\s*,\s*\?\s*,\s*1\s*,\s*\?\s*\)/i.test(text)) {
      throw new Error(`catalog sql insert version (${slot})`);
    }
  }
  if (/^update\b/i.test(text)) {
    if (!/version\s*=\s*version\s*\+\s*1/i.test(text)) {
      throw new Error(`catalog sql version increment (${slot})`);
    }
    const wherePart = text.match(/\bwhere\b([\s\S]*)$/i)?.[1] || "";
    if (!sources.has("precondition") || !/version\s*=\s*\?/i.test(wherePart)) {
      throw new Error(`catalog sql expected_version (${slot})`);
    }
  }
  tableFromStatement(text, slot);
  return text;
}

export function sqlSlotsFromCatalog(catalog, env = process.env) {
  assertCatalog(catalog);
  const slots = new Map();
  for (const row of catalog.rows) {
    for (const item of normalizeEgress(row.egress)) {
      if (item.audience !== "sql") continue;
      if (!SLOT.test(item.slot) || !isPinnedDestRoot(item.dest_root)) {
        throw new Error(`catalog sql slot ${item.slot || "?"} dest_root must be absolute`);
      }
      const statement = assertBoundStatement(item.statement, item.params, item.slot);
      const table = tableFromStatement(statement, item.slot);
      const db = item.db || SQL_DB_NAME;
      if (destIsAuditDb(item.dest_root, db, env)) {
        throw new Error(`catalog sql dest is AUDIT_DB (${item.slot})`);
      }
      if (slots.has(item.slot)) throw new Error(`duplicate sql slot ${item.slot}`);
      slots.set(item.slot, {
        slot: item.slot,
        dest_root: item.dest_root,
        db,
        statement,
        table,
        params: item.params,
        op: /^insert\b/i.test(statement) ? "insert" : "update",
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

/** Applier-owned oracle. Unique grant_id; same transaction as the dest write. */
export const GRANT_RECEIPT_SQL = `CREATE TABLE IF NOT EXISTS gas_grant_receipt (
  grant_id TEXT PRIMARY KEY NOT NULL,
  resource TEXT NOT NULL,
  from_version TEXT NOT NULL,
  to_version TEXT NOT NULL,
  effect_id TEXT
)`;

/** A receipt table made before `effect_id` gains it with the next receipt; earlier rows have none. */
function ensureReceiptEffect(db) {
  const has = db.pragma("table_info(gas_grant_receipt)").some((c) => c.name === "effect_id");
  if (!has) db.exec("ALTER TABLE gas_grant_receipt ADD COLUMN effect_id TEXT");
}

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
    db.exec(GRANT_RECEIPT_SQL);
  } finally {
    db.close();
  }
}

function sqliteBindCount(stmt, statement) {
  if (Number.isInteger(stmt.parameterCount)) return stmt.parameterCount;
  return (String(statement).match(/\?/g) || []).length;
}

function sqlitePathThroughDir(dirFd, destRoot, dbName) {
  if (dirFd == null) return join(destRoot, dbName);
  return `/proc/self/fd/${dirFd}/${dbName}`;
}

function closeFd(fd) {
  if (fd == null) return;
  try {
    closeSync(fd);
  } catch {
    /* closed */
  }
}

function holdOrThrow(destRoot, slot) {
  try {
    return holdDestDir(destRoot);
  } catch (e) {
    if (e?.code === "ENOENT") throw new Error(`catalog sql dest missing (${slot})`);
    if (e?.code === "ENOTDIR") throw new Error(`catalog sql dest not_a_dir (${slot})`);
    throw new Error(`catalog sql dest symlink (${slot})`);
  }
}

/** Live dest prepare at load, then close. Sidecars are refused on the held
 *  dest dirfd before Database() / journal_mode=DELETE. Do not keep this
 *  connection. */
export function prepareCatalogStatements(slots, Database = loadSqlNative(), env = process.env) {
  if (!Database) throw new Error("no_sqlite");
  for (const [slot, row] of slots) {
    let dirFd = null;
    let db;
    try {
      dirFd = holdOrThrow(row.dest_root, slot);
      repairLockStaging(dirFd, row.dest_root);
      const sidecar = refuseSidecarsHeld(dirFd, row.dest_root, row.db);
      if (sidecar) throw new Error(`catalog sql dest ${sidecar} (${slot})`);
      if (destIsAuditDb(row.dest_root, row.db, env)) {
        throw new Error(`catalog sql dest is AUDIT_DB (${slot})`);
      }
      try {
        db = new Database(sqlitePathThroughDir(dirFd, row.dest_root, row.db), {
          timeout: SQL_BUSY_TIMEOUT_MS,
          fileMustExist: true,
        });
      } catch (e) {
        if (String(e?.message || e).startsWith("catalog sql")) throw e;
        throw new Error(`catalog sql dest missing (${slot})`);
      }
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
      const table = destTableIdent(row.table, slot);
      try {
        db.prepare(`SELECT resource, body, version, last_lease_id FROM ${table} WHERE resource = ?`);
      } catch {
        throw new Error(`catalog sql dest schema (${slot})`);
      }
    } finally {
      try {
        db?.close();
      } catch {
        /* closed */
      }
      closeFd(dirFd);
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

function ticketSockPath(dir) {
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\gas-sql-${randomBytes(8).toString("hex")}`;
  }
  return join(dir, "applier.sock");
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

const TICKET_KEYS = new Set(["slot"]);
const REVOKE_KEYS = new Set(["ticket"]);
const PRECONDITION_KEYS = new Set(["ticket", "resource", "slot"]);
const APPLY_KEYS = new Set(["ticket", "resource", "slot", "from", "precondition", "grant_id", "body"]);
const RESOLVE_KEYS = new Set(["ticket", "resource", "slot", "from", "grant_id"]);

function unexpectedFields(json, allowed) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return true;
  return Object.keys(json).some((key) => !allowed.has(key));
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

function isConstraint(err) {
  return err?.code === "SQLITE_CONSTRAINT" || /constraint/i.test(String(err?.message || ""));
}

function journalPaths(destRoot) {
  const dir = join(destRoot, JOURNAL_DIR);
  return { dir, log: join(dir, "log"), lock: join(dir, "lock") };
}

function journalRelPath(dirFd, rel) {
  return `/proc/self/fd/${dirFd}/${rel}`;
}

function isNoFollowLink(err) {
  return err?.code === "ELOOP" || err?.code === "EPERM";
}

/** Hold dest and journal dir without following. Refuse a symlink journal/log/lock. */
function holdJournalDir(destRoot) {
  const paths = journalPaths(destRoot);
  if (process.platform === "win32" || fsConstants.O_NOFOLLOW == null) {
    if (existsSync(paths.dir)) {
      const st = lstatSync(paths.dir);
      if (st.isSymbolicLink()) throw reasonError("symlink");
      if (!st.isDirectory()) throw reasonError("not_a_dir");
    } else {
      mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
    }
    for (const extra of ["log", "lock"]) {
      const p = join(paths.dir, extra);
      if (!existsSync(p)) continue;
      const st = lstatSync(p);
      if (st.isSymbolicLink()) throw reasonError("symlink");
      if (st.isFile() && st.nlink > 1) throw reasonError("hardlink");
    }
    return { destFd: null, journalFd: null, paths };
  }
  let destFd = null;
  let journalFd = null;
  try {
    destFd = holdDestDir(destRoot);
    if (destFd == null) throw reasonError("io");
    try {
      journalFd = openSync(
        journalRelPath(destFd, JOURNAL_DIR),
        fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
      );
    } catch (e) {
      if (isNoFollowLink(e)) throw reasonError("symlink");
      if (e?.code !== "ENOENT") throw e;
      try {
        mkdirSync(journalRelPath(destFd, JOURNAL_DIR), { mode: 0o700 });
      } catch (mk) {
        if (mk?.code !== "EEXIST") throw mk;
      }
      try {
        journalFd = openSync(
          journalRelPath(destFd, JOURNAL_DIR),
          fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
        );
      } catch (e2) {
        if (isNoFollowLink(e2)) throw reasonError("symlink");
        throw e2;
      }
    }
    for (const extra of ["log", "lock"]) {
      let fd = null;
      try {
        fd = openSync(journalRelPath(journalFd, extra), fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
        if (fstatSync(fd).nlink > 1) throw reasonError("hardlink");
      } catch (e) {
        if (e?.code === "ENOENT") continue;
        if (isNoFollowLink(e)) throw reasonError("symlink");
        if (e?.reason) throw e;
        throw e;
      } finally {
        closeFd(fd);
      }
    }
    return { destFd, journalFd, paths };
  } catch (e) {
    closeFd(journalFd);
    closeFd(destFd);
    throw e;
  }
}

function closeJournal(held) {
  closeFd(held?.journalFd);
  closeFd(held?.destFd);
}

function appendLeaf(destRoot, leaf) {
  const held = holdJournalDir(destRoot);
  try {
    const line = `${JSON.stringify(leaf)}\n`;
    if (held.journalFd == null) {
      appendFileSync(held.paths.log, line, { mode: 0o600 });
      return;
    }
    const fd = openSync(
      journalRelPath(held.journalFd, "log"),
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_APPEND | fsConstants.O_NOFOLLOW,
      0o600,
    );
    try {
      writeSync(fd, line);
    } finally {
      closeSync(fd);
    }
  } finally {
    closeJournal(held);
  }
}

function parseLock(raw) {
  try {
    const json = JSON.parse(String(raw || ""));
    if (!json || json.kind !== "intent") return null;
    if (!json.grant_id || json.from == null || json.to == null) return null;
    if (!GRANT_ID.test(String(json.grant_id))) return null;
    if (json.db != null && !DB_BASENAME.test(String(json.db))) return null;
    return json;
  } catch {
    return null;
  }
}

function grantReceipt(db, grant_id) {
  const want = String(grant_id || "");
  if (!GRANT_ID.test(want)) return null;
  return (
    db.prepare("SELECT * FROM gas_grant_receipt WHERE grant_id = ?").get(want) ||
    null
  );
}

function destGrantApplied(slotRow, grant_id) {
  try {
    return withDest(slotRow, (db) => {
      const rec = grantReceipt(db, grant_id);
      if (rec) {
        return {
          ok: true,
          reason: null,
          status: APPLY_STATUS.applied,
          dest_hash: String(rec.to_version),
          resource: rec.resource,
          from: rec.from_version,
          effect_id: rec.effect_id ?? null,
        };
      }
      return { ok: false, reason: "unmatched", status: null };
    });
  } catch (e) {
    return { ok: false, reason: e?.reason || "io", status: null };
  }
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

function returningStatement(db, statement) {
  const stmt = db.prepare(statement);
  if (stmt.reader) return statement;
  return `${statement} RETURNING resource, version, last_lease_id`;
}

const DB_BASENAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.sqlite$/;
const LOCK_STAGING = /^\.lock\.[a-f0-9]{16}$/;

function lockDestRow(slotRow, intent) {
  const db = String(intent?.db || "").trim();
  if (!DB_BASENAME.test(db)) return slotRow;
  return { ...slotRow, db };
}

function dropLockStaging(journal) {
  let names;
  try {
    names = readdirSync(journal);
  } catch {
    return;
  }
  let lockSt;
  try {
    lockSt = lstatSync(join(journal, "lock"));
  } catch {
    return;
  }
  if (!lockSt.isFile()) return;
  for (const name of names) {
    if (!LOCK_STAGING.test(name)) continue;
    const p = join(journal, name);
    let st;
    try {
      st = lstatSync(p);
    } catch {
      continue;
    }
    if (!st.isFile() || st.dev !== lockSt.dev || st.ino !== lockSt.ino) continue;
    try {
      unlinkSync(p);
    } catch {
      /* still nlink>1; sidecar refuse will fail closed */
    }
  }
}

/** Crash between link(lock) and unlink(tmp) leaves nlink 2. Drop the
 *  staging name so startup hardlink refuse is not a manual cleanup. */
function repairLockStaging(dirFd, destRoot) {
  if (dirFd != null) {
    let journalFd = null;
    try {
      journalFd = openSync(
        journalRelPath(dirFd, JOURNAL_DIR),
        fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW,
      );
    } catch {
      return;
    }
    try {
      dropLockStaging(`/proc/self/fd/${journalFd}`);
    } finally {
      closeFd(journalFd);
    }
    return;
  }
  dropLockStaging(join(destRoot, JOURNAL_DIR));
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
  const journal = join(destRoot, JOURNAL_DIR);
  if (!existsSync(journal)) return null;
  const dirSt = lstatSync(journal);
  if (dirSt.isSymbolicLink()) return "symlink";
  if (!dirSt.isDirectory()) return "not_a_dir";
  for (const extra of ["log", "lock"]) {
    const p = join(journal, extra);
    if (!existsSync(p)) continue;
    const st = lstatSync(p);
    if (st.isSymbolicLink()) return "symlink";
    if (st.isFile() && st.nlink > 1) return "hardlink";
  }
  return null;
}

/** Sidecars relative to a held dest dirfd. Path lstat is the win32 fallback.
 *  Journal dir nlink is not a hardlink (`.` / `..`). */
function refuseSidecarsHeld(dirFd, destRoot, dbName) {
  if (dirFd == null) return refuseSidecars(destRoot, dbName);
  const extras = [
    { name: dbName, file: true },
    { name: `${dbName}-wal`, file: true },
    { name: `${dbName}-shm`, file: true },
    { name: `${dbName}-journal`, file: true },
    { name: JOURNAL_DIR, file: false },
    { name: `${JOURNAL_DIR}/log`, file: true },
    { name: `${JOURNAL_DIR}/lock`, file: true },
  ];
  for (const extra of extras) {
    let fd = null;
    try {
      fd = openSync(journalRelPath(dirFd, extra.name), fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
      const st = fstatSync(fd);
      if (extra.file && st.nlink > 1) return "hardlink";
    } catch (e) {
      if (e?.code === "ENOENT") continue;
      if (isNoFollowLink(e)) return "symlink";
      try {
        const st = lstatSync(journalRelPath(dirFd, extra.name));
        if (st.isSymbolicLink()) return "symlink";
        if (extra.file && st.isFile() && st.nlink > 1) return "hardlink";
      } catch {
        continue;
      }
    } finally {
      closeFd(fd);
    }
  }
  return null;
}

function reasonError(reason) {
  const err = new Error(reason);
  err.reason = reason;
  return err;
}

/** `slotRow.busyMs` is how long SQLite blocks on another connection's lock. */
function openDest(Database, slotRow) {
  const busyMs = slotRow.busyMs ?? SQL_BUSY_TIMEOUT_MS;
  const destRoot = slotRow.dest_root;
  const dbName = slotRow.db;
  let dirFd = null;
  try {
    dirFd = holdDestDir(destRoot);
  } catch (e) {
    throw reasonError(e?.code === "ENOENT" ? "io" : e?.code === "ENOTDIR" ? "not_a_dir" : "symlink");
  }
  repairLockStaging(dirFd, destRoot);
  const sidecar = refuseSidecarsHeld(dirFd, destRoot, dbName);
  if (sidecar) {
    closeFd(dirFd);
    throw reasonError(sidecar);
  }
  let db;
  try {
    db = new Database(sqlitePathThroughDir(dirFd, destRoot, dbName), {
      timeout: busyMs,
      fileMustExist: true,
    });
  } catch (e) {
    closeFd(dirFd);
    if (isBusy(e)) throw reasonError("busy");
    throw e;
  }
  try {
    const ver = String(db.prepare("select sqlite_version() as v").get()?.v || "");
    if (!sqliteVersionAtLeast(ver)) {
      throw reasonError("sqlite_version");
    }
    db.pragma(`busy_timeout = ${busyMs}`);
    /* DELETE conversion is reliable because this connection is not held across applies.
     * Sidecars were refused on the held dirfd before this connection existed. */
    db.pragma("journal_mode = DELETE");
    const modeRows = db.pragma("journal_mode");
    const mode = String(modeRows?.[0]?.journal_mode || "").toLowerCase();
    if (mode !== "delete") throw reasonError("journal_mode");
    /* Dest table is validated at load prepare, not created here. Receipt
     * table is applier-owned. */
    db.exec(GRANT_RECEIPT_SQL);
  } catch (e) {
    try {
      db.close();
    } catch {
      /* closed */
    }
    closeFd(dirFd);
    if (e?.reason) throw e;
    if (isBusy(e)) throw reasonError("busy");
    throw e;
  }
  return { db, dirFd };
}

function withDest(slotRow, fn) {
  const Database = loadSqlNative();
  if (!Database) throw reasonError("no_sqlite");
  let opened;
  try {
    opened = openDest(Database, slotRow);
    return fn(opened.db);
  } catch (e) {
    if (e?.reason) throw e;
    if (isBusy(e)) throw reasonError("busy");
    throw e;
  } finally {
    try {
      opened?.db?.close();
    } catch {
      /* closed */
    }
    closeFd(opened?.dirFd);
  }
}

/** Whether a write could commit now: no other connection reads or writes. */
function destFree(slotRow) {
  try {
    return withDest(slotRow, (db) => {
      db.exec("BEGIN EXCLUSIVE");
      db.exec("ROLLBACK");
      return { ok: true, reason: null };
    });
  } catch (e) {
    return { ok: false, reason: e?.reason || "io", status: null, source: "applier" };
  }
}

/** Repeat `attempt` while the database is busy, for as long as SQLite would wait. */
async function whileBusy(attempt) {
  const deadline = Date.now() + SQL_BUSY_TIMEOUT_MS;
  for (;;) {
    const out = await attempt();
    if (out.reason !== "busy" || Date.now() >= deadline) return out;
    await new Promise((resolve) => setTimeout(resolve, SQL_BUSY_POLL_MS));
  }
}

function readRow(db, slotRow, resource) {
  const table = destTableIdent(slotRow.table, slotRow.slot);
  return (
    db.prepare(`SELECT resource, body, version, last_lease_id FROM ${table} WHERE resource = ?`).get(resource) || null
  );
}

function hashDest(slotRow, resource) {
  try {
    return withDest(slotRow, (db) => {
      const row = readRow(db, slotRow, resource);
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

function discriminate(row, expected) {
  if (!row) {
    return { ok: false, reason: "not_found", status: null, dest_hash: SQL_EMPTY };
  }
  if (String(row.version) !== String(expected)) {
    return { ok: false, reason: "stale", status: APPLY_STATUS.stale, dest_hash: String(row.version) };
  }
  return { ok: false, reason: "unmatched", status: null, dest_hash: String(row.version) };
}

function reapLock(destRoot) {
  try {
    unlinkSync(journalPaths(destRoot).lock);
  } catch {
    /* gone */
  }
}

/** Complete bytes, fsync, then link into the lock name. Crash between
 *  create and write cannot leave an empty lock inode. Journal names are
 *  opened O_NOFOLLOW on a held dest dir. */
function writeLockExclusive(destRoot, payload) {
  const held = holdJournalDir(destRoot);
  const body = JSON.stringify(payload);
  try {
    if (held.journalFd == null) {
      try {
        writeFileSync(held.paths.lock, body, { flag: "wx", mode: 0o600 });
        return { ok: true };
      } catch (e) {
        if (e?.code === "EEXIST") return { ok: false, reason: "locked" };
        throw e;
      }
    }
    const tmpName = `.lock.${randomBytes(8).toString("hex")}`;
    const tmp = journalRelPath(held.journalFd, tmpName);
    const lock = journalRelPath(held.journalFd, "lock");
    const fd = openSync(tmp, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW, 0o600);
    try {
      writeSync(fd, body);
      try {
        fsyncSync(fd);
      } catch {
        /* some platforms */
      }
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(tmp, lock);
    } catch (e) {
      try {
        unlinkSync(tmp);
      } catch {
        /* tmp */
      }
      if (e?.code === "EEXIST") return { ok: false, reason: "locked" };
      throw e;
    }
    try {
      unlinkSync(tmp);
    } catch {
      /* tmp */
    }
    return { ok: true };
  } finally {
    closeJournal(held);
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
  if (st.isSymbolicLink()) return { ok: false, reason: "symlink" };
  const raw = readFileSync(lockPath, "utf8");
  const intent = parseLock(raw);
  const age = Date.now() - Number(st.mtimeMs || 0);
  if (!intent) {
    if (age < ttlMs) return { ok: false, reason: "stale_lock" };
    reapLock(slotRow.dest_root);
    return { ok: true, reason: null };
  }
  const lockResource = intent.resource || resource;
  const resolved = destGrantApplied(lockDestRow(slotRow, intent), intent.grant_id);
  if (resolved.ok && resolved.status === APPLY_STATUS.applied) {
    appendLeaf(slotRow.dest_root, {
      kind: "receipt",
      grant_id: intent.grant_id,
      slot: intent.slot || slotRow.slot,
      resource: lockResource,
      from: intent.from,
      to: intent.to,
      dest_root: slotRow.dest_root,
      db: intent.db,
      catalog_id: intent.catalog_id,
      last_lease_id: intent.last_lease_id,
      status: APPLY_STATUS.applied,
    });
    reapLock(slotRow.dest_root);
    if (intent.grant_id === grant_id) return { ...resolved, replay: true };
    return { ok: true, reason: null };
  }
  if (!resolved.ok && resolved.reason && resolved.reason !== "unmatched") {
    return resolved;
  }
  if (age < ttlMs) return { ok: false, reason: "locked" };
  reapLock(slotRow.dest_root);
  void from;
  return { ok: true, reason: null };
}

function receiptMatchesResource(rec, resource) {
  return rec && rec.resource === resource;
}

function runApply(slotRow, { resource, body, from, grant_id, lease_id, catalog_id, ttlMs, check_id = null }) {
  const checked = check_id ? { check_id } : {};
  const destRoot = slotRow.dest_root;
  if (slotRow.op === "insert" && String(from) !== SQL_EMPTY) {
    return { ok: false, reason: "unmatched", status: null, source: "applier" };
  }
  const already = destGrantApplied(slotRow, grant_id);
  if (already.ok && already.status === APPLY_STATUS.applied) {
    if (!receiptMatchesResource(already, resource)) {
      return { ok: false, reason: "unmatched", status: null, source: "applier" };
    }
    const own = readOwnLock(slotRow, grant_id);
    if (own?.ours) {
      return runResolve(slotRow, { resource, from: String(from), grant_id, catalog_id });
    }
    return already;
  }
  if (!already.ok && already.reason && already.reason !== "unmatched") {
    return { ...already, source: "applier" };
  }
  const lock = handleExistingLock(slotRow, resource, grant_id, from, ttlMs);
  if (lock.replay) {
    if (!receiptMatchesResource(lock, resource)) {
      return { ok: false, reason: "unmatched", status: null, source: "applier" };
    }
    return lock;
  }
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
    db: slotRow.db,
    catalog_id,
    last_lease_id: lease_id,
    ...checked,
  };
  let locked;
  try {
    locked = writeLockExclusive(destRoot, intent);
  } catch (e) {
    return { ok: false, reason: e?.reason || "io", status: null, source: "applier" };
  }
  if (!locked.ok) return locked;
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
        const prior = grantReceipt(db, grant_id);
        if (prior) {
          db.exec("COMMIT");
          if (!receiptMatchesResource(prior, resource)) {
            return { ok: false, reason: "unmatched", status: null };
          }
          return {
            ok: true,
            reason: null,
            status: APPLY_STATUS.applied,
            dest_hash: String(prior.to_version),
            source: "applier",
          };
        }
        ensureReceiptEffect(db);
        try {
          db.prepare(
            "INSERT INTO gas_grant_receipt (grant_id, resource, from_version, to_version, effect_id) VALUES (?, ?, ?, ?, ?)",
          ).run(grant_id, resource, String(from), String(to), sqlEffectId({ slot: slotRow.slot, resource, body }));
        } catch (e) {
          if (isConstraint(e) && grantReceipt(db, grant_id)) {
            db.exec("COMMIT");
            const rec = grantReceipt(db, grant_id);
            if (!receiptMatchesResource(rec, resource)) {
              return { ok: false, reason: "unmatched", status: null };
            }
            return {
              ok: true,
              reason: null,
              status: APPLY_STATUS.applied,
              dest_hash: String(rec.to_version),
              source: "applier",
            };
          }
          throw e;
        }
        const binds = bindParams(slotRow.params, {
          body,
          resource,
          lease_id,
          precondition: from,
        });
        let rows;
        try {
          rows = db.prepare(returningStatement(db, slotRow.statement)).all(...binds);
        } catch (e) {
          if (isBusy(e)) throw Object.assign(new Error("busy"), { reason: "busy" });
          if (isConstraint(e)) throw Object.assign(new Error("cas"), { reason: "cas" });
          throw e;
        }
        if (rows.length === 1) {
          const ver = String(rows[0].version);
          if (ver !== String(to)) {
            throw Object.assign(new Error("unmatched"), { reason: "unmatched" });
          }
          const finalRow = readRow(db, slotRow, resource);
          if (
            !finalRow ||
            String(finalRow.version) !== String(to) ||
            String(finalRow.last_lease_id || "") !== String(lease_id || "")
          ) {
            throw Object.assign(new Error("unmatched"), { reason: "unmatched" });
          }
          db.exec("COMMIT");
          return {
            ok: true,
            reason: null,
            status: APPLY_STATUS.applied,
            dest_hash: String(finalRow.version),
            source: "applier",
          };
        }
        if (rows.length > 1) {
          throw Object.assign(new Error("unmatched"), { reason: "unmatched" });
        }
        throw Object.assign(new Error("cas"), { reason: "cas" });
      } catch (e) {
        try {
          db.exec("ROLLBACK");
        } catch {
          /* none */
        }
        if (e?.reason === "cas") {
          return discriminate(readRow(db, slotRow, resource), from);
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
      ...checked,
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
      ...checked,
    });
  }
  reapLock(destRoot);
  return { ...out, source: "applier" };
}

function readOwnLock(slotRow, grant_id) {
  const lockPath = journalPaths(slotRow.dest_root).lock;
  if (!existsSync(lockPath)) return null;
  try {
    if (lstatSync(lockPath).isSymbolicLink()) return { invalid: true };
  } catch {
    return null;
  }
  const intent = parseLock(readFileSync(lockPath, "utf8"));
  if (!intent) return { invalid: true };
  if (intent.grant_id !== grant_id) return { foreign: true, intent };
  return { ours: true, intent };
}

function runResolve(slotRow, { resource, from, grant_id, catalog_id }) {
  if (!GRANT_ID.test(grant_id) || !FROM_VERSION.test(from)) {
    return { ok: false, reason: "usage", source: "applier" };
  }
  try {
    const lock = readOwnLock(slotRow, grant_id);
    if (lock?.invalid) return { ok: false, reason: "stale_lock", source: "applier" };
    const applied = destGrantApplied(slotRow, grant_id);
    if (applied.ok && applied.status === APPLY_STATUS.applied) {
      if (!receiptMatchesResource(applied, resource)) {
        return { ok: false, reason: "unmatched", status: null, source: "applier" };
      }
      if (lock?.ours) {
        appendLeaf(slotRow.dest_root, {
          kind: "receipt",
          grant_id: lock.intent.grant_id,
          slot: lock.intent.slot || slotRow.slot,
          resource: lock.intent.resource || resource,
          from: lock.intent.from,
          to: lock.intent.to,
          dest_root: slotRow.dest_root,
          db: lock.intent.db,
          catalog_id: lock.intent.catalog_id || catalog_id,
          last_lease_id: lock.intent.last_lease_id,
          status: APPLY_STATUS.applied,
        });
        reapLock(slotRow.dest_root);
      }
      return { ...applied, source: "applier" };
    }
    if (slotRow.busyMs === 0 && applied.reason === "busy") {
      return { ok: false, reason: "busy", source: "applier" };
    }
    if (lock?.ours) {
      return { ok: false, reason: "stale_lock", source: "applier" };
    }
    if (lock?.foreign) {
      return { ok: false, reason: "locked", source: "applier" };
    }
    const hashed = hashDest(slotRow, resource);
    if (!hashed.ok) return { ...hashed, source: "applier" };
    /* Dest observation is not the caller's `from`. Lock and receipt are
     * the resolve oracles; unmatched means this grant did not land. */
    return { ok: false, reason: "unmatched", dest_hash: hashed.precondition, source: "applier" };
  } catch (e) {
    return { ok: false, reason: e?.reason || "io", source: "applier" };
  }
}

/** Without a broker, yes. With one, its answer; no answer is a no. */
async function brokerAllows(ctx, check) {
  if (!ctx.broker) return { ok: true, reason: null, check_id: null };
  let answer;
  try {
    answer = await ctx.broker({ op: "sql.check", ...check });
  } catch {
    return { ok: false, reason: "broker_unavailable" };
  }
  if (!answer?.ok) return { ok: false, reason: answer?.error || "broker_refused" };
  return { ok: true, reason: null, check_id: answer.check_id ?? null };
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
  const route =
    url === "/ticket" || url.startsWith("/ticket")
      ? "/ticket"
      : url === "/revoke"
        ? "/revoke"
        : url === "/precondition"
          ? "/precondition"
          : url === "/apply"
            ? "/apply"
            : url === "/resolve"
              ? "/resolve"
              : null;
  const allowed =
    route === "/ticket"
      ? TICKET_KEYS
      : route === "/revoke"
        ? REVOKE_KEYS
        : route === "/precondition"
          ? PRECONDITION_KEYS
          : route === "/apply"
            ? APPLY_KEYS
            : route === "/resolve"
              ? RESOLVE_KEYS
              : null;
  if (allowed && unexpectedFields(json, allowed)) {
    sendJson(res, 400, { ok: false, reason: "dest_root_not_allowed" });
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
  const slot = ctx.slots.get(redeemed.slot);
  if (!slot) {
    sendJson(res, 403, { ok: false, reason: "unknown_slot" });
    return;
  }
  const slotRow = ctx.broker ? { ...slot, busyMs: 0 } : slot;
  const waited = ctx.broker ? whileBusy : (attempt) => attempt();
  if (url === "/precondition") {
    const out = await waited(() => hashDest(slotRow, resource));
    sendJson(res, out.ok ? 200 : 400, out);
    return;
  }
  if (url === "/apply") {
    const from = json.from != null ? String(json.from) : String(json.precondition || SQL_EMPTY);
    const grant_id = String(json.grant_id || "").trim();
    const body = json.body == null ? "" : String(json.body);
    if (!GRANT_ID.test(grant_id) || !FROM_VERSION.test(from)) {
      sendJson(res, 400, { ok: false, reason: "usage" });
      return;
    }
    if (!redeemed.lease_id) {
      sendJson(res, 401, { ok: false, reason: "unknown_ticket" });
      return;
    }
    const effect_id = sqlEffectId({ slot: redeemed.slot, resource, body });
    let refused = null;
    const out = await waited(async () => {
      if (ctx.broker) {
        const done = destGrantApplied(slotRow, grant_id);
        if (done.ok && done.resource === resource && done.from === from && done.effect_id === effect_id) {
          // Reports and clears a leftover lock; it never runs the statement.
          return runResolve(slotRow, { resource, from, grant_id, catalog_id: ctx.catalog_id });
        }
        const free = destFree(slotRow);
        if (!free.ok) return free;
      }
      const check = await brokerAllows(ctx, {
        grant_id,
        slot: redeemed.slot,
        resource,
        from,
        effect_id,
        // Of the row runApply is given below, not of a second lookup.
        dest_digest: egressDestDigest({ ...slotRow, audience: "sql" }),
      });
      if (!check.ok) {
        refused = check.reason;
        return { ok: false, reason: null };
      }
      // Nothing awaits between the broker's answer and the statement, and a
      // database taken since then is busy at once.
      return runApply(slotRow, {
        resource,
        body,
        from,
        grant_id,
        lease_id: `lse_${randomBytes(16).toString("hex")}`,
        catalog_id: ctx.catalog_id,
        ttlMs: ctx.ttlMs,
        check_id: check.check_id,
      });
    });
    if (refused) {
      sendJson(res, 403, { ok: false, reason: refused, status: null, source: "applier" });
      return;
    }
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
    const out = await waited(() =>
      runResolve(slotRow, {
        resource,
        from: String(json.from || SQL_EMPTY),
        grant_id: String(json.grant_id || ""),
        catalog_id: ctx.catalog_id,
      }),
    );
    sendJson(res, out.ok ? 200 : 400, out);
    return;
  }
  sendJson(res, 404, { ok: false, reason: "not_found" });
}

export async function startSqlApplier({ catalog, ttlMs = SQL_TICKET_TTL_MS, env = process.env, broker = null } = {}) {
  if (!loadSqlNative()) return Promise.reject(new Error("no_sqlite"));
  /* One bad sql row throws here. Do not skip it into unknown_slot at apply. */
  const slots = sqlSlotsFromCatalog(catalog, env);
  assertHeldCatalogDests(catalog);
  /* Opens dest, prepare()s, closes. Sidecars refused before journal_mode. */
  prepareCatalogStatements(slots, loadSqlNative(), env);
  if (slots.size === 0) return Promise.reject(new Error("no_sql_slot"));
  const dir = join(tmpdir(), `gas-sql-run-${randomBytes(6).toString("hex")}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    /* win32 */
  }
  const registryPath = join(dir, "registry");
  writeRegistryFile(slots, registryPath);
  const catalog_id = catalogIdOf(registryPath);
  const tickets = new SqlTickets({ ttlMs });
  const ctx = { slots, registryPath, catalog_id, tickets, ttlMs, broker };
  const path = ticketSockPath(dir);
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
  const prevUmask = process.umask(0o077);
  return new Promise((resolve, reject) => {
    server.once("error", (err) => {
      process.umask(prevUmask);
      reject(err);
    });
    server.listen(path, () => {
      process.umask(prevUmask);
      try {
        chmodSync(path, 0o600);
        chmodSync(dir, 0o700);
      } catch {
        /* win32 */
      }
      resolve({
        ticketSock: path,
        registryPath,
        catalog_id,
        runDir: dir,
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
