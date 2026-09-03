// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Shared SQLite audit sink used by both the tool plane (axis_mcp_connector) and
// the inference plane (lemonade_proxy).
//
// Both planes write to the SAME database file (AUDIT_DB) from separate processes,
// so the sink opens in WAL journal mode with a busy_timeout — WAL lets a reader
// and a writer coexist, and the busy_timeout makes a concurrent writer wait for
// the lock instead of throwing SQLITE_BUSY and silently dropping an audit event.
//
// prev_hash is computed in the same IMMEDIATE transaction as the insert so two
// writers cannot fork the chain. Genesis is null. This is a pointer, not a
// signature and not cannot-omit (the sink stays fail-soft).
//
// The constructor is fail-soft: if the DB can't be opened (bad path, read-only
// dir, disk full) the sink degrades to a no-op that never throws, so an audit
// misconfiguration can never crash the process that owns a request path. Whether
// the sink is actually recording is exposed via ok() so callers can surface it.
//
// Schema:
//   events (id INTEGER PRIMARY KEY AUTOINCREMENT,
//           time REAL, event TEXT, session TEXT, data TEXT)
//   leases (lease_id TEXT PRIMARY KEY, parent_lease_id, lease_epoch, created_at,
//           scope, budget, depth, expiry) — D1 identity only; no REVOKED.

import { createHash } from "node:crypto";
import Database from "better-sqlite3";

const DEFAULT_DB = "./audit.db";

export function hashEventData(data) {
  return createHash("sha256").update(String(data), "utf8").digest("hex");
}

export class SqliteSink {
  #db = null;
  #insert = null;
  #lastData = null;
  #writeEvent = null;
  #insertLease = null;
  #dbPath;

  constructor({ dbPath } = {}) {
    this.#dbPath = dbPath || process.env.AUDIT_DB || DEFAULT_DB;
    try {
      this.#db = new Database(this.#dbPath);
      // WAL + busy_timeout: two processes (connector + proxy) share this file.
      this.#db.pragma("journal_mode = WAL");
      this.#db.pragma("busy_timeout = 5000");
      this.#db.exec(`
        CREATE TABLE IF NOT EXISTS events (
          id      INTEGER PRIMARY KEY AUTOINCREMENT,
          time    REAL,
          event   TEXT,
          session TEXT,
          data    TEXT
        );
        CREATE TABLE IF NOT EXISTS leases (
          lease_id         TEXT PRIMARY KEY,
          parent_lease_id  TEXT,
          lease_epoch      INTEGER NOT NULL,
          created_at       REAL NOT NULL,
          scope            TEXT,
          budget           TEXT,
          depth            TEXT,
          expiry           TEXT
        );
      `);
      this.#insert = this.#db.prepare(
        "INSERT INTO events (time, event, session, data) VALUES (?, ?, ?, ?)",
      );
      this.#lastData = this.#db.prepare(
        "SELECT data FROM events ORDER BY id DESC LIMIT 1",
      );
      this.#insertLease = this.#db.prepare(`
        INSERT OR IGNORE INTO leases (
          lease_id, parent_lease_id, lease_epoch, created_at,
          scope, budget, depth, expiry
        ) VALUES (
          @lease_id, @parent_lease_id, @lease_epoch, @created_at,
          @scope, @budget, @depth, @expiry
        )
      `);
      this.#writeEvent = this.#db.transaction((event) => {
        const prev = this.#lastData.get();
        event.prev_hash = prev ? hashEventData(prev.data) : null;
        this.#insert.run(
          event.time ?? Date.now() / 1000,
          event.event ?? "unknown",
          event.identity?.session ?? null,
          JSON.stringify(event),
        );
      });
    } catch (e) {
      // Fail-soft: degrade to a no-op sink; never crash the request path.
      this.#db = null;
      this.#insert = null;
      this.#lastData = null;
      this.#writeEvent = null;
      this.#insertLease = null;
      console.error("[sqlite-sink] init failed:", e.message || e);
    }
  }

  /** True if the sink actually opened its DB and can record events. */
  ok() {
    return this.#writeEvent !== null;
  }

  /** Persist a D1 lease identity row. Reserved columns stay null. Never throws. */
  ensureLease(row) {
    try {
      if (!this.#insertLease || !row?.lease_id) return;
      this.#insertLease.run({
        lease_id: row.lease_id,
        parent_lease_id: row.parent_lease_id ?? null,
        lease_epoch: row.lease_epoch ?? 1,
        created_at: row.created_at ?? Date.now() / 1000,
        scope: row.scope ?? null,
        budget: row.budget ?? null,
        depth: row.depth ?? null,
        expiry: row.expiry ?? null,
      });
    } catch (e) {
      console.error("[sqlite-sink] ensureLease failed:", e.message || e);
    }
  }

  /** Insert one event synchronously. Stamps prev_hash. Never throws. */
  emit(event) {
    try {
      if (this.#writeEvent) {
        this.#writeEvent.immediate(event);
      }
    } catch (e) {
      console.error("[sqlite-sink] emit failed:", e.message || e);
    }
    return event;
  }

  /** Close the DB handle (checkpoints WAL). Safe to call multiple times. */
  close() {
    try {
      if (this.#db) {
        this.#db.close();
        this.#db = null;
        this.#insert = null;
        this.#lastData = null;
        this.#writeEvent = null;
        this.#insertLease = null;
      }
    } catch {
      /* best-effort */
    }
  }
}
