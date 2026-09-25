// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Shared SQLite ledger used by both the tool plane (axis_mcp_connector) and
// the inference plane (lemonade_proxy). Freeze: this file is the ledger;
// the broker is the only authority writer.
//
// Both planes write to the SAME database file (AUDIT_DB) from separate processes,
// so the sink opens in WAL journal mode with a busy_timeout — WAL lets a reader
// and a writer coexist, and the busy_timeout makes a concurrent writer wait for
// the lock instead of throwing SQLITE_BUSY and silently dropping an audit event.
//
// EVENTS prev_hash is computed in the same IMMEDIATE transaction as the insert so
// two writers cannot fork the chain. Genesis is null. This is a pointer, not a
// signature and not cannot-omit (the sink stays fail-soft for session_start).
// mcp__run uses commitRunAdmit: no receipt, no AXIS.
//
// The constructor is fail-soft: if the DB can't be opened (bad path, read-only
// dir, disk full) the sink degrades to a no-op that never throws, so an audit
// misconfiguration can never crash the process that owns a request path. Whether
// the sink is actually recording is exposed via ok() so callers can surface it.
//
// Schema:
//   events (id INTEGER PRIMARY KEY AUTOINCREMENT,
//           time REAL, event TEXT, session TEXT, data TEXT)
//           — EVENTS chain; prev_hash inside data
//   leases — STATE snapshot (D3)
//   lease_commands (command_id PRIMARY KEY) — apply-once, not a chain
//   authority_history — authority chain; own prev_hash; not toolcalls
//   envelopes (writer_lease_id, name) — M1 declared share; audience ⊆ writer cone.

import { createHash } from "node:crypto";
import Database from "better-sqlite3";
import { LeaseAuthority, LEASE_CODE, LEASE_OP } from "./lease_authority.js";
import {
  declareEnvelope as declareEnvelopeNs,
  ENVELOPE_CODE,
  migrateEnvelopes,
} from "./state_namespace.js";

const DEFAULT_DB = "./audit.db";

export function hashEventData(data) {
  return createHash("sha256").update(String(data), "utf8").digest("hex");
}

export class SqliteSink {
  #db = null;
  #insert = null;
  #lastData = null;
  #writeEvent = null;
  #writeTx = null;
  #dbPath;
  #leases = null;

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
      `);
      this.#leases = new LeaseAuthority(this.#db);
      migrateEnvelopes(this.#db);
      this.#insert = this.#db.prepare(
        "INSERT INTO events (time, event, session, data) VALUES (?, ?, ?, ?)",
      );
      this.#lastData = this.#db.prepare(
        "SELECT data FROM events ORDER BY id DESC LIMIT 1",
      );
      this.#writeEvent = this.#db.transaction((event) => {
        this.#insertEventInner(event);
      });
      this.#writeTx = this.#db.transaction((fn) => fn());
    } catch (e) {
      // Fail-soft: degrade to a no-op sink; never crash the request path.
      this.#db = null;
      this.#insert = null;
      this.#lastData = null;
      this.#writeEvent = null;
      this.#writeTx = null;
      this.#leases = null;
      console.error("[sqlite-sink] init failed:", e.message || e);
    }
  }

  /** True if the sink actually opened its DB and can record events. */
  ok() {
    return this.#writeEvent !== null;
  }

  /** D3 authority graph on this AUDIT_DB. Null when the sink is down. */
  leases() {
    return this.#leases;
  }

  /**
   * Apply one lease command. Store down → store_unavailable (never local continue).
   * Never throws.
   */
  applyLeaseCommand(cmd) {
    if (!this.#leases) {
      return {
        ok: false,
        replay: false,
        code: LEASE_CODE.store_unavailable,
        lease: null,
        error: "authority store unavailable",
      };
    }
    return this.#leases.apply(cmd);
  }

  /** Lease apply inside an outer runInWriteTx. */
  applyLeaseNested(cmd) {
    if (!this.#leases) {
      return {
        ok: false,
        replay: false,
        code: LEASE_CODE.store_unavailable,
        lease: null,
        error: "authority store unavailable",
      };
    }
    return this.#leases.applyNested(cmd);
  }

  #insertEventInner(event) {
    const prev = this.#lastData.get();
    event.prev_hash = prev ? hashEventData(prev.data) : null;
    this.#insert.run(
      event.time ?? Date.now() / 1000,
      event.event ?? "unknown",
      event.identity?.session ?? null,
      JSON.stringify(event),
    );
  }

  /** Append one EVENTS row. Must run inside runInWriteTx (or emit's tx). */
  insertEvent(event) {
    this.#insertEventInner(event);
  }

  /**
   * One IMMEDIATE write for broker admit (STATE + authority chain + intent).
   * fn return value is returned to the caller.
   */
  runInWriteTx(fn) {
    if (!this.#writeTx) {
      return {
        authorityStoreOk: false,
        leaseRevoked: false,
        crossLeaseState: false,
        receipt: null,
        admission: null,
      };
    }
    try {
      return this.#writeTx.immediate(fn);
    } catch (e) {
      console.error("[sqlite-sink] write tx failed:", e.message || e);
      return {
        authorityStoreOk: false,
        leaseRevoked: false,
        crossLeaseState: false,
        receipt: null,
        admission: null,
      };
    }
  }

  /**
   * M1 declared share. Store down → store_unavailable (never a fake refuse).
   * Audience outside the writer's cone → cross_lease_state. Never throws.
   */
  declareEnvelope(args) {
    if (!this.#db || !this.#leases) {
      return {
        ok: false,
        replay: false,
        code: ENVELOPE_CODE.store_unavailable,
        error: "authority store unavailable",
      };
    }
    try {
      return declareEnvelopeNs({
        ...args,
        db: this.#db,
        cone: this.#leases.cone(args?.writer_lease_id),
      });
    } catch (e) {
      return {
        ok: false,
        replay: false,
        code: ENVELOPE_CODE.store_unavailable,
        error: e.message || String(e),
      };
    }
  }

  /** Bootstrap mint for a D1 identity row. Not INSERT OR IGNORE. Never throws. */
  ensureLease(row) {
    try {
      if (!this.#leases || !row?.lease_id) return;
      this.#leases.apply({
        command_id: `mint:${row.lease_id}`,
        op: LEASE_OP.mint,
        lease_id: row.lease_id,
        parent_lease_id: row.parent_lease_id ?? null,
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
        this.#writeTx = null;
        this.#leases = null;
      }
    } catch {
      /* best-effort */
    }
  }
}
