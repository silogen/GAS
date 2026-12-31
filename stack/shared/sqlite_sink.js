// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Shared SQLite ledger used by both the tool plane (gateway/tool_plane) and
// the inference plane (gateway/inference_plane). Freeze: this file is the ledger;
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
// mcp__run uses commitRunAdmit: no receipt, no AXIS. Root mint is commitLineageStart.
//
// The constructor is fail-soft: if the DB can't be opened (bad path, read-only
// dir, disk full) the sink degrades to a no-op that never throws, so an audit
// misconfiguration can never crash the process that owns a request path. Whether
// the sink is actually recording is exposed via ok() so callers can surface it.
//
// Schema:
//   events (id INTEGER PRIMARY KEY AUTOINCREMENT,
//           time REAL, event TEXT, session TEXT,
//           campaign_id TEXT, lease_id TEXT, data TEXT)
//           — EVENTS chain. prev_hash is sha256 of data, not of the columns.
//             campaign_id/lease_id are a convenience index taken from JSON.
//             Verification and attestation MUST re-read data, never the columns.
//             Open migrates NULL columns from json_extract(data) once; it does
//             not rewrite data, so the chain is unaffected.
//   leases — STATE snapshot (D3); campaign_id = root, derived at mint
//   lease_commands — apply-once; campaign_id taken from the lease row
//   authority_history — authority chain; own prev_hash; campaign_id join column
//     (data is evidence; the column is not in the chain)
//   envelopes (writer_lease_id, name) — M1 declared share; campaign_id of writer
//   handles — one accepted run; campaign_id of the acting lease
//   publish_exports — freeze intent then hashes; not an M1 share (no recipient).
//     publish_grants — EffectGrant rows. Git adapter one: dest + precondition
  //   (reviewed tip) + manifest + commit_sha. Broker stamps effect_type /
  //   verifiability / reversibility from the descriptor, not the caller.
  //   Mint walks the writer (walkForPublish) and requires the publisher ACTIVE
  //   in the same BEGIN IMMEDIATE as the INSERT. A refuse writes
  //   axis.publish_grant and commits; it does not throw.
//   apply_receipt is apply outcome (applied|stale|rejected), not the run/MCP receipt.
//   grant_id is a digest of the tuple. valid_until comes from the descriptor.
//   credential_handle is the sealed audience name from the descriptor, not a PAT.
//   device_samples — device sampler ticks (GPU, NPU, CPU, memory, disk,
//     uptime); own chain; not events. lease_id / campaign_id / user are in
//     data and copied to indexed columns, same rule as events.campaign_id.

import { createHash } from "node:crypto";
import { closeSync, openSync } from "node:fs";
import Database from "better-sqlite3";
import {
  LeaseAuthority,
  LEASE_CODE,
  LEASE_OP,
  LEASE_STATE,
  ensureCampaignJoin,
  leaseTtlSec,
  walkForPublish,
} from "./lease_authority.js";
import { defaultEgressDerivation } from "./egress_mint.js";
import { slotOnLease } from "./catalog.js";
import { APPLY_STATUS, canonicalDest, descriptorFor, destLooksLikeSecret, EFFECT_TYPE, grantIdFor, isNamedHuman, parseApplyReceipt, PRECONDITION_SOURCE, requiresNamedHuman, stampApplyReceipt, stampCredentialHandle, stampValidity } from "./effect_grant.js";
import {
  declareEnvelope as declareEnvelopeNs,
  ENVELOPE_CODE,
  migrateEnvelopes,
} from "./state_namespace.js";
import { bindDeviceSamples, migrateDeviceSamples } from "./device_samples.js";
import { LedgerCheckpointer, ensureLedgerId } from "./ledger_checkpoint.js";
import { movedMessage, readTombstone } from "./ledger_tombstone.js";

const DEFAULT_DB = "./audit.db";
const REGISTRY_HISTORY_ROWS = 2000;
const TAINT_HISTORY_SESSIONS = 5000;

/** A new ledger starts 0600; SQLite gives its -wal and -shm the same mode. */
function createPrivate(path) {
  if (!path || path === ":memory:" || path.startsWith("file:")) return;
  try {
    closeSync(openSync(path, "wx", 0o600));
  } catch {
    // Already there, or SQLite reports the problem when it opens.
  }
}

const DROP_DERIVED = new Set([
  LEASE_OP.revoke,
  LEASE_OP.authority_change,
  LEASE_OP.complete_drain,
  LEASE_OP.complete,
]);

function dropDerivedCreds(cmd, result) {
  if (!result?.ok || !cmd?.lease_id) return;
  if (!DROP_DERIVED.has(cmd.op)) return;
  defaultEgressDerivation.invalidate(cmd.lease_id);
}

/** Ops that write an L4 revoke record (authority_log.js l4TypeForLeaseOp). */
const REVOKE_OPS = new Set([LEASE_OP.revoke, LEASE_OP.complete_drain]);

export function hashEventData(data) {
  return createHash("sha256").update(String(data), "utf8").digest("hex");
}

function migrateEventCorrelation(db) {
  const cols = new Set(db.prepare("PRAGMA table_info(events)").all().map((c) => c.name));
  if (!cols.has("campaign_id")) db.exec("ALTER TABLE events ADD COLUMN campaign_id TEXT");
  if (!cols.has("lease_id")) db.exec("ALTER TABLE events ADD COLUMN lease_id TEXT");
  db.exec("CREATE INDEX IF NOT EXISTS events_by_campaign ON events(campaign_id)");
  db.exec("CREATE INDEX IF NOT EXISTS events_by_lease ON events(lease_id)");
  // One-time column backfill from data. Does not UPDATE data, so prev_hash
  // stays valid. Chosen over query-time json_extract: after this, a filter on
  // events.campaign_id sees historical toolcalls that already had the field
  // in JSON. Events that never carried lineage (old session bookends) stay NULL.
  db.exec(`
    UPDATE events SET
      campaign_id = COALESCE(campaign_id, json_extract(data, '$.campaign_id')),
      lease_id = COALESCE(lease_id, json_extract(data, '$.lease_id'))
    WHERE campaign_id IS NULL OR lease_id IS NULL
  `);
}

function migrateHandles(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS handles (
      handle_id TEXT PRIMARY KEY,
      lease_id TEXT NOT NULL,
      campaign_id TEXT,
      tenant TEXT,
      fingerprint TEXT,
      harness_id TEXT,
      command_id TEXT UNIQUE,
      lease_epoch INTEGER,
      created_at REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS handles_by_lease ON handles(lease_id);
  `);
  // A receipt is redeemed once, by the sandbox helper, right before its exec,
  // and only by the session it was admitted for.
  const cols = new Set(db.prepare("PRAGMA table_info(handles)").all().map((c) => c.name));
  if (!cols.has("session")) db.exec("ALTER TABLE handles ADD COLUMN session TEXT");
  if (!cols.has("redeemed_at")) db.exec("ALTER TABLE handles ADD COLUMN redeemed_at REAL");
  if (!cols.has("redeemed_policy")) db.exec("ALTER TABLE handles ADD COLUMN redeemed_policy TEXT");
}

function migratePublish(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS publish_grants (
      command_id TEXT PRIMARY KEY,
      lease_id TEXT NOT NULL,
      writer_lease_id TEXT,
      publish_lease_id TEXT,
      campaign_id TEXT,
      repo TEXT NOT NULL,
      remote TEXT NOT NULL,
      ref TEXT NOT NULL,
      approval TEXT NOT NULL,
      manifest TEXT,
      commit_sha TEXT,
      precondition TEXT,
      expected_old TEXT,
      effect_type TEXT,
      verifiability TEXT,
      reversibility TEXT,
      consumed_at REAL,
      apply_receipt TEXT,
      grant_id TEXT,
      valid_until REAL,
      credential_handle TEXT,
      dest TEXT,
      effect_id TEXT,
      named_approver TEXT,
      approval_latency_ms INTEGER,
      precondition_source TEXT,
      created_at REAL NOT NULL
    );
    CREATE TABLE IF NOT EXISTS publish_exports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      command_id TEXT,
      lease_id TEXT NOT NULL,
      campaign_id TEXT,
      paths TEXT NOT NULL,
      created_at REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS publish_exports_by_campaign ON publish_exports(campaign_id);
  `);
  const cols = new Set(
    db.prepare("PRAGMA table_info(publish_grants)").all().map((c) => c.name),
  );
  for (const [name, decl] of [
    ["writer_lease_id", "TEXT"],
    ["publish_lease_id", "TEXT"],
    ["manifest", "TEXT"],
    ["commit_sha", "TEXT"],
    ["precondition", "TEXT"],
    ["expected_old", "TEXT"],
    ["effect_type", "TEXT"],
    ["verifiability", "TEXT"],
    ["reversibility", "TEXT"],
    ["consumed_at", "REAL"],
    ["apply_receipt", "TEXT"],
    ["grant_id", "TEXT"],
    ["valid_until", "REAL"],
    ["credential_handle", "TEXT"],
    ["dest", "TEXT"],
    ["effect_id", "TEXT"],
    ["named_approver", "TEXT"],
    ["approval_latency_ms", "INTEGER"],
    ["precondition_source", "TEXT"],
  ]) {
    if (!cols.has(name)) db.exec(`ALTER TABLE publish_grants ADD COLUMN ${name} ${decl}`);
  }
  db.exec(
    "CREATE UNIQUE INDEX IF NOT EXISTS publish_grants_by_grant_id ON publish_grants(grant_id) WHERE grant_id IS NOT NULL",
  );
}

// A turn approval as the approver service reported it to the broker over the
// approver's own socket. Only the broker writes these rows; a turn lease above
// what the classifier allows, and a catalog child whose row needs approval,
// mint against one, once.
function migrateApprovals(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS approvals (
      approval_id TEXT PRIMARY KEY,
      session TEXT NOT NULL,
      turn INTEGER,
      held_lease_id TEXT NOT NULL,
      envelope TEXT NOT NULL,
      category TEXT,
      labels TEXT NOT NULL,
      approver TEXT NOT NULL,
      approver_uid INTEGER,
      approver_source TEXT,
      decided_at REAL,
      recorded_at REAL NOT NULL,
      expires_at REAL NOT NULL,
      turn_lease_id TEXT,
      used_at REAL
    );
    CREATE TABLE IF NOT EXISTS approval_children (
      approval_id TEXT NOT NULL,
      label TEXT NOT NULL,
      lease_id TEXT NOT NULL,
      used_at REAL NOT NULL,
      PRIMARY KEY (approval_id, label)
    );
  `);
  // Whether the session's own developer approved it (requester), or an approver.
  const cols = new Set(db.prepare("PRAGMA table_info(approvals)").all().map((c) => c.name));
  if (!cols.has("approver_role")) db.exec("ALTER TABLE approvals ADD COLUMN approver_role TEXT");
  if (!cols.has("grant_id")) db.exec("ALTER TABLE approvals ADD COLUMN grant_id TEXT");
  // A pull request approval: {repo, base, head, digest}, spent once (used_at).
  if (!cols.has("pull_request")) db.exec("ALTER TABLE approvals ADD COLUMN pull_request TEXT");
  // An outside tool added to a session's turns: the tool (name@digest), the
  // digest of the row that grants it, the work root the session's turn
  // leases are minted under, and the taint the approver was shown (null for
  // none). It counts once used_at is set.
  if (!cols.has("tool")) db.exec("ALTER TABLE approvals ADD COLUMN tool TEXT");
  if (!cols.has("row_digest")) db.exec("ALTER TABLE approvals ADD COLUMN row_digest TEXT");
  if (!cols.has("parent_lease_id")) db.exec("ALTER TABLE approvals ADD COLUMN parent_lease_id TEXT");
  if (!cols.has("taint_ref")) db.exec("ALTER TABLE approvals ADD COLUMN taint_ref TEXT");
}

function parseApprovalRow(row) {
  if (!row) return null;
  let labels = [];
  try {
    labels = JSON.parse(row.labels);
  } catch {
    labels = [];
  }
  let pull_request = null;
  try {
    pull_request = row.pull_request ? JSON.parse(row.pull_request) : null;
  } catch {
    pull_request = null;
  }
  return { ...row, labels: Array.isArray(labels) ? labels : [], pull_request: pull_request && typeof pull_request === "object" ? pull_request : null };
}

const SAFE_SHA = /^[0-9a-f]{40,64}$/;

function parseDest(row) {
  if (!row) return null;
  if (row.dest) {
    try {
      const dest = typeof row.dest === "string" ? JSON.parse(row.dest) : row.dest;
      if (dest && typeof dest === "object" && !Array.isArray(dest)) return dest;
    } catch {
      /* fall through */
    }
  }
  if (row.repo && row.remote && row.ref) {
    return { repo: row.repo, remote: row.remote, ref: row.ref };
  }
  return null;
}

function parseGrantRow(row) {
  if (!row) return null;
  let manifest = row.manifest;
  if (typeof manifest === "string") {
    try {
      manifest = JSON.parse(manifest);
    } catch {
      manifest = [];
    }
  }
  return {
    ...row,
    lease_id: row.publish_lease_id || row.lease_id,
    publish_lease_id: row.publish_lease_id || row.lease_id,
    manifest: Array.isArray(manifest) ? manifest : [],
    precondition: row.precondition || row.expected_old || null,
    consumed_at: row.consumed_at ?? null,
    apply_receipt: parseApplyReceipt(row.apply_receipt),
    grant_id: row.grant_id || null,
    valid_until: Number(row.valid_until) || 0,
    credential_handle: row.credential_handle || null,
    dest: parseDest(row),
    effect_id: row.effect_id || row.commit_sha || null,
    named_approver: row.named_approver || null,
    approval_latency_ms: Number(row.approval_latency_ms) || 0,
    precondition_source: row.precondition_source || null,
  };
}

export class SqliteSink {
  #db = null;
  #insert = null;
  #lastData = null;
  #writeEvent = null;
  #writeTx = null;
  #dbPath;
  #leases = null;
  #insertHandle = null;
  #handleByCommand = null;
  #writeDeviceSample = null;
  #openError = null;
  #dropped = 0;
  #lastError = null;
  #closed = false;
  #integrity = { ok: true, broken: null, mismatches: [] };
  #integrityReported = new Set();
  #checkpointer = null;
  #moved = null;

  constructor({ dbPath, ttlSec, clock } = {}) {
    this.#dbPath = dbPath || process.env.AUDIT_DB || DEFAULT_DB;
    try {
      const moved = readTombstone(this.#dbPath);
      if (moved) {
        this.#moved = moved;
        throw new Error(movedMessage(this.#dbPath, moved));
      }
      createPrivate(this.#dbPath);
      this.#db = new Database(this.#dbPath);
      // WAL + busy_timeout: two processes (connector + proxy) share this file.
      this.#db.pragma("journal_mode = WAL");
      this.#db.pragma("busy_timeout = 5000");
      this.#db.exec(`
        CREATE TABLE IF NOT EXISTS events (
          id           INTEGER PRIMARY KEY AUTOINCREMENT,
          time         REAL,
          event        TEXT,
          session      TEXT,
          campaign_id  TEXT,
          lease_id     TEXT,
          data         TEXT
        );
      `);
      migrateEventCorrelation(this.#db);
      this.#leases = new LeaseAuthority(this.#db, {
        ttlSec: ttlSec ?? leaseTtlSec(process.env),
        clock,
        onIntegrity: (d) => this.#reportIntegrity(d),
      });
      migrateEnvelopes(this.#db);
      migrateHandles(this.#db);
      migratePublish(this.#db);
      migrateApprovals(this.#db);
      ensureCampaignJoin(this.#db, "envelopes", "writer_lease_id");
      ensureCampaignJoin(this.#db, "handles", "lease_id");
      ensureCampaignJoin(this.#db, "publish_grants", "lease_id");
      ensureCampaignJoin(this.#db, "publish_exports", "lease_id");
      migrateDeviceSamples(this.#db);
      ensureLedgerId(this.#db);
      const deviceSamples = bindDeviceSamples(this.#db);
      this.#writeDeviceSample = this.#db.transaction((s) => deviceSamples.append(s));
      this.#insert = this.#db.prepare(
        "INSERT INTO events (time, event, session, campaign_id, lease_id, data) VALUES (?, ?, ?, ?, ?, ?)",
      );
      this.#lastData = this.#db.prepare(
        "SELECT data FROM events ORDER BY id DESC LIMIT 1",
      );
      this.#insertHandle = this.#db.prepare(
        `INSERT INTO handles (handle_id, lease_id, campaign_id, tenant, fingerprint, harness_id, command_id, lease_epoch, session, created_at)
         VALUES (@handle_id, @lease_id, @campaign_id, @tenant, @fingerprint, @harness_id, @command_id, @lease_epoch, @session, @created_at)`,
      );
      this.#handleByCommand = this.#db.prepare(
        "SELECT handle_id FROM handles WHERE command_id = ?",
      );
      this.#writeEvent = this.#db.transaction((event) => {
        this.#insertEventInner(event);
      });
      this.#writeTx = this.#db.transaction((fn) => fn());
      this.#integrity = this.#leases.integrityReport({
        grantRows: this.#db.prepare("SELECT * FROM publish_grants").all(),
      });
    } catch (e) {
      // Fail-soft: degrade to a no-op sink; never crash the request path.
      this.#db = null;
      this.#insert = null;
      this.#lastData = null;
      this.#writeEvent = null;
      this.#writeTx = null;
      this.#leases = null;
      this.#insertHandle = null;
      this.#handleByCommand = null;
      this.#writeDeviceSample = null;
      this.#openError = e.message || String(e);
      this.#lastError = this.#openError;
      console.error("[sqlite-sink] init failed:", this.#openError);
    }
  }

  /** Is the record complete? False if the DB did not open or an event was
   *  lost since; sticky (sink_contract.js). The connector's audit gate reads
   *  this before every call, so a lost write refuses every later call. */
  ok() {
    return this.#openError === null && this.#dropped === 0;
  }

  health() {
    return { ok: this.ok(), target: this.#dbPath, dropped: this.#dropped, lastError: this.#lastError };
  }

  /** D3 authority graph on this AUDIT_DB. Null when the sink is down. */
  leases() {
    return this.#leases;
  }

  /** STATE vs authority log at open: { ok, broken, mismatches[] }. */
  integrity() {
    return this.#integrity;
  }

  /** The tombstone when this path's ledger moved to another writer, else null. */
  moved() {
    return this.#moved;
  }

  /** This ledger's id for the witness (ledger_meta). Null when the sink is down. */
  ledgerId() {
    return this.#db ? ensureLedgerId(this.#db) : null;
  }

  /** Signed checkpoints of this ledger (ledger_checkpoint.js). One per sink. */
  createCheckpointer(options) {
    if (!this.#db) throw new Error(this.#openError ?? "sink is not open");
    if (this.#checkpointer) throw new Error("checkpointer already created");
    this.#checkpointer = new LedgerCheckpointer({ db: this.#db, ...options });
    return this.#checkpointer;
  }

  /** One axis.ledger.state_mismatch event per (row, field) per process. */
  #reportIntegrity(detail) {
    const key = `${detail.lease_id ?? ""}\0${detail.command_id ?? ""}\0${detail.field}`;
    if (this.#integrityReported.has(key) || !this.#db) return;
    this.#integrityReported.add(key);
    console.error("[sqlite-sink] ledger_state_mismatch:", JSON.stringify(detail));
    const event = { event: "axis.ledger.state_mismatch", time: Date.now() / 1000, ...detail };
    if (this.#db.inTransaction) this.#insertEventInner(event);
    else this.emit(event);
  }

  /** A grant row the log does not back reads as absent: nothing publishes on it. */
  #verifiedGrant(row) {
    if (!row) return null;
    return this.#leases?.verifyGrantRow(row) ? null : parseGrantRow(row);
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
    const result = this.#leases.apply(cmd);
    dropDerivedCreds(cmd, result);
    this.#witnessRevoke(cmd, result);
    return result;
  }

  /**
   * A committed revoke goes to the witness now, not at the next interval.
   * better-sqlite3 transactions are synchronous, so the queued checkpoint
   * runs after the caller's transaction (nested or not) has committed.
   */
  #witnessRevoke(cmd, result) {
    if (!this.#checkpointer || !result?.ok || result.replay || !REVOKE_OPS.has(cmd?.op)) return;
    this.#checkpointer.revoked().catch((e) => {
      this.#lastError = `revoke checkpoint: ${e.message || e}`;
    });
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
    const result = this.#leases.applyNested(cmd);
    dropDerivedCreds(cmd, result);
    this.#witnessRevoke(cmd, result);
    return result;
  }

  #insertEventInner(event) {
    const prev = this.#lastData.get();
    const lease_id = event.lease_id ? String(event.lease_id) : null;
    if (lease_id && this.#leases) {
      const derived = this.#leases.get(lease_id)?.campaign_id;
      if (derived) event.campaign_id = derived;
    }
    event.prev_hash = prev ? hashEventData(prev.data) : null;
    this.#insert.run(
      event.time ?? Date.now() / 1000,
      event.event ?? "unknown",
      event.identity?.session ?? null,
      event.campaign_id ? String(event.campaign_id) : null,
      lease_id,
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

  #inWriteTx(fn) {
    return this.#db.inTransaction ? fn() : this.#writeTx.immediate(fn);
  }

  /**
   * Broker-only: store one turn approval the approver service reported. The
   * approver retrying a record the broker already holds gets that record back.
   * Never throws.
   */
  recordApproval(row) {
    if (!this.#db || !this.#writeTx) return { ok: false, reason: "store_unavailable", approval: null };
    try {
      return this.#inWriteTx(() => {
        const existing = this.approval(row.approval_id);
        if (existing) return { ok: true, reason: "replay", approval: existing };
        this.#db
          .prepare(
            `INSERT INTO approvals (approval_id, session, turn, held_lease_id, envelope, category, labels, approver,
               approver_uid, approver_source, approver_role, decided_at, recorded_at, expires_at, pull_request, grant_id,
               tool, row_digest, parent_lease_id, taint_ref)
             VALUES (@approval_id, @session, @turn, @held_lease_id, @envelope, @category, @labels, @approver,
               @approver_uid, @approver_source, @approver_role, @decided_at, @recorded_at, @expires_at, @pull_request, @grant_id,
               @tool, @row_digest, @parent_lease_id, @taint_ref)`,
          )
          .run({
            ...row,
            approver_role: row.approver_role ?? null,
            grant_id: row.grant_id ?? null,
            tool: row.tool ?? null,
            row_digest: row.row_digest ?? null,
            parent_lease_id: row.parent_lease_id ?? null,
            taint_ref: row.taint_ref ?? null,
            labels: JSON.stringify(row.labels ?? []),
            pull_request: row.pull_request ? JSON.stringify(row.pull_request) : null,
          });
        this.#insertEventInner({
          event: "axis.approval.recorded",
          time: row.recorded_at,
          identity: { session: row.session },
          lease_id: row.held_lease_id,
          approval_id: row.approval_id,
          turn: row.turn,
          envelope: row.envelope,
          category: row.category,
          labels: row.labels ?? [],
          grant_id: row.grant_id ?? null,
          approver: row.approver,
          approver_uid: row.approver_uid,
          approver_source: row.approver_source,
          approver_role: row.approver_role ?? null,
          expires_at: row.expires_at,
          ...(row.pull_request ? { pull_request: row.pull_request } : {}),
          ...(row.tool ? { tool: row.tool, row_digest: row.row_digest ?? null, parent_lease_id: row.parent_lease_id ?? null, taint_ref: row.taint_ref ?? null } : {}),
        });
        return { ok: true, reason: null, approval: this.approval(row.approval_id) };
      });
    } catch (e) {
      console.error("[sqlite-sink] approval write failed:", e.message || e);
      return { ok: false, reason: "store_unavailable", approval: null };
    }
  }

  /** One approval record with the catalog children minted against it, or null. */
  approval(approval_id) {
    if (!this.#db || !approval_id) return null;
    try {
      const row = parseApprovalRow(
        this.#db.prepare("SELECT * FROM approvals WHERE approval_id = ?").get(String(approval_id)),
      );
      if (!row) return null;
      row.children = this.#db
        .prepare("SELECT label, lease_id, used_at FROM approval_children WHERE approval_id = ?")
        .all(row.approval_id);
      return row;
    } catch {
      return null;
    }
  }

  /** The outside-tool approvals `session`'s gateway took for `tool` under the
   *  work root `parent_lease_id`, unexpired at `now`. Never throws. */
  outsideToolApprovals({ session, parent_lease_id, tool, now = Date.now() / 1000 }) {
    if (!this.#db || !session || !parent_lease_id || !tool) return [];
    try {
      return this.#db
        .prepare("SELECT * FROM approvals WHERE tool = ? AND parent_lease_id = ? AND session = ? AND used_at IS NOT NULL AND expires_at >= ? ORDER BY recorded_at")
        .all(String(tool), String(parent_lease_id), String(session), now)
        .map(parseApprovalRow);
    } catch {
      return [];
    }
  }

  /** Broker-only: mark an approval spent on the turn lease it minted. False
   *  when it was already spent. Never throws. */
  spendApprovalOnTurn(approval_id, lease_id, at = Date.now() / 1000) {
    if (!this.#db || !this.#writeTx) return false;
    try {
      return this.#inWriteTx(() => {
        const info = this.#db
          .prepare("UPDATE approvals SET turn_lease_id = ?, used_at = ? WHERE approval_id = ? AND turn_lease_id IS NULL")
          .run(String(lease_id), at, String(approval_id));
        if (info.changes !== 1) return false;
        this.#insertEventInner({ event: "axis.approval.used", time: at, lease_id, approval_id, use: "turn" });
        return true;
      });
    } catch {
      return false;
    }
  }

  /** Broker-only: mark a pull request approval spent on the one pull request
   *  it lets the proxy open. False when it was already spent. Never throws. */
  spendApprovalOnPullRequest(approval_id, at = Date.now() / 1000) {
    if (!this.#db || !this.#writeTx) return false;
    try {
      return this.#inWriteTx(() => {
        const info = this.#db
          .prepare("UPDATE approvals SET used_at = ? WHERE approval_id = ? AND pull_request IS NOT NULL AND used_at IS NULL")
          .run(at, String(approval_id));
        if (info.changes !== 1) return false;
        const lease_id = this.#db.prepare("SELECT held_lease_id FROM approvals WHERE approval_id = ?").get(String(approval_id))?.held_lease_id ?? null;
        this.#insertEventInner({ event: "axis.approval.used", time: at, lease_id, approval_id, use: "pull_request" });
        return true;
      });
    } catch {
      return false;
    }
  }

  /** Broker-only: mark an outside tool's approval taken by the gateway that
   *  asked for it, which makes it count. False when it was already. Never throws. */
  spendApprovalOnOutsideTool(approval_id, at = Date.now() / 1000) {
    if (!this.#db || !this.#writeTx) return false;
    try {
      return this.#inWriteTx(() => {
        const info = this.#db
          .prepare("UPDATE approvals SET used_at = ? WHERE approval_id = ? AND tool IS NOT NULL AND used_at IS NULL")
          .run(at, String(approval_id));
        if (info.changes !== 1) return false;
        const lease_id = this.#db.prepare("SELECT held_lease_id FROM approvals WHERE approval_id = ?").get(String(approval_id))?.held_lease_id ?? null;
        this.#insertEventInner({ event: "axis.approval.used", time: at, lease_id, approval_id, use: "outside_tool" });
        return true;
      });
    } catch {
      return false;
    }
  }

  /** Broker-only: mark one approved label spent on the catalog child it
   *  minted. False when that label was already minted. Never throws. */
  spendApprovalOnChild(approval_id, label, lease_id, at = Date.now() / 1000) {
    if (!this.#db || !this.#writeTx) return false;
    try {
      return this.#inWriteTx(() => {
        const info = this.#db
          .prepare("INSERT OR IGNORE INTO approval_children (approval_id, label, lease_id, used_at) VALUES (?, ?, ?, ?)")
          .run(String(approval_id), String(label), String(lease_id), at);
        if (info.changes !== 1) return false;
        this.#insertEventInner({ event: "axis.approval.used", time: at, lease_id, approval_id, use: "catalog_child", label });
        return true;
      });
    } catch {
      return false;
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

  /**
   * Broker-allocated handle for one accepted run. handle_id without lease_id fails.
   * Same command_id reuses the handle (submit idempotency). Must run in write tx.
   */
  insertHandleNested(row) {
    if (!this.#insertHandle) {
      throw new Error("handle store unavailable");
    }
    const lease_id = String(row?.lease_id || "").trim();
    if (!lease_id) {
      throw new Error("handle_id without lease_id");
    }
    const command_id = row.command_id ? String(row.command_id) : null;
    if (command_id && this.#handleByCommand) {
      const existing = this.#handleByCommand.get(command_id);
      if (existing?.handle_id) return existing.handle_id;
    }
    const handle_id = String(row.handle_id || "").trim();
    if (!handle_id) {
      throw new Error("handle_id required");
    }
    this.#insertHandle.run({
      handle_id,
      lease_id,
      campaign_id: this.#leases?.get(lease_id)?.campaign_id ?? null,
      tenant: row.tenant ? String(row.tenant) : null,
      fingerprint: row.fingerprint ? String(row.fingerprint) : command_id,
      harness_id: row.harness_id ? String(row.harness_id) : null,
      command_id,
      lease_epoch: row.lease_epoch ?? null,
      session: row.session ? String(row.session) : null,
      created_at: row.created_at ?? Date.now() / 1000,
    });
    return handle_id;
  }

  /** The handle a run receipt names, or null. */
  receiptHandle(command_id) {
    if (!this.#db || !command_id) return null;
    try {
      return (
        this.#db
          .prepare(
            `SELECT handle_id, lease_id, lease_epoch, command_id, fingerprint, session, created_at, redeemed_at, redeemed_policy
               FROM handles WHERE command_id = ?`,
          )
          .get(String(command_id)) ?? null
      );
    } catch {
      return null;
    }
  }

  /** Spend a receipt. Must run in write tx. False when it was already spent. */
  redeemReceiptNested({ command_id, policy_digest, at = Date.now() / 1000 }) {
    if (!this.#db) throw new Error("handle store unavailable");
    const info = this.#db
      .prepare(
        "UPDATE handles SET redeemed_at = ?, redeemed_policy = ? WHERE command_id = ? AND redeemed_at IS NULL",
      )
      .run(at, policy_digest ? String(policy_digest) : null, String(command_id));
    return info.changes === 1;
  }

  /**
   * Broker-only: record an EffectGrant bound to this run's receipt. Git is adapter one.
   * Writer (and publisher) liveness is checked here, inside the same BEGIN
   * IMMEDIATE as the INSERT. commitPublishGrant does not hold a transaction;
   * if a later caller already does, join that frame instead of nesting.
   * A liveness refuse writes an EVENTS row and returns — it must not throw,
   * or the refuse row rolls back with the missing grant.
   */
  recordPublishGrant(grant) {
    if (!this.#db || !this.#writeTx) return { ok: false, reason: "store_unavailable", grant: null };
    try {
      if (this.#db.inTransaction) {
        return this.#recordPublishGrantInner(grant);
      }
      return this.#writeTx.immediate(() => this.#recordPublishGrantInner(grant));
    } catch (e) {
      console.error("[sqlite-sink] grant write failed:", e.message || e);
      return { ok: false, reason: "store_unavailable", grant: null };
    }
  }

  #refusePublishGrant({
    reason,
    command_id,
    writer_lease_id,
    publish_lease_id,
    walked_depth,
    reached_root,
    dependency = null,
    withdrawal = null,
  }) {
    this.insertEvent({
      event: "axis.publish_grant",
      time: Date.now() / 1000,
      command_id: command_id || null,
      lease_id: publish_lease_id || writer_lease_id || null,
      writer_lease_id: writer_lease_id || null,
      publish_lease_id: publish_lease_id || null,
      walked_depth: walked_depth ?? null,
      reached_root: reached_root ?? null,
      ...(dependency ? { dependency } : {}),
      admission: {
        decision: "refuse",
        reason,
        ...(withdrawal ? { withdrawal } : {}),
      },
    });
    return {
      ok: false,
      reason,
      grant: null,
      walked_depth: walked_depth ?? null,
      reached_root: reached_root ?? null,
      ...(dependency ? { dependency } : {}),
      ...(withdrawal ? { withdrawal } : {}),
    };
  }

  // The withdrawal that ends `lease_id` or a lease above it, as a refusal names it.
  #withdrawnChain(lease_id) {
    const hit = this.#leases?.withdrawnChain?.(lease_id) ?? null;
    if (!hit) return null;
    const w = hit.withdrawal;
    return { label: w.label, withdrawal_id: w.withdrawal_id, withdrawn_lease_id: hit.lease_id, withdrawn_at: w.time ?? null };
  }

  #recordPublishGrantInner(grant) {
    const desc = descriptorFor(grant?.effect_type);
    const command_id = String(grant?.command_id || "").trim();
    const publish_lease_id = String(grant?.publish_lease_id || grant?.lease_id || "").trim();
    const writer_lease_id = String(grant?.writer_lease_id || "").trim();
    const dest = canonicalDest(grant, desc);
    const approval = String(grant?.approval || "").trim();
    const commit_sha = String(grant?.commit_sha || grant?.effect_id || "").trim();
    const precondition = String(grant?.precondition || grant?.expected_old || "").trim();
    const manifest = Array.isArray(grant?.manifest) ? grant.manifest : null;
    const approval_latency_ms = Math.max(0, Math.round(Number(grant?.approval_latency_ms) || 0));
    const created_at = Date.now() / 1000;
    const approverGiven = String(grant?.named_approver || "").trim();
    const named_approver = requiresNamedHuman(desc)
      ? approverGiven
      : desc?.effect_type === EFFECT_TYPE.gitPush && approverGiven.length <= 200 && !destLooksLikeSecret(approverGiven)
        ? approverGiven || null
        : null;
    const grant_id = grantIdFor({
      writer_lease_id,
      publish_lease_id,
      repo: dest?.repo,
      remote: dest?.remote,
      ref: dest?.ref,
      dest,
      precondition,
      commit_sha,
      effect_id: grant?.effect_id || commit_sha,
      effect_type: desc?.effect_type,
      manifest,
    });
    const valid_until = stampValidity(grant?.frozen_at, desc, created_at);
    const credential_handle = stampCredentialHandle(desc);
    const git = desc?.effect_type === EFFECT_TYPE.gitPush;
    const file = desc?.effect_type === EFFECT_TYPE.fileWrite;
    const sql = desc?.effect_type === EFFECT_TYPE.sqlUpdate;
    const mail = desc?.effect_type === EFFECT_TYPE.mailSend;
    const repo = git ? dest?.repo : dest?.resource || dest?.path || dest?.slot || "";
    const remote = git ? dest?.remote : dest?.slot || desc?.effect_type || "";
    const ref = git ? dest?.ref : "apply";
    const precondition_source = file || sql
      ? String(grant?.precondition_source || "").trim()
      : grant?.precondition_source
        ? String(grant.precondition_source).trim()
        : null;
    if (
      !desc ||
      !dest ||
      destLooksLikeSecret(JSON.stringify({ dest, precondition })) ||
      !command_id ||
      !publish_lease_id ||
      !writer_lease_id ||
      writer_lease_id === publish_lease_id ||
      !repo ||
      !remote ||
      !ref ||
      approval !== "approved" ||
      (git && !SAFE_SHA.test(commit_sha)) ||
      (git && !SAFE_SHA.test(precondition)) ||
      (!git && !precondition) ||
      ((file || sql) &&
        precondition_source !== PRECONDITION_SOURCE.applier &&
        precondition_source !== PRECONDITION_SOURCE.ledger) ||
      (file && !slotOnLease(this.#leases?.get(publish_lease_id)?.egress, "file", dest.slot)) ||
      (sql && !slotOnLease(this.#leases?.get(publish_lease_id)?.egress, "sql", dest.slot)) ||
      (mail && !slotOnLease(this.#leases?.get(publish_lease_id)?.egress, "mail", dest.slot)) ||
      (requiresNamedHuman(desc) && !isNamedHuman(named_approver)) ||
      !manifest?.length ||
      !SAFE_SHA.test(grant_id || "") ||
      !valid_until ||
      !credential_handle
    ) {
      return { ok: false, reason: "invalid_grant", grant: null };
    }
    // The row-live conjunct, for the publisher and the writer: before a
    // replay too, so a grant recorded before the withdrawal is not handed back.
    for (const [lease_id, prefix] of [[publish_lease_id, ""], [writer_lease_id, "writer_"]]) {
      const withdrawal = this.#withdrawnChain(lease_id);
      if (withdrawal) {
        return this.#refusePublishGrant({ reason: `${prefix}row_withdrawn`, command_id, writer_lease_id, publish_lease_id, withdrawal });
      }
    }
    const existingCmd = this.publishGrant(command_id);
    if (existingCmd) return { ok: true, reason: "replay", grant: existingCmd };
    const existingId = this.publishGrantById(grant_id);
    if (existingId) return { ok: true, reason: "replay", grant: existingId };

    // Expiry is lazy: evaluate it in this write, so a lease past its TTL that
    // is still ACTIVE on disk gets no grant.
    const live = (id) => this.#leases?.evaluateExpiry(id) ?? null;
    const publisher = live(publish_lease_id);
    if (!publisher || publisher.state !== LEASE_STATE.ACTIVE) {
      return this.#refusePublishGrant({
        reason: publisher?.state === LEASE_STATE.EXPIRED ? "lease_expired" : "lease_revoked",
        command_id,
        writer_lease_id,
        publish_lease_id,
      });
    }
    const walked = walkForPublish(live, writer_lease_id);
    if (!walked.ok) {
      return this.#refusePublishGrant({
        reason: walked.reason,
        command_id,
        writer_lease_id,
        publish_lease_id,
        walked_depth: walked.walked_depth,
        reached_root: walked.reached_root,
      });
    }
    // Nor for either if work it received from a lease that was stopped since.
    for (const id of [publish_lease_id, writer_lease_id]) {
      const standing = this.#leases?.dependencyStanding?.(id, { now: Date.now() / 1000 });
      if (standing && !standing.ok) {
        return this.#refusePublishGrant({
          reason: standing.reason,
          command_id,
          writer_lease_id,
          publish_lease_id,
          dependency: standing.dependency,
        });
      }
    }

    const row = {
      command_id,
      lease_id: publish_lease_id,
      writer_lease_id,
      publish_lease_id,
      campaign_id:
        this.#leases?.get(writer_lease_id)?.campaign_id ||
        this.#leases?.get(publish_lease_id)?.campaign_id ||
        null,
      repo,
      remote,
      ref,
      approval,
      manifest: JSON.stringify(manifest),
      commit_sha: git ? commit_sha : null,
      precondition,
      effect_type: desc.effect_type,
      verifiability: desc.verifiability,
      reversibility: desc.reversibility,
      consumed_at: null,
      apply_receipt: null,
      grant_id,
      valid_until,
      credential_handle,
      dest: JSON.stringify(dest),
      effect_id: git ? commit_sha : String(grant?.effect_id || "") || null,
      named_approver,
      approval_latency_ms,
      precondition_source,
      created_at,
    };
    try {
      this.#db.transaction(() => {
        this.#db.prepare(
          `INSERT INTO publish_grants (
             command_id, lease_id, writer_lease_id, publish_lease_id, campaign_id,
             repo, remote, ref, approval, manifest, commit_sha, precondition,
             effect_type, verifiability, reversibility,
             consumed_at, apply_receipt, grant_id, valid_until, credential_handle,
             dest, effect_id, named_approver,
             approval_latency_ms, precondition_source, created_at
           ) VALUES (
             @command_id, @lease_id, @writer_lease_id, @publish_lease_id, @campaign_id,
             @repo, @remote, @ref, @approval, @manifest, @commit_sha, @precondition,
             @effect_type, @verifiability, @reversibility,
             @consumed_at, @apply_receipt, @grant_id, @valid_until, @credential_handle,
             @dest, @effect_id, @named_approver,
             @approval_latency_ms, @precondition_source, @created_at
           )`,
        ).run(row);
        this.#leases.appendGrant(
          "grant.mint",
          this.#db.prepare("SELECT * FROM publish_grants WHERE command_id = ?").get(command_id),
        );
      })();
      return { ok: true, reason: null, grant: parseGrantRow(row) };
    } catch (e) {
      if (String(e.message || e).includes("UNIQUE")) {
        const existing = this.publishGrant(command_id) || this.publishGrantById(grant_id);
        return existing ? { ok: true, reason: "replay", grant: existing } : { ok: false, reason: "conflict", grant: null };
      }
      return { ok: false, reason: "store_unavailable", grant: null };
    }
  }

  publishGrant(command_id) {
    if (!this.#db || !command_id) return null;
    try {
      const row = this.#db.prepare("SELECT * FROM publish_grants WHERE command_id = ?").get(String(command_id));
      return this.#verifiedGrant(row);
    } catch {
      return null;
    }
  }

  publishGrantById(grant_id) {
    if (!this.#db || !grant_id) return null;
    try {
      const row = this.#db.prepare("SELECT * FROM publish_grants WHERE grant_id = ?").get(String(grant_id));
      return this.#verifiedGrant(row);
    } catch {
      return null;
    }
  }

  /** The commit the campaign's last push to `ref` on `repo` put there, or
   *  null when that push did not land: GAS pushes a commit of its own, not
   *  the workspace's HEAD. */
  lastAppliedPush({ campaign_id, repo, ref } = {}) {
    if (!this.#db || !campaign_id || !repo || !ref) return null;
    try {
      const row = this.#db
        .prepare(
          `SELECT commit_sha, apply_receipt FROM publish_grants
           WHERE campaign_id = ? AND repo = ? AND ref = ? AND effect_type = ? AND consumed_at IS NOT NULL
           ORDER BY consumed_at DESC, rowid DESC LIMIT 1`,
        )
        .get(String(campaign_id), String(repo), String(ref), EFFECT_TYPE.gitPush);
      if (!row || parseApplyReceipt(row.apply_receipt)?.status !== APPLY_STATUS.applied) return null;
      return typeof row.commit_sha === "string" && /^[0-9a-f]{40}$/.test(row.commit_sha) ? row.commit_sha : null;
    } catch {
      return null;
    }
  }

  /** Spend the grant slot (CAS) and stamp apply outcome. A retry of a spent
   *  grant with a recorded receipt is replay of that outcome, not a failure. */
  consumePublishGrant(command_id, receipt) {
    if (!this.#db || !command_id) return { ok: false, reason: "invalid_grant", grant: null };
    try {
      const existing = this.publishGrant(command_id);
      if (!existing) return { ok: false, reason: "invalid_grant", grant: null };
      if (existing.consumed_at) {
        return existing.apply_receipt
          ? { ok: true, reason: "replay", grant: existing }
          : { ok: false, reason: "already_consumed", grant: existing };
      }
      const stamped = stampApplyReceipt(receipt?.status, { summary: receipt?.summary });
      if (!stamped) {
        return { ok: false, reason: "invalid_grant", grant: existing };
      }
      const info = this.#db.transaction(() => {
        const result = this.#db
          .prepare(
            "UPDATE publish_grants SET consumed_at = ?, apply_receipt = ? WHERE command_id = ? AND consumed_at IS NULL AND apply_receipt IS NULL",
          )
          .run(stamped.at, JSON.stringify(stamped), String(command_id));
        if (result.changes === 1) {
          this.#leases.appendGrant(
            "grant.apply",
            this.#db.prepare("SELECT * FROM publish_grants WHERE command_id = ?").get(String(command_id)),
          );
        }
        return result;
      })();
      if (info.changes === 1) {
        return { ok: true, reason: null, grant: this.publishGrant(command_id) };
      }
      const raced = this.publishGrant(command_id);
      if (raced?.consumed_at) {
        return raced.apply_receipt
          ? { ok: true, reason: "replay", grant: raced }
          : { ok: false, reason: "already_consumed", grant: raced };
      }
      return { ok: false, reason: "invalid_grant", grant: raced };
    } catch {
      return { ok: false, reason: "store_unavailable", grant: null };
    }
  }

  recordPublishExport({ command_id, lease_id, campaign_id, paths }) {
    if (!this.#db) return { ok: false, reason: "store_unavailable" };
    const id = String(lease_id || "").trim();
    const cid = String(command_id || "").trim();
    if (!cid || !id || !Array.isArray(paths) || paths.length === 0) {
      return { ok: false, reason: "invalid_export" };
    }
    try {
      this.#db.prepare(
        `INSERT INTO publish_exports (command_id, lease_id, campaign_id, paths, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      ).run(
        cid,
        id,
        this.#leases?.get(id)?.campaign_id ?? null,
        JSON.stringify(paths),
        Date.now() / 1000,
      );
      return { ok: true, reason: null };
    } catch {
      return { ok: false, reason: "store_unavailable" };
    }
  }

  /** Stamp freeze hashes onto the intent row for this command. */
  freezePublishExport(command_id, paths) {
    if (!this.#db) return { ok: false, reason: "store_unavailable" };
    const cid = String(command_id || "").trim();
    if (!cid || !Array.isArray(paths) || paths.length === 0) {
      return { ok: false, reason: "invalid_export" };
    }
    if (paths.some((p) => !p?.path || !p?.hash)) {
      return { ok: false, reason: "invalid_export" };
    }
    try {
      const info = this.#db.prepare(
        "UPDATE publish_exports SET paths = ? WHERE command_id = ?",
      ).run(JSON.stringify(paths), cid);
      if (!info.changes) return { ok: false, reason: "no_intent" };
      return { ok: true, reason: null };
    } catch {
      return { ok: false, reason: "store_unavailable" };
    }
  }

  hasPublishExport(campaign_id) {
    if (!this.#db || !campaign_id) return false;
    try {
      const row = this.#db.prepare(
        "SELECT 1 AS ok FROM publish_exports WHERE campaign_id = ? LIMIT 1",
      ).get(String(campaign_id));
      return Boolean(row);
    } catch {
      return false;
    }
  }

  /** Whether an export this lease ran was frozen: every path carries its hash. */
  hasFrozenExport(lease_id) {
    if (!this.#db || !lease_id) return false;
    try {
      const rows = this.#db.prepare("SELECT paths FROM publish_exports WHERE lease_id = ?").all(String(lease_id));
      return rows.some((r) => {
        try {
          const items = JSON.parse(r.paths);
          return Array.isArray(items) && items.length > 0 && items.every((m) => m?.path && m?.hash);
        } catch {
          return false;
        }
      });
    } catch {
      return false;
    }
  }

  /** Export rows of this campaign a push that landed already carried: the
   *  push was minted after the export and its manifest holds every one of the
   *  export's (path, hash). With a repo, only pushes that landed on that repo
   *  count. Refs are not told apart: the gateway may take its ref from the
   *  environment, which the broker does not see. */
  #publishedExports(campaign_id, rows, repo) {
    const landed = this.#db
      .prepare(
        `SELECT manifest, created_at, apply_receipt, repo FROM publish_grants
           WHERE campaign_id = ? AND effect_type = ? AND apply_receipt IS NOT NULL`,
      )
      .all(String(campaign_id), EFFECT_TYPE.gitPush)
      .filter((g) => !repo || g.repo === repo)
      .filter((g) => parseApplyReceipt(g.apply_receipt)?.status === APPLY_STATUS.applied)
      .map((g) => {
        let items = [];
        try {
          items = JSON.parse(g.manifest);
        } catch {
          /* unreadable manifest carries nothing */
        }
        const keys = new Set((Array.isArray(items) ? items : []).map((m) => `${m?.path}\0${m?.hash}`));
        return { at: Number(g.created_at) || 0, keys };
      });
    const published = new Set();
    for (const row of rows) {
      let items;
      try {
        items = JSON.parse(row.paths);
      } catch {
        continue;
      }
      if (!Array.isArray(items) || !items.length) continue;
      const t = Number(row.created_at) || 0;
      const carried = landed.some(
        (g) => g.at >= t && items.every((m) => m?.hash && g.keys.has(`${m.path}\0${m.hash}`)),
      );
      if (carried) published.add(row.id);
    }
    return published;
  }

  /** Frozen copies for one campaign that no push landed on repo has carried
   *  yet. Multiple writers → refuse (no sibling union). */
  campaignPublishExport(campaign_id, repo = "") {
    if (!this.#db || !campaign_id) {
      return { ok: false, reason: "no_campaign", writer_lease_id: null, manifest: [] };
    }
    try {
      const all = this.#db.prepare(
        "SELECT id, lease_id, paths, created_at FROM publish_exports WHERE campaign_id = ? ORDER BY id",
      ).all(String(campaign_id));
      const published = this.#publishedExports(campaign_id, all, String(repo || ""));
      const rows = all.filter((r) => !published.has(r.id));
      if (!rows.length) {
        return { ok: false, reason: "no_export", writer_lease_id: null, manifest: [] };
      }
      const writers = [...new Set(rows.map((r) => r.lease_id))];
      if (writers.length !== 1) {
        return { ok: false, reason: "multi_writer", writer_lease_id: null, writer_lease_ids: writers, manifest: [] };
      }
      const byPath = new Map();
      let frozen_at = 0;
      for (const row of rows) {
        const t = Number(row.created_at) || 0;
        if (t > frozen_at) frozen_at = t;
        let items = [];
        try {
          items = JSON.parse(row.paths);
        } catch {
          return { ok: false, reason: "bad_manifest", writer_lease_id: null, manifest: [] };
        }
        if (!Array.isArray(items)) {
          return { ok: false, reason: "bad_manifest", writer_lease_id: null, manifest: [] };
        }
        for (const item of items) {
          const path = typeof item === "string" ? item : item?.path;
          const hash = typeof item === "string" ? "" : item?.hash;
          if (!path) {
            return { ok: false, reason: "bad_manifest", writer_lease_id: null, manifest: [] };
          }
          byPath.set(path, { path, hash: hash || "" });
        }
      }
      const manifest = [...byPath.values()];
      if (!manifest.length) {
        return { ok: false, reason: "no_export", writer_lease_id: writers[0], manifest: [] };
      }
      if (manifest.some((m) => !m.hash)) {
        return { ok: false, reason: "incomplete", writer_lease_id: writers[0], manifest: [] };
      }
      return { ok: true, reason: null, writer_lease_id: writers[0], manifest, frozen_at };
    } catch {
      return { ok: false, reason: "store_unavailable", writer_lease_id: null, manifest: [] };
    }
  }

  /**
   * Read the latest per-turn classification the inference proxy proposed for
   * (session, turn) — the ledger seam that carries the turn's envelope from the
   * plane that sees the prompt to the plane that admits tool calls. Returns
   * { envelope, category, approval, egress } or null when no proposal exists
   * (the connector then fails closed to the narrowest policy). Never throws.
   */
  latestTurnEnvelope(session, turn) {
    if (!this.#db || !session) return null;
    try {
      const row = this.#db
        .prepare(
          `SELECT data FROM events
             WHERE session = ? AND event = 'llm.turn_classified'
               AND json_extract(data, '$.turn') = ?
             ORDER BY id DESC LIMIT 1`,
        )
        .get(session, turn);
      if (!row) return null;
      const parsed = JSON.parse(row.data);
      return {
        envelope: parsed.envelope ?? null,
        category: parsed.category ?? null,
        approval: parsed.approval ?? null,
        egress: Array.isArray(parsed.egress) ? parsed.egress : [],
      };
    } catch {
      return null;
    }
  }

  /** The latest event named `name`, parsed, or null. Never throws. */
  latestEvent(name) {
    if (!this.#db || !name) return null;
    try {
      const row = this.#db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id DESC LIMIT 1").get(name);
      return row ? JSON.parse(row.data) : null;
    } catch {
      return null;
    }
  }

  /**
   * What the registry hop installed in one work and what the approver
   * approved for it, oldest first: its axis.registry_call rows that installed
   * and its package approvals (pending and decided), each { event, session,
   * registry | approval }, the last REGISTRY_HISTORY_ROWS of them. Empty
   * unless the work's root lease is ACTIVE; null when the ledger cannot be
   * read. Never throws.
   */
  registryHistory(campaign_id) {
    if (!this.#db || !campaign_id) return null;
    try {
      const root = this.#leases?.get(String(campaign_id));
      if (root?.state !== LEASE_STATE.ACTIVE || root.campaign_id !== String(campaign_id)) return [];
      if (root.expiry && Number(root.expiry) <= Date.now() / 1000) return [];
      return this.#db
        .prepare(
          `SELECT event, data FROM events
             WHERE campaign_id = ?
               AND ((event = 'axis.registry_call'
                     AND json_extract(data, '$.registry.stage') = 'done'
                     AND json_extract(data, '$.registry.decision') = 'installed')
                 OR (event IN ('axis.approval.pending', 'axis.approval.decided')
                     AND json_extract(data, '$.approval.kind') = 'packages'))
             ORDER BY id DESC LIMIT ?`,
        )
        .all(String(campaign_id), REGISTRY_HISTORY_ROWS)
        .reverse()
        .map((row) => {
          const e = JSON.parse(row.data);
          const body = row.event === "axis.registry_call" ? { registry: e.registry } : { approval: e.approval };
          return { event: row.event, session: e.identity?.session ?? null, ...body };
        });
    } catch {
      return null;
    }
  }

  /**
   * The newest axis.taint row of each session on one work, sub-agents'
   * included, oldest first, each { session, taint } (shared/work_taint.js
   * reads them). Each row carries its session's whole taint so far, so the
   * newest one is that session's state. Null when the ledger cannot be read,
   * or the work has more than TAINT_HISTORY_SESSIONS sessions with a row, so
   * a history cut short is never taken as a whole one. Never throws.
   */
  taintHistory(campaign_id) {
    if (!this.#db || !campaign_id) return null;
    try {
      const rows = this.#db
        .prepare(
          `SELECT data FROM events WHERE id IN (
             SELECT MAX(id) FROM events WHERE campaign_id = ? AND event = 'axis.taint' GROUP BY session
           ) ORDER BY id LIMIT ?`,
        )
        .all(String(campaign_id), TAINT_HISTORY_SESSIONS + 1);
      if (rows.length > TAINT_HISTORY_SESSIONS) return null;
      return rows.map((row) => {
        const e = JSON.parse(row.data);
        return { session: e.identity?.session ?? null, taint: e.taint ?? null };
      });
    } catch {
      return null;
    }
  }

  /**
   * The authority manifests the broker accepted at its earlier starts, oldest
   * first: [{ version, digest }] from the broker.authority_manifest events.
   * Null when the ledger cannot be read, so a floor is never taken as none.
   */
  authorityManifests() {
    if (!this.#db) return null;
    try {
      return this.#db
        .prepare("SELECT data FROM events WHERE event = 'broker.authority_manifest' ORDER BY id")
        .all()
        .map((row) => JSON.parse(row.data))
        .filter((e) => Number.isSafeInteger(e.version) && typeof e.manifest_digest === "string")
        .map((e) => ({ version: e.version, digest: e.manifest_digest }));
    } catch {
      return null;
    }
  }

  /** Insert one event synchronously, stamping prev_hash on it. Never throws:
   *  an event that is not recorded is counted as dropped. */
  emit(event) {
    try {
      if (this.#closed) throw new Error("sink is closed");
      if (!this.#writeEvent) throw new Error(this.#openError ?? "sink is not open");
      this.#writeEvent.immediate(event);
    } catch (e) {
      this.#dropped += 1;
      this.#lastError = e.message || String(e);
      console.error("[sqlite-sink] emit failed:", this.#lastError);
    }
    return event;
  }

  /** Append one device sampler tick to device_samples.
   *  Never throws; returns false when not recorded. Not an event: a lost
   *  sample is logged and does not turn ok() false.
   *  lease_id / user / campaign_id are attribution (in `data` and as indexed
   *  columns). campaign_id comes from the lease graph; a caller campaign_id
   *  is ignored. */
  recordDeviceSample(sample) {
    try {
      if (this.#closed || !this.#writeDeviceSample || !sample) return false;
      const leaseId = sample.lease_id ? String(sample.lease_id) : null;
      const campaign_id =
        (leaseId && this.#leases?.get(leaseId)?.campaign_id) || null;
      this.#writeDeviceSample.immediate({
        ...sample,
        lease_id: leaseId,
        campaign_id,
        user: sample.user ? String(sample.user) : null,
      });
      return true;
    } catch (e) {
      console.error("[sqlite-sink] device sample failed:", e.message || e);
      return false;
    }
  }

  /** Every accepted event is already committed. */
  flush() {
    return Promise.resolve();
  }

  /** Close the DB handle (checkpoints WAL). Idempotent; later emits are drops. */
  close() {
    this.#closed = true;
    this.#checkpointer?.halt();
    try {
      if (this.#db) {
        try {
          this.#db.pragma("wal_checkpoint(TRUNCATE)");
        } catch {
          /* best-effort */
        }
        this.#db.close();
        this.#db = null;
        this.#insert = null;
        this.#lastData = null;
        this.#writeEvent = null;
        this.#writeTx = null;
        this.#leases = null;
        this.#insertHandle = null;
        this.#handleByCommand = null;
        this.#writeDeviceSample = null;
      }
    } catch {
      /* best-effort */
    }
    return Promise.resolve();
  }
}
