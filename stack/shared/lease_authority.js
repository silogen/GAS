// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// D3 runtime authority graph. Same AUDIT_DB as events.
//
// Snapshot (source of authority): lease_id, parent_lease_id, campaign_id,
// lease_epoch, state, expiry. campaign_id is the root lease_id, written at mint
// from a parent-chain walk (not inherited from the parent's column) and never
// updated. Extending a parent whose campaign_id disagrees with that walk is
// campaign_drift. The parent chain remains the ground truth; the column is a
// derived join key.
// States: ACTIVE → DRAINING → REVOKED.
// ACTIVE → COMPLETING (end) → COMPLETED (idle cone). Children still renew
// under COMPLETING; no new children or parent submits.
// EXPIRED is nested min(parent, child) TTL (default 7d sliding on the root,
// slid by each admitted call: slideExpiry).
// AXIS_NEW_WORK / AXIS_COMPLETE are per-invocation, not connector config.
// Kill-on-expiry is M3 (in_flight registry + expiry watcher), not Completing.
// Commands: mint | renew | authority_change | revoke | complete_drain | complete.
// Replay: command_id apply-once. Payload mismatch on the same id is fail-closed.
// Fencing: renew and authority_change CAS on expected_epoch.
// authority_change bumps lease_epoch. revoke does not. A mint that `succeeds`
// a lease (it replaces one whose authority changed) starts at its epoch + 1.
// Successful non-replay commands also append authority_history (own hash chain).
// Commands that change a row append the authority log (authority_log.js, L4)
// in the same transaction, and so does each change no command asks for:
// EXPIRED, an idle cone joining COMPLETED, a legacy root's first expiry, an
// identity stamp. An admitted call's slide is not logged here; its
// axis.toolcall.intent event carries it. Every row a command acts on is first
// compared with the log's replay; a row edited outside this class is
// state_mismatch.
// Node / OTEL are not written here.

import {
  bindAuthorityChain,
  migrateAuthorityChain,
} from "./authority_chain.js";
import {
  AuthorityFold,
  DEPENDS_KIND,
  L4_TYPE,
  ROW_KIND,
  authorityLogStarted,
  bindAuthorityLog,
  grantApplyDigest,
  grantDigest,
  l4TypeForLeaseOp,
  migrateAuthorityLog,
  rowRecordId,
  stampLabel,
  startAuthorityLog,
} from "./authority_log.js";

export const LEASE_STATE = {
  ACTIVE: "ACTIVE",
  COMPLETING: "COMPLETING",
  DRAINING: "DRAINING",
  REVOKED: "REVOKED",
  COMPLETED: "COMPLETED",
  EXPIRED: "EXPIRED",
};

export const LEASE_OP = {
  mint: "mint",
  renew: "renew",
  authority_change: "authority_change",
  revoke: "revoke",
  complete_drain: "complete_drain",
  complete: "complete",
};

export const LEASE_CODE = {
  store_unavailable: "store_unavailable",
  conflict: "conflict",
  not_found: "not_found",
  epoch_mismatch: "epoch_mismatch",
  parent_not_active: "parent_not_active",
  not_active: "not_active",
  invalid_op: "invalid_op",
  invalid_state: "invalid_state",
  campaign_drift: "campaign_drift",
  lease_expired: "lease_expired",
  lease_completed: "lease_completed",
  lease_completing: "lease_completing",
  resume_unresolved: "resume_unresolved",
  conflicting_intent: "conflicting_intent",
  state_mismatch: "state_mismatch",
  principal_mismatch: "principal_mismatch",
  row_withdrawn: "row_withdrawn",
};

/** An approved plan's digest, as an execution lease carries it. */
export const PLAN_DIGEST = /^sha256:[0-9a-f]{64}$/;

/** The revoke a writer issues when a lease no longer fits what is in force. */
export const authorityRevokeId = (lease_id) => `revoke:authority:${lease_id}`;
/** Ends a lease is put to as work ends, not stopped (endedNormally), each
 *  the prefix of its revoke's command id: replaced by a lease minted to
 *  succeed it (a carry, a turn re-admitted), a sub-agent that answered, or
 *  withdrawn because what is in force no longer grants it and nothing was
 *  admitted in its place. */
export const LEASE_END = Object.freeze({ replaced: "replaced", subagent: "subagent-end", withdrawn: "withdrawn" });
export const endCommandId = (end, lease_id) => `${end}:${lease_id}`;
/** The revoke of `lease_id` that came with the end of `top`, a lease above
 *  it: ending a lease ends its whole cone. `retire:<id>` is a stop, so a
 *  stop of a lease after its cone's end is a command of its own. */
export const coneEndId = (top, lease_id) => `cascade:${top}:${lease_id}`;
/** The revoke of `lease_id`, under `top`, a turn's lease set aside for a later
 *  turn: its turn is over, and `top` itself still waits. Not `turn-over:`,
 *  which is a turn's own lease and lets a confirmed mail out (broker/checks.js). */
export const asideEndId = (top, lease_id) => `aside:${top}:${lease_id}`;

const STAGING_COMMIT_ID = /^[a-z0-9-]{1,64}$/;
const MAX_DEPENDENCY_COMMITS = 16;
/** How many leases one lease's work may reach: a check walks them all. */
export const MAX_DEPENDENCIES = 1024;
/** What a refusal for that limit (dependency_limit) tells the agent. */
export const DEPENDENCY_LIMIT_WHY =
  `this work links more than ${MAX_DEPENDENCIES} leases, more than each check follows; no lease was found stopped, ` +
  "and an operator can start new work (AXIS_NEW_WORK)";
const MAX_DEPENDENCY_CHAIN = 32;

/** Root-only sliding TTL. Override with AXIS_LEASE_TTL_SEC. */
export const DEFAULT_LEASE_TTL_SEC = 7 * 24 * 3600;

export function leaseTtlSec(env = {}) {
  const n = Number.parseInt(env.AXIS_LEASE_TTL_SEC ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_LEASE_TTL_SEC;
}

export function isResumable(row) {
  return Boolean(row) && row.state === LEASE_STATE.ACTIVE;
}

const LEASE_COLUMNS =
  "lease_id, parent_lease_id, campaign_id, lease_epoch, state, expiry, envelope, policy_digest, egress, axis, cred_ref, " +
  "principal_user, principal_tenant, principal_workspace, principal_uid, principal_source, authority_version, subagent_depth, plan_digest, authority_epoch, succeeds";

const OPS = new Set(Object.values(LEASE_OP));
/** The most leases there may be above one. Mint, renew and broker/checks.js liveLease refuse a longer chain. */
export const MAX_LINEAGE_DEPTH = 32;

function nowEpoch() {
  return Date.now() / 1000;
}

function payloadOf(cmd) {
  return {
    op: cmd.op,
    lease_id: cmd.lease_id ?? null,
    parent_lease_id: cmd.parent_lease_id ?? null,
    expected_epoch: cmd.expected_epoch ?? null,
    // envelope is authority-relevant: the same mint command_id must not be
    // replayed with a different capability class. policy_digest is a derived
    // verification artifact and deliberately stays out of the replay key.
    envelope: cmd.envelope ?? null,
    egress: egressPayload(cmd.egress),
    principal_user: cmd.principal_user ?? null,
    principal_tenant: cmd.principal_tenant ?? null,
    principal_workspace: cmd.principal_workspace ?? null,
    // Only when present, so a mint without capabilities replays as before.
    ...(axisPayload(cmd.axis) ? { axis: axisPayload(cmd.axis) } : {}),
    // Likewise a principal the kernel did not name.
    ...(cmd.principal_uid != null
      ? { principal_uid: cmd.principal_uid, principal_source: cmd.principal_source ?? null }
      : {}),
    ...(subagentDepthOf(cmd) ? { subagent_depth: subagentDepthOf(cmd) } : {}),
    ...(ttlOf(cmd) ? { ttl_sec: ttlOf(cmd) } : {}),
    ...(typeof cmd.plan_digest === "string" && PLAN_DIGEST.test(cmd.plan_digest)
      ? { plan_digest: cmd.plan_digest }
      : {}),
    ...(successorOf(cmd) ? { succeeds: successorOf(cmd) } : {}),
  };
}

/** The lease a mint replaces because its authority changed; null for a new lease. */
function successorOf(cmd) {
  return typeof cmd.succeeds === "string" && cmd.succeeds ? cmd.succeeds : null;
}

/** A subagent's lease carries how deep it delegates (1 below a top-level
 *  turn); any other lease null. */
function subagentDepthOf(cmd) {
  return Number.isInteger(cmd.subagent_depth) && cmd.subagent_depth > 0 ? cmd.subagent_depth : null;
}

/** A mint's own TTL in seconds, which can only shorten the authority's. */
function ttlOf(cmd) {
  return Number.isInteger(cmd.ttl_sec) && cmd.ttl_sec > 0 ? cmd.ttl_sec : null;
}

function parseEgress(raw) {
  if (raw == null || raw === "") return [];
  if (Array.isArray(raw)) return raw;
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

function egressPayload(raw) {
  const list = parseEgress(raw);
  return list.length === 0 ? null : JSON.stringify(list);
}

function parseExpiry(raw) {
  if (raw == null || raw === "") return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

/** A lease's AXIS capability names (catalog `axis`), sorted and unique. */
function parseAxis(raw) {
  let list = raw;
  if (typeof raw === "string") {
    try {
      list = JSON.parse(raw);
    } catch {
      return [];
    }
  }
  if (!Array.isArray(list)) return [];
  return [...new Set(list.filter((n) => typeof n === "string" && n))].sort();
}

function axisPayload(raw) {
  const list = parseAxis(raw);
  return list.length === 0 ? null : JSON.stringify(list);
}

function snapshot(row) {
  if (!row) return null;
  return {
    lease_id: row.lease_id,
    parent_lease_id: row.parent_lease_id ?? null,
    campaign_id: row.campaign_id ?? (row.parent_lease_id ? null : row.lease_id),
    lease_epoch: row.lease_epoch,
    state: row.state,
    expiry: parseExpiry(row.expiry),
    envelope: row.envelope ?? null,
    policy_digest: row.policy_digest ?? null,
    egress: parseEgress(row.egress),
    axis: parseAxis(row.axis),
    cred_ref: row.cred_ref ?? null,
    principal_user: row.principal_user ?? null,
    principal_tenant: row.principal_tenant ?? null,
    principal_workspace: row.principal_workspace ?? null,
    principal_uid: row.principal_uid ?? null,
    principal_source: row.principal_source ?? null,
    plan_digest: row.plan_digest ?? null,
    subagent_depth: row.subagent_depth ?? null,
    authority_epoch: row.authority_epoch ?? null,
    succeeds: row.succeeds ?? null,
  };
}

function fail(code, extra = {}) {
  return {
    ok: false,
    replay: extra.replay === true,
    code,
    lease: extra.lease ?? null,
    error: extra.error ?? code,
    candidates: extra.candidates ?? null,
    ...(extra.stopped_lease_id ? { stopped_lease_id: extra.stopped_lease_id } : {}),
    ...(extra.withdrawal ? { withdrawal: extra.withdrawal } : {}),
  };
}

function okResult(lease, { replay = false } = {}) {
  return { ok: true, replay, code: replay ? "replay" : "ok", lease, error: null };
}

/**
 * Walk parent_lease_id to the root. The column is not consulted for the answer;
 * it is only compared so a drifted parent cannot be extended.
 */
function walkRootId(get, lease) {
  let row = lease;
  const seen = new Set();
  while (row?.parent_lease_id) {
    if (seen.has(row.lease_id)) return null;
    seen.add(row.lease_id);
    const parent = get(row.parent_lease_id);
    if (!parent) return null;
    row = parent;
  }
  return row?.lease_id ?? null;
}

/**
 * Publish-time liveness walk. Sibling of walkRootId — do not fold this into
 * mint. Fail-closed: missing row, cycle, or a broken parent pointer truncates.
 * Ancestors are judged before the writer so a revoked parent is not reported
 * as writer_lease_revoked. Non-ACTIVE (DRAINING, REVOKED, anything else) denies.
 */
export function walkForPublish(get, lease_id) {
  const start = get(lease_id);
  if (!start) {
    return {
      ok: false,
      reason: "writer_walk_truncated",
      walked_depth: 0,
      reached_root: false,
    };
  }
  const chain = [];
  const seen = new Set();
  let row = start;
  while (row) {
    if (seen.has(row.lease_id)) {
      return {
        ok: false,
        reason: "writer_walk_truncated",
        walked_depth: chain.length,
        reached_root: false,
      };
    }
    seen.add(row.lease_id);
    chain.push(row);
    if (!row.parent_lease_id) break;
    const parent = get(row.parent_lease_id);
    if (!parent) {
      return {
        ok: false,
        reason: "writer_walk_truncated",
        walked_depth: chain.length,
        reached_root: false,
      };
    }
    row = parent;
  }
  const walked_depth = chain.length;
  const reached_root = chain.length > 0 && chain[chain.length - 1].parent_lease_id == null;
  if (!reached_root) {
    return {
      ok: false,
      reason: "writer_walk_truncated",
      walked_depth,
      reached_root: false,
    };
  }
  for (let i = 1; i < chain.length; i++) {
    if (chain[i].state !== LEASE_STATE.ACTIVE) {
      return {
        ok: false,
        reason: "writer_ancestor_revoked",
        walked_depth,
        reached_root: true,
      };
    }
  }
  if (chain[0].state !== LEASE_STATE.ACTIVE) {
    return {
      ok: false,
      reason: "writer_lease_revoked",
      walked_depth,
      reached_root: true,
    };
  }
  return {
    ok: true,
    reason: null,
    walked_depth,
    reached_root: true,
  };
}

export function migrateLeaseAuthority(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS leases (
      lease_id         TEXT PRIMARY KEY,
      parent_lease_id  TEXT,
      campaign_id      TEXT,
      lease_epoch      INTEGER NOT NULL,
      created_at       REAL NOT NULL,
      scope            TEXT,
      budget           TEXT,
      depth            TEXT,
      expiry           TEXT,
      state            TEXT NOT NULL DEFAULT 'ACTIVE',
      envelope         TEXT,
      policy_digest    TEXT,
      egress           TEXT,
      axis             TEXT,
      cred_ref         TEXT,
      subagent_depth   INTEGER,
      plan_digest      TEXT,
      authority_epoch  TEXT,
      succeeds         TEXT
    );
    CREATE TABLE IF NOT EXISTS lease_commands (
      command_id       TEXT PRIMARY KEY,
      op               TEXT NOT NULL,
      lease_id         TEXT NOT NULL,
      campaign_id      TEXT,
      payload          TEXT NOT NULL,
      resulting_epoch  INTEGER,
      resulting_state  TEXT,
      ok               INTEGER NOT NULL,
      code             TEXT NOT NULL,
      created_at       REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS lease_revokes_by_lease ON lease_commands(lease_id) WHERE op = 'revoke' AND ok = 1;
  `);
  migrateAuthorityChain(db);
  const cols = db.prepare("PRAGMA table_info(leases)").all().map((r) => r.name);
  if (!cols.includes("state")) {
    db.exec("ALTER TABLE leases ADD COLUMN state TEXT NOT NULL DEFAULT 'ACTIVE'");
  }
  if (!cols.includes("campaign_id")) {
    db.exec("ALTER TABLE leases ADD COLUMN campaign_id TEXT");
  }
  backfillLeaseCampaignIds(db);
  db.exec("CREATE INDEX IF NOT EXISTS leases_by_campaign ON leases(campaign_id)");
  // Envelope (catalog capability class) and the digest of the AXIS policy the
  // lease runs under. Nullable: pre-existing leases and the work-root carry the
  // fail-closed default at selection time, not on the row.
  if (!cols.includes("envelope")) {
    db.exec("ALTER TABLE leases ADD COLUMN envelope TEXT");
  }
  if (!cols.includes("policy_digest")) {
    db.exec("ALTER TABLE leases ADD COLUMN policy_digest TEXT");
  }
  if (!cols.includes("egress")) {
    db.exec("ALTER TABLE leases ADD COLUMN egress TEXT");
  }
  // The AXIS capability names the lease was granted (catalog `axis`).
  if (!cols.includes("axis")) {
    db.exec("ALTER TABLE leases ADD COLUMN axis TEXT");
  }
  if (!cols.includes("cred_ref")) {
    db.exec("ALTER TABLE leases ADD COLUMN cred_ref TEXT");
  }
  // The version of the authority manifest the broker minted the lease under
  // (shared/authority_manifest.js); null without one.
  if (!cols.includes("authority_version")) {
    db.exec("ALTER TABLE leases ADD COLUMN authority_version INTEGER");
  }
  // How deep a subagent's lease delegates; null on every other lease.
  if (!cols.includes("subagent_depth")) {
    db.exec("ALTER TABLE leases ADD COLUMN subagent_depth INTEGER");
  }
  // The authority epoch a turn's lease was granted under (shared/authority_epoch.js),
  // as JSON; a child inherits it. Null on the work-root and on older leases.
  if (!cols.includes("authority_epoch")) {
    db.exec("ALTER TABLE leases ADD COLUMN authority_epoch TEXT");
  }
  // The lease this one replaced because its authority changed, whose
  // lease_epoch it continues; null on every other lease.
  if (!cols.includes("succeeds")) {
    db.exec("ALTER TABLE leases ADD COLUMN succeeds TEXT");
  }
  const after = db.prepare("PRAGMA table_info(leases)").all().map((r) => r.name);
  for (const col of ["principal_user", "principal_tenant", "principal_workspace"]) {
    if (!after.includes(col)) {
      db.exec(`ALTER TABLE leases ADD COLUMN ${col} TEXT`);
    }
  }
  // The digest of the approved plan an execution lease was minted for
  // (gateway/unified_server.js submitPlan). Null on every other lease.
  if (!after.includes("plan_digest")) {
    db.exec("ALTER TABLE leases ADD COLUMN plan_digest TEXT");
  }
  // The principal's uid when the kernel named it (principal_source "kernel",
  // the gateway's session door); null on a principal that was only asserted.
  if (!after.includes("principal_uid")) {
    db.exec("ALTER TABLE leases ADD COLUMN principal_uid INTEGER");
  }
  if (!after.includes("principal_source")) {
    db.exec("ALTER TABLE leases ADD COLUMN principal_source TEXT");
  }
  db.exec(
    "CREATE INDEX IF NOT EXISTS leases_by_principal ON leases(principal_user, principal_tenant, principal_workspace)",
  );
  backfillLeasePrincipals(db);
  ensureCampaignJoin(db, "lease_commands", "lease_id");
  ensureCampaignJoin(db, "authority_history", "lease_id");
  migrateAuthorityLog(db);
  // D2 rows have no lease_commands. Adopt them as mint:<lease_id> so the first
  // D3 renew-or-die replays instead of conflicting on "already exists".
  const adopt = db.prepare(`
    INSERT OR IGNORE INTO lease_commands (
      command_id, op, lease_id, campaign_id, payload, resulting_epoch, resulting_state, ok, code, created_at
    ) VALUES (
      @command_id, @op, @lease_id, @campaign_id, @payload, @resulting_epoch, @resulting_state, @ok, @code, @created_at
    )
  `);
  const orphans = db
    .prepare(
      `SELECT lease_id, parent_lease_id, campaign_id, lease_epoch, state, created_at FROM leases
       WHERE NOT EXISTS (
         SELECT 1 FROM lease_commands c WHERE c.command_id = 'mint:' || leases.lease_id
       )`,
    )
    .all();
  const adoptAll = db.transaction((rows) => {
    for (const row of rows) {
      adopt.run({
        command_id: `mint:${row.lease_id}`,
        op: LEASE_OP.mint,
        lease_id: row.lease_id,
        campaign_id: row.campaign_id ?? (row.parent_lease_id ? null : row.lease_id),
        payload: JSON.stringify(
          payloadOf({
            op: LEASE_OP.mint,
            lease_id: row.lease_id,
            parent_lease_id: row.parent_lease_id ?? null,
          }),
        ),
        resulting_epoch: row.lease_epoch,
        resulting_state: row.state || LEASE_STATE.ACTIVE,
        ok: 1,
        code: "ok",
        created_at: row.created_at ?? nowEpoch(),
      });
    }
  });
  adoptAll(orphans);
}

const CAMPAIGN_JOIN = {
  lease_commands: "lease_id",
  authority_history: "lease_id",
  handles: "lease_id",
  envelopes: "writer_lease_id",
  publish_grants: "lease_id",
  publish_exports: "lease_id",
};

function tableExists(db, name) {
  return Boolean(
    db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name),
  );
}

/**
 * Materialize leases.campaign_id onto another ledger table as a join column.
 * Derived copy, not evidence. NULL-fills from the lease row; does not rewrite
 * chained `data` blobs.
 */
export function ensureCampaignJoin(db, table, leaseCol) {
  if (CAMPAIGN_JOIN[table] !== leaseCol) {
    throw new Error(`ensureCampaignJoin: ${table}.${leaseCol} is not a campaign join`);
  }
  if (!tableExists(db, table)) return;
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!cols.includes(leaseCol)) return;
  if (!cols.includes("campaign_id")) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN campaign_id TEXT`);
  }
  db.exec(`CREATE INDEX IF NOT EXISTS ${table}_by_campaign ON ${table}(campaign_id)`);
  if (!tableExists(db, "leases")) return;
  db.exec(`
    UPDATE ${table} SET campaign_id = (
      SELECT COALESCE(l.campaign_id, CASE WHEN l.parent_lease_id IS NULL THEN l.lease_id END)
      FROM leases l WHERE l.lease_id = ${table}.${leaseCol}
    )
    WHERE campaign_id IS NULL AND ${leaseCol} IS NOT NULL
  `);
}

function backfillLeaseCampaignIds(db) {
  const rows = db.prepare("SELECT lease_id, parent_lease_id, campaign_id FROM leases").all();
  if (!rows.length) return;
  const byId = new Map(rows.map((r) => [r.lease_id, r]));
  function rootOf(id, seen = new Set()) {
    const row = byId.get(id);
    if (!row) return id;
    if (row.campaign_id) return row.campaign_id;
    if (!row.parent_lease_id) return row.lease_id;
    if (seen.has(id)) return id;
    seen.add(id);
    return rootOf(row.parent_lease_id, seen);
  }
  const upd = db.prepare(
    "UPDATE leases SET campaign_id = ? WHERE lease_id = ? AND campaign_id IS NULL",
  );
  db.transaction(() => {
    for (const row of rows) {
      if (row.campaign_id) continue;
      const root = rootOf(row.lease_id);
      upd.run(root, row.lease_id);
      row.campaign_id = root;
    }
  })();
}

const STAMP_PRINCIPAL_SQL =
  "UPDATE leases SET principal_user = @principal_user, principal_tenant = @principal_tenant WHERE lease_id = @lease_id";

/**
 * Identity for roots that have none, from their earliest events. Once the
 * authority log has started, LeaseAuthority stamps instead, and logs each one.
 */
function backfillLeasePrincipals(db) {
  if (authorityLogStarted(db)) return;
  const stamp = db.prepare(STAMP_PRINCIPAL_SQL);
  db.transaction(() => {
    for (const s of principalStamps(db)) stamp.run(s);
  })();
}

/** Unstamped roots whose events name a user or tenant, with what to stamp. */
function principalStamps(db) {
  if (!tableExists(db, "events")) return [];
  const first = (field) => `(
    SELECT json_extract(e.data, '$.identity.${field}') FROM events e
    WHERE (e.lease_id = leases.lease_id OR e.campaign_id = leases.lease_id)
      AND json_extract(e.data, '$.identity.${field}') IS NOT NULL
    ORDER BY e.id ASC LIMIT 1
  )`;
  return db
    .prepare(
      `SELECT lease_id, principal_user AS had_user, principal_tenant AS had_tenant,
              COALESCE(principal_user, ${first("user")}) AS principal_user,
              COALESCE(principal_tenant, ${first("tenant")}) AS principal_tenant
         FROM leases
        WHERE parent_lease_id IS NULL AND (principal_user IS NULL OR principal_tenant IS NULL)`,
    )
    .all()
    .filter((s) => s.principal_user !== s.had_user || s.principal_tenant !== s.had_tenant)
    .map(({ lease_id, principal_user, principal_tenant }) => ({ lease_id, principal_user, principal_tenant }));
}

export class LeaseAuthority {
  #db;
  #getLease;
  #insertLease;
  #updateLease;
  #setExpiry;
  #stampPrincipal;
  #getCommand;
  #insertCommand;
  #authority;
  #log;
  #fold = new AuthorityFold();
  #startBroken = null;
  #onIntegrity = null;
  #tx;
  #txn;
  #clock;
  #ttlSec;
  #authorityVersion = null;

  /** onIntegrity(detail) hears every row refused because it disagrees with the log. */
  constructor(db, { clock, ttlSec, onIntegrity = null } = {}) {
    if (!db) {
      throw new Error("LeaseAuthority requires a sqlite handle");
    }
    migrateLeaseAuthority(db);
    this.#db = db;
    this.#clock = typeof clock === "function" ? clock : nowEpoch;
    this.#ttlSec =
      Number.isFinite(ttlSec) && ttlSec > 0 ? ttlSec : DEFAULT_LEASE_TTL_SEC;
    this.#onIntegrity = typeof onIntegrity === "function" ? onIntegrity : null;
    this.#getLease = db.prepare(`SELECT ${LEASE_COLUMNS} FROM leases WHERE lease_id = ?`);
    this.#insertLease = db.prepare(`
      INSERT INTO leases (
        lease_id, parent_lease_id, campaign_id, lease_epoch, created_at, state, expiry,
        envelope, policy_digest, egress, axis, cred_ref,
        principal_user, principal_tenant, principal_workspace, principal_uid, principal_source, authority_version, subagent_depth, plan_digest, authority_epoch, succeeds
      ) VALUES (
        @lease_id, @parent_lease_id, @campaign_id, @lease_epoch, @created_at, @state, @expiry,
        @envelope, @policy_digest, @egress, @axis, @cred_ref,
        @principal_user, @principal_tenant, @principal_workspace, @principal_uid, @principal_source, @authority_version, @subagent_depth, @plan_digest, @authority_epoch, @succeeds
      )
    `);
    this.#updateLease = db.prepare(`
      UPDATE leases SET lease_epoch = @lease_epoch, state = @state WHERE lease_id = @lease_id
    `);
    this.#setExpiry = db.prepare(
      "UPDATE leases SET expiry = @expiry WHERE lease_id = @lease_id",
    );
    this.#stampPrincipal = db.prepare(STAMP_PRINCIPAL_SQL);
    this.#getCommand = db.prepare(
      "SELECT command_id, op, lease_id, payload, resulting_epoch, resulting_state, ok, code FROM lease_commands WHERE command_id = ?",
    );
    this.#insertCommand = db.prepare(`
      INSERT INTO lease_commands (
        command_id, op, lease_id, campaign_id, payload, resulting_epoch, resulting_state, ok, code, created_at
      ) VALUES (
        @command_id, @op, @lease_id, @campaign_id, @payload, @resulting_epoch, @resulting_state, @ok, @code, @created_at
      )
    `);
    this.#authority = bindAuthorityChain(db);
    this.#log = bindAuthorityLog(db);
    this.#startBroken = startAuthorityLog(db, this.#log, { ttlSec: this.#ttlSec }).broken;
    this.#fold.sync(db);
    this.#tx = db.transaction((cmd) => this.#applyInner(cmd));
    this.#txn = db.transaction((fn) => fn());
    this.#stampPrincipals();
  }

  #now() {
    return this.#clock();
  }

  /** Every lease minted from now on records this authority manifest version. */
  setAuthorityVersion(version) {
    this.#authorityVersion = Number.isSafeInteger(version) ? version : null;
  }

  /**
   * A STATE change no lease command asked for, and its log record, in one
   * transaction. A row that disagrees with the log is reported and left alone.
   */
  #logTransition(lease_id, type, payload, write) {
    return this.#txn(() => {
      const before = this.#getLease.get(lease_id);
      if (!before) return false;
      const mismatch = this.#mismatch((fold) => fold.compareLease(before));
      if (mismatch) {
        this.#report({ lease_id, ...mismatch });
        return false;
      }
      write();
      const raw = this.#getLease.get(lease_id);
      this.#log.append({
        type,
        lease_id,
        parent_lease_id: raw.parent_lease_id ?? null,
        epoch: raw.lease_epoch,
        state: raw.state,
        payload: { ...payload, campaign_id: raw.campaign_id ?? null },
      });
      return true;
    });
  }

  /** Identity for a started ledger's unstamped roots (backfillLeasePrincipals), one logged stamp each. */
  #stampPrincipals() {
    for (const s of principalStamps(this.#db)) {
      this.#logTransition(
        s.lease_id,
        L4_TYPE.renew,
        { op: "stamp", principal_user: s.principal_user, principal_tenant: s.principal_tenant },
        () => this.#stampPrincipal.run(s),
      );
    }
  }

  /**
   * The authority log position a decision is taken against: {seq, head}.
   * Read inside the decision's write transaction, it is exact, because every
   * authority change appends in its own write transaction.
   */
  authorityTip() {
    return this.#log.tip();
  }

  /** Unchecked read. Commands check the rows they act on; see getVerified. */
  get(lease_id) {
    if (!lease_id) return null;
    return snapshot(this.#getLease.get(lease_id));
  }

  /**
   * Persist EXPIRED when ACTIVE and broker now is past expiry.
   * Legacy expiry=null is not expired here; first bind/admit touches it.
   */
  evaluateExpiry(lease_id) {
    return this.#expireIfDue(this.get(lease_id));
  }

  /**
   * First touch of a legacy root (expiry=null): now + TTL, logged. Lookup
   * binds with it; a set expiry moves only with an admitted call (slideExpiry).
   */
  touchRootExpiry(lease_id) {
    const row = this.get(lease_id);
    if (!row) return null;
    const rootId = walkRootId((id) => this.get(id), row) || (row.parent_lease_id ? null : row.lease_id);
    if (!rootId) return row;
    const root = this.#expireIfDue(this.get(rootId));
    if (
      !root ||
      (root.state !== LEASE_STATE.ACTIVE && root.state !== LEASE_STATE.COMPLETING)
    ) {
      return root;
    }
    if (root.expiry != null) return root;
    const expiry = this.#now() + this.#ttlSec;
    this.#logTransition(rootId, L4_TYPE.renew, { op: "touch", expiry }, () =>
      this.#setExpiry.run({ lease_id: rootId, expiry }),
    );
    return this.get(rootId);
  }

  /**
   * An admitted call's sliding renew: the root's expiry becomes now + TTL, a
   * child's the earlier of that and its parent's. Not logged: the call's
   * axis.toolcall.intent carries the result (`expiry`), which the fold reads.
   * Run in the admit's write transaction, before that event is written.
   * Null (nothing moved) when a row in the walk disagrees with the log.
   */
  slideExpiry(lease_id) {
    const row = this.getVerified(lease_id);
    if (!row) return null;
    const rootId =
      walkRootId((id) => this.getVerified(id), row) || (row.parent_lease_id ? null : row.lease_id);
    const root = rootId ? this.getVerified(rootId) : null;
    if (
      !root ||
      (root.state !== LEASE_STATE.ACTIVE && root.state !== LEASE_STATE.COMPLETING)
    ) {
      return null;
    }
    this.#setExpiry.run({ lease_id: rootId, expiry: this.#now() + this.#ttlSec });
    if (row.parent_lease_id) this.#touchChildExpiry(row);
    return {
      root_lease_id: rootId,
      root: this.get(rootId).expiry,
      lease: this.get(lease_id).expiry,
      log_seq: this.#log.seq(),
    };
  }

  #effectiveExpiry(row) {
    if (!row) return null;
    let min = row.expiry;
    let cur = row;
    const seen = new Set();
    while (cur) {
      if (cur.expiry != null) {
        min = min == null ? cur.expiry : Math.min(min, cur.expiry);
      }
      if (!cur.parent_lease_id) break;
      if (seen.has(cur.lease_id)) break;
      seen.add(cur.lease_id);
      cur = this.get(cur.parent_lease_id);
    }
    return min;
  }

  #persistExpired(row) {
    if (!row) return;
    if (row.state !== LEASE_STATE.ACTIVE && row.state !== LEASE_STATE.COMPLETING) {
      return;
    }
    this.#logTransition(row.lease_id, L4_TYPE.end, { op: "expire" }, () =>
      this.#updateLease.run({
        lease_id: row.lease_id,
        lease_epoch: row.lease_epoch,
        state: LEASE_STATE.EXPIRED,
      }),
    );
  }

  #expireIfDue(row) {
    if (!row) return row;
    if (row.state !== LEASE_STATE.ACTIVE && row.state !== LEASE_STATE.COMPLETING) {
      return row;
    }
    let due = false;
    let cur = this.getVerified(row.lease_id);
    const seen = new Set();
    while (cur) {
      if (cur.state === LEASE_STATE.EXPIRED) {
        due = true;
        break;
      }
      if (cur.expiry != null && this.#now() >= cur.expiry) {
        due = true;
        break;
      }
      if (!cur.parent_lease_id) break;
      if (seen.has(cur.lease_id)) break;
      seen.add(cur.lease_id);
      cur = this.getVerified(cur.parent_lease_id);
    }
    if (!due) return row;
    this.#persistExpired(row);
    for (const id of this.cone(row.lease_id)) {
      if (id === row.lease_id) continue;
      this.#persistExpired(this.get(id));
    }
    const rootId =
      walkRootId((id) => this.get(id), row) ||
      (row.parent_lease_id ? null : row.lease_id);
    if (rootId && rootId !== row.lease_id) this.#tryJoinCompleting(rootId);
    return this.get(row.lease_id);
  }

  /**
   * Persist EXPIRED for every ACTIVE/COMPLETING row whose nested expiry is due.
   * Returns the ids that transitioned, for M3 kill-on-expiry.
   */
  expireDueAll() {
    const ids = this.#db
      .prepare(
        `SELECT lease_id FROM leases WHERE state IN ('${LEASE_STATE.ACTIVE}', '${LEASE_STATE.COMPLETING}')`,
      )
      .all()
      .map((r) => r.lease_id);
    const before = new Map();
    for (const id of ids) {
      const row = this.get(id);
      if (row) before.set(id, row.state);
    }
    for (const id of ids) this.#expireIfDue(this.get(id));
    const expired = [];
    for (const id of before.keys()) {
      const row = this.get(id);
      if (row?.state === LEASE_STATE.EXPIRED && before.get(id) !== LEASE_STATE.EXPIRED) {
        expired.push(id);
      }
    }
    return expired;
  }

  /**
   * Resumable roots for this identity in this ledger, the last active first.
   * Unstamped legacy roots are omitted when `user` is set (wallet can still
   * name them). A root's expiry slides a TTL past its last use, so that use is
   * the expiry less the TTL.
   */
  listResumableRoots({ user, tenant, workspace } = {}) {
    const rows = this.#db
      .prepare("SELECT lease_id, created_at FROM leases WHERE parent_lease_id IS NULL")
      .all();
    const out = [];
    for (const { lease_id, created_at } of rows) {
      const read = this.#read(lease_id);
      if (read.err) continue;
      const row = this.#expireIfDue(read.row);
      if (!isResumable(row)) continue;
      if (user) {
        if (!row.principal_user || row.principal_user !== user) continue;
        if (tenant && row.principal_tenant && row.principal_tenant !== tenant) continue;
        if (
          workspace &&
          row.principal_workspace &&
          row.principal_workspace !== workspace
        ) {
          continue;
        }
      }
      const started = Number.isFinite(created_at) ? created_at : null;
      const expires = Number.isFinite(row.expiry) ? row.expiry : null;
      out.push({
        lease_id: row.lease_id,
        campaign_id: row.campaign_id,
        updated_at: row.expiry ?? 0,
        started_at: started,
        last_active: expires === null ? started : Math.max(expires - this.#ttlSec, started ?? -Infinity),
        expires_at: expires,
      });
    }
    return out.sort((a, b) => (b.last_active ?? 0) - (a.last_active ?? 0));
  }

  /**
   * The leases above `parent`, each refused as `parent` is: a revoke, expiry
   * or end anywhere above stops what is minted or renewed under it, not only
   * one directly above. `completing` lets a COMPLETING lease through, as renew
   * does for the parent. Null when every one is live. `parent` counts as the
   * first of the MAX_LINEAGE_DEPTH leases the new or renewed one may have above it.
   */
  #refuseAbove(parent, { completing = false } = {}) {
    const seen = new Set([parent.lease_id]);
    let at = parent;
    while (at.parent_lease_id) {
      if (seen.has(at.parent_lease_id)) {
        return fail(LEASE_CODE.not_found, { error: "parent chain broken" });
      }
      if (seen.size >= MAX_LINEAGE_DEPTH) {
        return fail(LEASE_CODE.not_found, { error: `parent chain longer than ${MAX_LINEAGE_DEPTH}` });
      }
      const read = this.#read(at.parent_lease_id);
      if (read.err) return read.err;
      at = this.#expireIfDue(read.row);
      if (!at) return fail(LEASE_CODE.not_found, { error: "parent chain broken" });
      seen.add(at.lease_id);
      if (completing && at.state === LEASE_STATE.COMPLETING) continue;
      const refused = this.#refuseNonActive(at);
      if (refused) {
        const code = refused.code === LEASE_CODE.not_active || refused.code === LEASE_CODE.lease_completing ? LEASE_CODE.parent_not_active : refused.code;
        return fail(code, { lease: at, error: code });
      }
    }
    return null;
  }

  #refuseNonActive(row) {
    if (!row) return fail(LEASE_CODE.not_found);
    if (row.state === LEASE_STATE.EXPIRED) {
      return fail(LEASE_CODE.lease_expired, { lease: row });
    }
    if (row.state === LEASE_STATE.COMPLETED) {
      return fail(LEASE_CODE.lease_completed, { lease: row });
    }
    if (row.state === LEASE_STATE.COMPLETING) {
      return fail(LEASE_CODE.lease_completing, { lease: row });
    }
    if (row.state !== LEASE_STATE.ACTIVE) {
      return fail(LEASE_CODE.not_active, { lease: row });
    }
    return null;
  }

  #coneBusy(rootId) {
    for (const id of this.cone(rootId)) {
      if (id === rootId) continue;
      const read = this.#read(id);
      if (read.err) return true;
      const child = this.#expireIfDue(read.row);
      if (
        child &&
        (child.state === LEASE_STATE.ACTIVE ||
          child.state === LEASE_STATE.DRAINING ||
          child.state === LEASE_STATE.COMPLETING)
      ) {
        return true;
      }
    }
    return false;
  }

  #tryJoinCompleting(rootId) {
    const root = this.get(rootId);
    if (!root || root.parent_lease_id) return root;
    if (root.state !== LEASE_STATE.COMPLETING) return root;
    if (this.#coneBusy(root.lease_id)) return root;
    this.#logTransition(root.lease_id, L4_TYPE.end, { op: "join" }, () =>
      this.#updateLease.run({
        lease_id: root.lease_id,
        lease_epoch: root.lease_epoch,
        state: LEASE_STATE.COMPLETED,
      }),
    );
    return this.get(root.lease_id);
  }

  #touchChildExpiry(row) {
    if (!row?.parent_lease_id) return;
    const parent = this.get(row.parent_lease_id);
    const parentExp = this.#effectiveExpiry(parent);
    const own = this.#now() + this.#ttlSec;
    const expiry = parentExp == null ? own : Math.min(own, parentExp);
    this.#setExpiry.run({ lease_id: row.lease_id, expiry });
  }

  /** Read for an authority decision: null when the row disagrees with the log. */
  getVerified(lease_id) {
    if (!lease_id) return null;
    const { row, err } = this.#read(lease_id);
    return err ? null : row;
  }

  /** The row, or a state_mismatch failure when it disagrees with the log. */
  #read(lease_id) {
    const raw = this.#getLease.get(lease_id);
    if (!raw) return { row: null, err: null };
    const mismatch = this.#mismatch((fold) => fold.compareLease(raw));
    if (!mismatch) return { row: snapshot(raw), err: null };
    this.#report({ lease_id, ...mismatch });
    return {
      row: snapshot(raw),
      err: fail(LEASE_CODE.state_mismatch, { error: `ledger_state_mismatch: ${mismatch.field}` }),
    };
  }

  #mismatch(compare) {
    if (this.#startBroken) return { field: "authority_log", detail: this.#startBroken };
    return compare(this.#fold.sync(this.#db));
  }

  #report(detail) {
    try {
      this.#onIntegrity?.(detail);
    } catch {
      /* a reporting failure must not turn a refusal into an admit */
    }
  }

  /** Null when a raw publish_grants row agrees with the log; else the mismatch (reported). */
  verifyGrantRow(raw) {
    if (!raw) return null;
    const mismatch = this.#mismatch((fold) => fold.compareGrant(raw));
    if (mismatch) this.#report({ command_id: raw.command_id, ...mismatch });
    return mismatch;
  }

  /**
   * Key-gate record (grant mint / apply) on the log. Run inside the write
   * transaction that changes the gated row, after that change.
   */
  appendGrant(kind, raw) {
    const lease_id = raw.publish_lease_id || raw.lease_id;
    const lease = lease_id ? this.#getLease.get(lease_id) : null;
    const applied = kind === "grant.apply";
    return this.#log.append({
      type: L4_TYPE.admission,
      lease_id,
      parent_lease_id: lease?.parent_lease_id ?? null,
      epoch: lease?.lease_epoch ?? null,
      state: lease?.state ?? null,
      payload: {
        kind,
        command_id: raw.command_id,
        grant_id: raw.grant_id ?? null,
        effect_type: raw.effect_type ?? null,
        writer_lease_id: raw.writer_lease_id ?? null,
        grant_digest: applied ? undefined : grantDigest(raw),
        apply_digest: applied ? grantApplyDigest(raw) : undefined,
      },
    });
  }

  /**
   * Withdraw catalog row `label` for every session at once: one admission
   * record, read back by withdrawnLease and rowWithdrawal. Run inside the
   * caller's write transaction. A row already withdrawn is refused unless
   * this is the same withdrawal again (a replay).
   * @returns {{ ok: boolean, reason: string|null, withdrawal: object|null }}
   */
  withdrawRow({ label, withdrawal_id, ...fields }) {
    if (this.#startBroken) return { ok: false, reason: "store_unavailable", withdrawal: null };
    const fold = this.#fold.sync(this.#db);
    if (fold.broken) return { ok: false, reason: "store_unavailable", withdrawal: null };
    const now = fold.rowWithdrawal(label);
    if (now) return now.withdrawal_id === withdrawal_id ? { ok: true, reason: "replay", withdrawal: now } : { ok: false, reason: "already_withdrawn", withdrawal: now };
    this.#log.append({
      type: L4_TYPE.admission,
      lease_id: rowRecordId(label),
      payload: { kind: ROW_KIND.withdraw, label, withdrawal_id, ...fields },
    });
    return { ok: true, reason: null, withdrawal: this.#fold.sync(this.#db).rowWithdrawal(label) };
  }

  /**
   * Lift the withdrawal of `label` in force, named by `withdrawal_id`, so
   * leases may be minted under the row again. Leases it ended stay ended.
   * @returns {{ ok: boolean, reason: string|null, withdrawal: object|null }}
   */
  restoreRow({ label, withdrawal_id, ...fields }) {
    if (this.#startBroken) return { ok: false, reason: "store_unavailable", withdrawal: null };
    const fold = this.#fold.sync(this.#db);
    if (fold.broken) return { ok: false, reason: "store_unavailable", withdrawal: null };
    const now = fold.rowWithdrawal(label);
    if (!now) return { ok: false, reason: "not_withdrawn", withdrawal: null };
    if (withdrawal_id && withdrawal_id !== now.withdrawal_id) return { ok: false, reason: "not_the_withdrawal", withdrawal: now };
    this.#log.append({
      type: L4_TYPE.admission,
      lease_id: rowRecordId(label),
      payload: { kind: ROW_KIND.restore, label, withdrawal_id: now.withdrawal_id, ...fields },
    });
    return { ok: true, reason: null, withdrawal: { ...now, restored: { withdrawal_id: now.withdrawal_id, ...fields } } };
  }

  // The withdrawal a mint stamped `authority_epoch` under `parent_lease_id` would break, as a refusal names it.
  #mintWithdrawn(authority_epoch, parent_lease_id) {
    if (this.#startBroken) return null;
    const fold = this.#fold.sync(this.#db);
    const label = stampLabel(authority_epoch);
    const own = label ? fold.rowWithdrawal(label) : null;
    if (own) return { label: own.label, withdrawal_id: own.withdrawal_id, withdrawn_lease_id: null, withdrawn_at: own.time ?? null };
    const above = parent_lease_id ? fold.withdrawnChain(parent_lease_id) : null;
    return above
      ? { label: above.withdrawal.label, withdrawal_id: above.withdrawal.withdrawal_id, withdrawn_lease_id: above.lease_id, withdrawn_at: above.withdrawal.time ?? null }
      : null;
  }

  /** The withdrawal of `label` in force, or null; null too when the log cannot be read (callers refuse on that separately). */
  rowWithdrawal(label) {
    if (this.#startBroken) return null;
    return this.#fold.sync(this.#db).rowWithdrawal(label);
  }

  /** The last withdrawal of `label` recorded at `at` or after, restored since or not, or null. */
  rowWithdrawnSince(label, at) {
    if (this.#startBroken) return null;
    return this.#fold.sync(this.#db).rowWithdrawnSince(label, at);
  }

  /** Every row withdrawal in force; null when the log cannot be read. */
  rowWithdrawals() {
    if (this.#startBroken) return null;
    const fold = this.#fold.sync(this.#db);
    return fold.broken ? null : fold.rowWithdrawals();
  }

  /** The withdrawal that ended `lease_id` (AuthorityFold.withdrawnLease), or null. */
  withdrawnLease(lease_id) {
    if (this.#startBroken) return null;
    return this.#fold.sync(this.#db).withdrawnLease(lease_id);
  }

  /** The nearest lease from `lease_id` up that a withdrawal ended, and the withdrawal, or null. */
  withdrawnChain(lease_id) {
    if (this.#startBroken) return null;
    return this.#fold.sync(this.#db).withdrawnChain(lease_id);
  }

  /** Every leases row (and the given grant rows) against the log. */
  integrityReport({ grantRows = [] } = {}) {
    const mismatches = [];
    if (this.#startBroken) {
      return { ok: false, broken: this.#startBroken, mismatches, seq: 0, head: null };
    }
    const fold = this.#fold.sync(this.#db);
    if (fold.broken) return { ok: false, broken: fold.broken, mismatches, seq: fold.seq, head: fold.head };
    const seen = new Set();
    for (const raw of this.#db.prepare(`SELECT ${LEASE_COLUMNS} FROM leases`).all()) {
      seen.add(raw.lease_id);
      const m = fold.compareLease(raw);
      if (m) mismatches.push({ lease_id: raw.lease_id, ...m });
    }
    for (const id of fold.leaseIds()) {
      if (!seen.has(id)) mismatches.push({ lease_id: id, field: "lease_id", detail: "authority_log lease has no leases row" });
    }
    for (const raw of grantRows) {
      const m = fold.compareGrant(raw);
      if (m) mismatches.push({ command_id: raw.command_id, ...m });
    }
    return { ok: mismatches.length === 0, broken: null, mismatches, seq: fold.seq, head: fold.head };
  }

  /** Writer + descendants. Used by M1 envelopes; not a new id namespace.
   *  UNION, not UNION ALL: a tampered parent cycle must end the walk. */
  cone(lease_id) {
    if (!lease_id) return [];
    return this.#db
      .prepare(
        `WITH RECURSIVE tree(lease_id) AS (
           SELECT lease_id FROM leases WHERE lease_id = ?
           UNION
           SELECT l.lease_id FROM leases l JOIN tree t ON l.parent_lease_id = t.lease_id
         )
         SELECT lease_id FROM tree`,
      )
      .all(lease_id)
      .map((r) => r.lease_id);
  }

  /** How many subagent leases of the work rooted at `campaign_id` are ACTIVE
   *  and not past their expiry (one whose gateway died ends there). */
  liveSubagents(campaign_id) {
    if (!campaign_id) return 0;
    return this.#db
      .prepare(
        "SELECT COUNT(*) AS n FROM leases WHERE campaign_id = ? AND subagent_depth IS NOT NULL AND state = ? AND (expiry IS NULL OR CAST(expiry AS REAL) > ?)",
      )
      .get(campaign_id, LEASE_STATE.ACTIVE, this.#now()).n;
  }

  /** How many subagent leases minted directly under `lease_id` are ACTIVE and
   *  not past their expiry. */
  liveSubagentChildren(lease_id) {
    if (!lease_id) return 0;
    return this.#db
      .prepare(
        "SELECT COUNT(*) AS n FROM leases WHERE parent_lease_id = ? AND subagent_depth IS NOT NULL AND state = ? AND (expiry IS NULL OR CAST(expiry AS REAL) > ?)",
      )
      .get(lease_id, LEASE_STATE.ACTIVE, this.#now()).n;
  }

  /** The leases still in force that carry an authority stamp (shared/authority_epoch.js). */
  stampedLive() {
    if (!this.#db) return [];
    return this.#db
      .prepare("SELECT lease_id FROM leases WHERE authority_epoch IS NOT NULL AND state IN (?, ?) ORDER BY created_at, rowid")
      .all(LEASE_STATE.ACTIVE, LEASE_STATE.COMPLETING)
      .map((r) => this.get(r.lease_id))
      .filter(Boolean);
  }

  /** The leases minted directly under `lease_id`. */
  children(lease_id) {
    if (!this.#db || !lease_id) return [];
    return this.#db
      .prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ? ORDER BY created_at, rowid")
      .all(lease_id)
      .map((r) => this.get(r.lease_id))
      .filter(Boolean);
  }

  /** Whether the command `command_id` was applied and succeeded. */
  applied(command_id) {
    if (!this.#db || !command_id) return false;
    return Boolean(this.#getCommand.get(command_id)?.ok);
  }

  /** Evidence for recovering staged versions, never for admitting a call.
   *  A successful revoke can be a no-op: check the actual transition, and
   *  let any separate stop (including one after the turn ended) veto it.
   *  `over`: only when the turn itself was over, not when its lease was
   *  replaced or narrowed (for taint) while the turn went on. */
  endedWithTurn(lease_id, { over = false } = {}) {
    const row = this.getVerified(lease_id);
    if (!row || ![LEASE_STATE.DRAINING, LEASE_STATE.REVOKED].includes(row.state)) return false;
    const end = this.#db.prepare(
      "SELECT time, payload FROM authority_log WHERE lease_id = ? AND type = ? AND state = ? ORDER BY seq DESC LIMIT 1",
    ).get(lease_id, L4_TYPE.revoke, LEASE_STATE.DRAINING);
    const ended = `turn-end:${lease_id}`;
    const turnOver = `turn-over:${lease_id}`;
    if (!end || (row.expiry != null && row.expiry <= end.time)) return false;
    const command = JSON.parse(end.payload).command_id;
    if (command !== turnOver && (over || command !== ended)) return false;
    return !this.#db.prepare(
      "SELECT 1 FROM lease_commands WHERE lease_id = ? AND op = 'revoke' AND ok = 1 AND command_id NOT IN (?, ?) LIMIT 1",
    ).get(lease_id, ended, turnOver);
  }

  /**
   * Whether a lease that is no longer ACTIVE ended as work ends rather than
   * being stopped, by the revoke that ended it: with its turn (`turn-end:`, or
   * `turn-over:` when the turn was simply over),
   * by the writer because it no longer fit what is in force
   * (authorityRevokeId), replaced (LEASE_END.replaced, only once the log has
   * a mint that succeeds it), as a sub-agent that answered
   * (LEASE_END.subagent, only on a sub-agent's lease), or withdrawn
   * (LEASE_END.withdrawn), with the end of a lease above it (coneEndId),
   * whose own end dependencyStanding judges as it walks up, or under a turn's
   * lease set aside for a later turn (asideEndId), which it judges the same way. An expiry before
   * that end is a stop, and so is any revoke of it, before or after, that is
   * none of these: an operator's `retire:` is always a stop.
   */
  endedNormally(lease_id) {
    const row = this.getVerified(lease_id);
    if (!row || ![LEASE_STATE.DRAINING, LEASE_STATE.REVOKED].includes(row.state)) return false;
    const end = this.#db.prepare(
      "SELECT seq, time, payload FROM authority_log WHERE lease_id = ? AND type = ? AND state = ? ORDER BY seq ASC LIMIT 1",
    ).get(lease_id, L4_TYPE.revoke, LEASE_STATE.DRAINING);
    if (!end || (row.expiry != null && row.expiry <= end.time)) return false;
    const by = JSON.parse(end.payload).command_id;
    const succeeded = (before) => Boolean(this.#db.prepare(
      "SELECT 1 FROM authority_log WHERE type IN (?, ?) AND seq < ? AND json_extract(payload, '$.succeeds') = ? LIMIT 1",
    ).get(L4_TYPE.mint, L4_TYPE.hop, before, lease_id));
    let above = null;
    const ancestors = () => {
      if (above) return above;
      above = new Map();
      for (let at = row, depth = 0; at?.parent_lease_id && depth < 64; depth += 1) {
        at = this.getVerified(at.parent_lease_id);
        if (!at) break;
        above.set(at.lease_id, at);
      }
      return above;
    };
    // The lease above it that `prefix:<top>:<id>` names, if it is one.
    const under = (id, prefix) => {
      const suffix = `:${lease_id}`;
      if (!id.startsWith(prefix) || !id.endsWith(suffix) || id.length <= prefix.length + suffix.length) return null;
      return ancestors().get(id.slice(prefix.length, -suffix.length)) ?? null;
    };
    const cascaded = (id) => {
      const top = under(id, "cascade:");
      return Boolean(top) && top.state !== LEASE_STATE.ACTIVE;
    };
    const aside = (id) => Boolean(under(id, "aside:"));
    const normal = (id, before) =>
      id === `turn-end:${lease_id}` ||
      id === `turn-over:${lease_id}` ||
      aside(id) ||
      id === authorityRevokeId(lease_id) ||
      id === endCommandId(LEASE_END.withdrawn, lease_id) ||
      (id === endCommandId(LEASE_END.subagent, lease_id) && row.subagent_depth != null) ||
      (id === endCommandId(LEASE_END.replaced, lease_id) && succeeded(before)) ||
      cascaded(id);
    if (!normal(by, end.seq)) return false;
    return this.#db.prepare(
      "SELECT command_id FROM lease_commands WHERE lease_id = ? AND op = 'revoke' AND ok = 1 AND command_id <> ?",
    ).all(lease_id, by).every((o) => normal(o.command_id, Number.MAX_SAFE_INTEGER));
  }

  /**
   * Of `lease_ids`, those whose running calls a stop ends now: the lease, or a
   * lease above it, is past its deadline, was stopped (revoked, and not
   * endedNormally), or is one a withdrawal of its catalog row ended
   * (withdrawnLease), also when its work ended first or the row was restored
   * since. Any other lease that ended as work ends, completed, or that the
   * ledger does not hold is left to finish: its next effect asks again.
   */
  stoppedAmong(lease_ids) {
    const now = this.#now();
    const verdict = new Map();
    const live = [LEASE_STATE.ACTIVE, LEASE_STATE.COMPLETING];
    const stopped = (row) =>
      row.state === LEASE_STATE.EXPIRED ||
      (live.includes(row.state) && row.expiry != null && now >= row.expiry) ||
      ([LEASE_STATE.DRAINING, LEASE_STATE.REVOKED].includes(row.state) && !this.endedNormally(row.lease_id)) ||
      Boolean(this.withdrawnLease(row.lease_id));
    const walk = (lease_id) => {
      const path = [];
      let hit = false;
      let at = this.getVerified(lease_id);
      for (let depth = 0; at && depth <= MAX_DEPENDENCY_CHAIN; depth += 1) {
        if (verdict.has(at.lease_id)) {
          hit = verdict.get(at.lease_id);
          break;
        }
        path.push(at.lease_id);
        if (stopped(at)) {
          hit = true;
          break;
        }
        at = at.parent_lease_id ? this.getVerified(at.parent_lease_id) : null;
      }
      for (const id of path) verdict.set(id, hit);
      return hit;
    };
    const ids = Array.isArray(lease_ids) ? lease_ids.filter((id) => typeof id === "string" && id) : [];
    return [...new Set(ids)].filter(walk);
  }

  /** The leases whose work `lease_id` received, as the log records them
   *  (recordDependencyNested); null when the log cannot be read. */
  dependenciesOf(lease_id) {
    if (!lease_id || this.#startBroken) return null;
    const fold = this.#fold.sync(this.#db);
    return fold.broken ? null : fold.dependencies(lease_id);
  }

  /**
   * Whether the work `lease_id` received from other leases still stands. The
   * leases it and every lease above it depend on, each lease above those,
   * and whatever those depend on in turn, must each be ACTIVE (and, with
   * `now`, not past its deadline) or have ended normally (endedNormally), and
   * none may be one a withdrawal of its catalog row ended (withdrawnLease),
   * also when its turn ended before the withdrawal, or the row was restored since. The
   * first one that was stopped refuses: dependency_not_active, naming it in
   * `dependency`. Edges run one way, so a lease's dependents never affect it;
   * a cycle ends the walk. A walk past MAX_DEPENDENCIES leases refuses as
   * dependency_limit and names none: nothing was found stopped. `sources` are walked
   * as if they were recorded too: whether the lease may receive their work.
   */
  dependencyStanding(lease_id, { now = null, sources = [] } = {}) {
    const stopped = (dependency) => ({ ok: false, reason: "dependency_not_active", dependency });
    const pending = [...sources];
    const follow = (id) => {
      const deps = this.dependenciesOf(id);
      if (!Array.isArray(deps)) return false;
      pending.push(...deps);
      return true;
    };
    const checked = new Set();
    let at = lease_id ? this.getVerified(lease_id) : null;
    for (let depth = 0; at; depth += 1) {
      if (depth > MAX_DEPENDENCY_CHAIN || !follow(at.lease_id)) return stopped(at.lease_id);
      checked.add(at.lease_id);
      at = at.parent_lease_id ? this.getVerified(at.parent_lease_id) : null;
    }
    const seen = new Set();
    while (pending.length) {
      const id = pending.shift();
      if (seen.has(id) || checked.has(id)) continue;
      seen.add(id);
      if (seen.size > MAX_DEPENDENCIES) return { ok: false, reason: "dependency_limit", dependency: null };
      let row = this.getVerified(id);
      for (let depth = 0; ; depth += 1) {
        if (!row || depth > MAX_DEPENDENCY_CHAIN) return stopped(row?.lease_id ?? id);
        if (checked.has(row.lease_id)) break;
        const active = row.state === LEASE_STATE.ACTIVE && !(now != null && row.expiry != null && Number(row.expiry) <= now);
        if (this.withdrawnLease(row.lease_id)) return stopped(row.lease_id);
        if (!active && !this.endedNormally(row.lease_id)) return stopped(row.lease_id);
        if (!follow(row.lease_id)) return stopped(row.lease_id);
        checked.add(row.lease_id);
        if (!row.parent_lease_id) break;
        row = this.getVerified(row.parent_lease_id);
      }
    }
    return { ok: true, reason: null, dependency: null };
  }

  /**
   * Records that `lease_id` received work `source_lease_id` made (staging
   * commits `commits`), as a `lease.depends` admission record. Run inside the
   * caller's write transaction. Both must be leases of the same work whose
   * rows agree with the log, and a lease never depends on itself. A pair is
   * recorded once and never removed; recording it again changes nothing.
   */
  recordDependencyNested(lease_id, source_lease_id, { commits = [] } = {}) {
    if (!lease_id || !source_lease_id || lease_id === source_lease_id) {
      return fail(LEASE_CODE.invalid_op, { error: "a dependency names two different leases" });
    }
    const dependent = this.#read(lease_id);
    if (dependent.err) return dependent.err;
    const source = this.#read(source_lease_id);
    if (source.err) return source.err;
    if (!dependent.row || !source.row) return fail(LEASE_CODE.not_found);
    if (!dependent.row.campaign_id || dependent.row.campaign_id !== source.row.campaign_id) {
      return fail(LEASE_CODE.invalid_op, { lease: dependent.row, error: "dependency_outside_work" });
    }
    const known = this.dependenciesOf(lease_id);
    if (!known) return fail(LEASE_CODE.state_mismatch, { error: "ledger_state_mismatch: authority_log" });
    if (known.includes(source_lease_id)) return { ok: true, recorded: false, code: "ok", error: null };
    const raw = this.#getLease.get(lease_id);
    this.#log.append({
      type: L4_TYPE.admission,
      lease_id,
      parent_lease_id: raw.parent_lease_id ?? null,
      epoch: raw.lease_epoch,
      state: raw.state,
      payload: {
        kind: DEPENDS_KIND,
        source_lease_id,
        campaign_id: raw.campaign_id ?? null,
        commits: (Array.isArray(commits) ? commits : [])
          .filter((c) => typeof c === "string" && STAGING_COMMIT_ID.test(c))
          .slice(0, MAX_DEPENDENCY_COMMITS),
      },
    });
    return { ok: true, recorded: true, code: "ok", error: null };
  }

  apply(cmd) {
    if (!this.#db) return fail(LEASE_CODE.store_unavailable);
    try {
      return this.#tx.immediate(cmd);
    } catch (e) {
      return fail(LEASE_CODE.store_unavailable, { error: e.message || String(e) });
    }
  }

  /** Same as apply, but must run inside an outer IMMEDIATE transaction. */
  applyNested(cmd) {
    if (!this.#db) return fail(LEASE_CODE.store_unavailable);
    try {
      return this.#applyInner(cmd);
    } catch (e) {
      return fail(LEASE_CODE.store_unavailable, { error: e.message || String(e) });
    }
  }

  #record(cmd, result) {
    const campaign_id =
      result.lease?.campaign_id ?? this.get(cmd.lease_id)?.campaign_id ?? null;
    this.#insertCommand.run({
      command_id: cmd.command_id,
      op: cmd.op,
      lease_id: cmd.lease_id || "",
      campaign_id,
      payload: JSON.stringify(payloadOf(cmd)),
      resulting_epoch: result.lease?.lease_epoch ?? null,
      resulting_state: result.lease?.state ?? null,
      ok: result.ok ? 1 : 0,
      code: result.code,
      created_at: nowEpoch(),
    });
    if (result.ok) {
      this.#authority.append({
        op: cmd.op,
        lease_id: cmd.lease_id || "",
        campaign_id,
        command_id: cmd.command_id,
        lease_epoch: result.lease?.lease_epoch ?? null,
        state: result.lease?.state ?? null,
        code: result.code,
      });
    }
    return result;
  }

  /** The record for the row `cmd` just changed, appended before anything else reads that row. */
  #appendLog(cmd) {
    const raw = this.#getLease.get(cmd.lease_id);
    if (!raw) throw new Error(`authority_log: ${cmd.op} changed ${cmd.lease_id} but the row is gone`);
    const type = l4TypeForLeaseOp(cmd.op, raw);
    if (!type) return;
    const payload = { op: cmd.op, command_id: cmd.command_id, campaign_id: raw.campaign_id ?? null, code: "ok" };
    if (type === L4_TYPE.mint || type === L4_TYPE.hop) {
      payload.envelope = raw.envelope ?? null;
      payload.policy_digest = raw.policy_digest ?? null;
      payload.egress = raw.egress ?? null;
      payload.axis = raw.axis ?? null;
      payload.cred_ref = raw.cred_ref ?? null;
      // Only on a subagent's lease, so every other record's bytes are as before.
      if (raw.subagent_depth != null) payload.subagent_depth = raw.subagent_depth;
      // Likewise only on a lease with an epoch.
      if (raw.authority_epoch != null) payload.authority_epoch = raw.authority_epoch;
      // And only on a lease that replaces another: the log names its predecessor.
      if (raw.succeeds != null) payload.succeeds = raw.succeeds;
      payload.principal_user = raw.principal_user ?? null;
      payload.principal_tenant = raw.principal_tenant ?? null;
      payload.principal_workspace = raw.principal_workspace ?? null;
      if (raw.principal_uid != null) {
        payload.principal_uid = raw.principal_uid;
        payload.principal_source = raw.principal_source ?? null;
      }
      payload.expiry = parseExpiry(raw.expiry);
      payload.ttl_sec = this.#ttlSec;
    }
    this.#log.append({
      type,
      lease_id: raw.lease_id,
      parent_lease_id: raw.parent_lease_id ?? null,
      epoch: raw.lease_epoch,
      state: raw.state,
      payload,
    });
  }

  #replayOrConflict(cmd) {
    const prev = this.#getCommand.get(cmd.command_id);
    if (!prev) return null;
    const same = prev.payload === JSON.stringify(payloadOf(cmd));
    if (!same) {
      return fail(LEASE_CODE.conflict, { error: "command_id payload mismatch" });
    }
    const { row: lease, err } = this.#read(prev.lease_id);
    if (err) return { ...err, replay: true };
    if (prev.ok) return okResult(lease, { replay: true });
    return fail(prev.code, { lease, error: prev.code, replay: true });
  }

  #applyInner(cmd) {
    if (!cmd?.command_id || !cmd.op) {
      return fail(LEASE_CODE.invalid_op, { error: "command_id and op required" });
    }
    if (!OPS.has(cmd.op)) {
      return fail(LEASE_CODE.invalid_op, { error: `unknown op ${cmd.op}` });
    }
    const replay = this.#replayOrConflict(cmd);
    if (replay) return replay;

    switch (cmd.op) {
      case LEASE_OP.mint:
        return this.#record(cmd, this.#mint(cmd));
      case LEASE_OP.renew:
        return this.#record(cmd, this.#renew(cmd));
      case LEASE_OP.authority_change:
        return this.#record(cmd, this.#authorityChange(cmd));
      case LEASE_OP.revoke:
        return this.#record(cmd, this.#revoke(cmd));
      case LEASE_OP.complete_drain:
        return this.#record(cmd, this.#completeDrain(cmd));
      case LEASE_OP.complete:
        return this.#record(cmd, this.#complete(cmd));
      default:
        return fail(LEASE_CODE.invalid_op);
    }
  }

  #mint(cmd) {
    const lease_id = cmd.lease_id;
    if (!lease_id) return fail(LEASE_CODE.invalid_op, { error: "mint requires lease_id" });
    const parent_lease_id = cmd.parent_lease_id ?? null;
    const existing = this.get(lease_id);
    if (existing) {
      return fail(LEASE_CODE.conflict, {
        lease: existing,
        error: "lease_id already exists; mint is not INSERT OR IGNORE",
      });
    }
    // Nothing is minted under a withdrawn row, nor under a lease one ended.
    const withdrawn = this.#mintWithdrawn(cmd.authority_epoch, parent_lease_id);
    if (withdrawn) {
      return fail(LEASE_CODE.row_withdrawn, { error: `catalog row ${withdrawn.label} is withdrawn (${withdrawn.withdrawal_id})`, withdrawal: withdrawn });
    }
    let campaign_id = lease_id;
    let parent = null;
    if (parent_lease_id) {
      const read = this.#read(parent_lease_id);
      if (read.err) return read.err;
      parent = this.#expireIfDue(read.row);
      if (!parent) return fail(LEASE_CODE.not_found, { error: "parent lease not found" });
      if (parent.state === LEASE_STATE.COMPLETING) {
        return fail(LEASE_CODE.parent_not_active, {
          lease: parent,
          error: "COMPLETING parent: no new children",
        });
      }
      const parentRefused = this.#refuseNonActive(parent);
      if (parentRefused) {
        return fail(
          parentRefused.code === LEASE_CODE.not_active
            ? LEASE_CODE.parent_not_active
            : parentRefused.code,
          { lease: parent },
        );
      }
      const aboveRefused = this.#refuseAbove(parent);
      if (aboveRefused) return aboveRefused;
      let walkErr = null;
      const root_id = walkRootId((id) => {
        const { row, err: e } = this.#read(id);
        if (e) walkErr ||= e;
        return e ? null : row;
      }, parent);
      if (walkErr) return walkErr;
      if (!root_id) {
        return fail(LEASE_CODE.not_found, { error: "parent chain broken" });
      }
      if (parent.campaign_id && parent.campaign_id !== root_id) {
        return fail(LEASE_CODE.campaign_drift, {
          lease: parent,
          error: "parent campaign_id does not match root walk",
        });
      }
      campaign_id = root_id;
    }
    // A lease that replaces one whose authority changed continues its count:
    // lease_epoch is the version of that authority since the work started.
    let lease_epoch = 1;
    const succeeds = successorOf(cmd);
    if (succeeds) {
      const read = this.#read(succeeds);
      if (read.err) return read.err;
      if (!read.row || read.row.lease_id === lease_id || read.row.campaign_id !== campaign_id) {
        return fail(LEASE_CODE.invalid_op, { error: "succeeds must name another lease of the same work" });
      }
      lease_epoch = read.row.lease_epoch + 1;
    }
    const created_at = this.#now();
    const own = created_at + Math.min(ttlOf(cmd) ?? this.#ttlSec, this.#ttlSec);
    const parentExp = parent ? this.#effectiveExpiry(parent) : null;
    const expiry = parentExp == null ? own : Math.min(own, parentExp);
    // The uid and its source travel with the user they name: a command that
    // names its own user brings its own, a child that names none inherits all three.
    const principal =
      cmd.principal_user != null
        ? { principal_user: cmd.principal_user, principal_uid: cmd.principal_uid ?? null, principal_source: cmd.principal_source ?? null }
        : {
            principal_user: parent?.principal_user ?? null,
            principal_uid: parent?.principal_uid ?? null,
            principal_source: parent?.principal_source ?? null,
          };
    this.#insertLease.run({
      lease_id,
      parent_lease_id,
      campaign_id,
      lease_epoch,
      created_at,
      state: LEASE_STATE.ACTIVE,
      expiry,
      envelope: cmd.envelope ?? null,
      policy_digest: cmd.policy_digest ?? null,
      egress: egressPayload(cmd.egress),
      axis: axisPayload(cmd.axis),
      cred_ref: cmd.cred_ref ?? null,
      ...principal,
      principal_tenant: cmd.principal_tenant ?? parent?.principal_tenant ?? null,
      principal_workspace:
        cmd.principal_workspace ?? parent?.principal_workspace ?? null,
      authority_version: this.#authorityVersion,
      // A lease minted under an execution lease runs under the same approved plan.
      plan_digest:
        typeof cmd.plan_digest === "string" && PLAN_DIGEST.test(cmd.plan_digest)
          ? cmd.plan_digest
          : (parent?.plan_digest ?? null),
      subagent_depth: subagentDepthOf(cmd),
      authority_epoch: typeof cmd.authority_epoch === "string" ? cmd.authority_epoch : parent?.authority_epoch ?? null,
      succeeds,
    });
    this.#appendLog(cmd);
    return okResult(this.get(lease_id));
  }

  #casActive(cmd) {
    const read = this.#read(cmd.lease_id);
    if (read.err) return read;
    let row = this.#expireIfDue(read.row);
    if (!row) return { row: null, err: fail(LEASE_CODE.not_found) };
    if (cmd.expected_epoch == null || cmd.expected_epoch !== row.lease_epoch) {
      return { row, err: fail(LEASE_CODE.epoch_mismatch, { lease: row }) };
    }
    const refused = this.#refuseNonActive(row);
    if (refused) return { row, err: refused };
    if (row.parent_lease_id) {
      const parentRead = this.#read(row.parent_lease_id);
      if (parentRead.err) return { row, err: parentRead.err };
      let parent = this.#expireIfDue(parentRead.row);
      if (!parent) return { row, err: fail(LEASE_CODE.not_found, { error: "parent lease not found" }) };
      if (parent.state !== LEASE_STATE.COMPLETING) {
        const parentRefused = this.#refuseNonActive(parent);
        if (parentRefused) {
          const code =
            parentRefused.code === LEASE_CODE.not_active
              ? LEASE_CODE.parent_not_active
              : parentRefused.code;
          return {
            row,
            err: fail(code, { lease: row, error: code, stopped_lease_id: parent.lease_id }),
          };
        }
      }
      const aboveRefused = this.#refuseAbove(parent, { completing: true });
      if (aboveRefused) {
        // The lease that asked, as for a stopped parent: its lease_commands row
        // records this lease's own state and epoch, not the stopped one's.
        const { code, error, lease: stopped } = aboveRefused;
        return { row, err: fail(code, { lease: row, error, stopped_lease_id: stopped?.lease_id }) };
      }
    }
    return { row, err: null };
  }

  /** The per-call fence. Expiry moves only once the call is admitted (slideExpiry). */
  #renew(cmd) {
    if (!cmd.lease_id) return fail(LEASE_CODE.invalid_op, { error: "renew requires lease_id" });
    const { row, err } = this.#casActive(cmd);
    if (err) return err;
    return okResult(row);
  }

  #authorityChange(cmd) {
    if (!cmd.lease_id) {
      return fail(LEASE_CODE.invalid_op, { error: "authority_change requires lease_id" });
    }
    const { row, err } = this.#casActive(cmd);
    if (err) return err;
    const next = {
      lease_id: row.lease_id,
      parent_lease_id: row.parent_lease_id,
      lease_epoch: row.lease_epoch + 1,
      state: LEASE_STATE.ACTIVE,
    };
    this.#updateLease.run(next);
    this.#appendLog(cmd);
    return okResult(this.get(row.lease_id));
  }

  #revoke(cmd) {
    if (!cmd.lease_id) return fail(LEASE_CODE.invalid_op, { error: "revoke requires lease_id" });
    const { row, err } = this.#read(cmd.lease_id);
    if (err) return err;
    if (!row) return fail(LEASE_CODE.not_found);
    if (row.state === LEASE_STATE.ACTIVE || row.state === LEASE_STATE.COMPLETING) {
      this.#updateLease.run({
        lease_id: row.lease_id,
        lease_epoch: row.lease_epoch,
        state: LEASE_STATE.DRAINING,
      });
      this.#appendLog(cmd);
    }
    return okResult(this.get(cmd.lease_id));
  }

  #completeDrain(cmd) {
    if (!cmd.lease_id) {
      return fail(LEASE_CODE.invalid_op, { error: "complete_drain requires lease_id" });
    }
    const { row, err } = this.#read(cmd.lease_id);
    if (err) return err;
    if (!row) return fail(LEASE_CODE.not_found);
    if (row.state === LEASE_STATE.ACTIVE) {
      return fail(LEASE_CODE.invalid_state, { lease: row, error: "complete_drain requires DRAINING" });
    }
    if (row.state === LEASE_STATE.DRAINING) {
      this.#updateLease.run({
        lease_id: row.lease_id,
        lease_epoch: row.lease_epoch,
        state: LEASE_STATE.REVOKED,
      });
      this.#appendLog(cmd);
    }
    const done = this.get(cmd.lease_id);
    const rootId =
      walkRootId((id) => this.get(id), done) ||
      (done?.parent_lease_id ? null : done?.lease_id);
    if (rootId && rootId !== cmd.lease_id) this.#tryJoinCompleting(rootId);
    return okResult(this.get(cmd.lease_id));
  }

  #complete(cmd) {
    if (!cmd.lease_id) {
      return fail(LEASE_CODE.invalid_op, { error: "complete requires lease_id" });
    }
    const read = this.#read(cmd.lease_id);
    if (read.err) return read.err;
    const row = this.#expireIfDue(read.row);
    if (!row) return fail(LEASE_CODE.not_found);
    if (row.parent_lease_id) {
      return fail(LEASE_CODE.invalid_op, {
        lease: row,
        error: "complete requires a root",
      });
    }
    if (row.state === LEASE_STATE.COMPLETED) return okResult(row);
    if (row.state !== LEASE_STATE.ACTIVE && row.state !== LEASE_STATE.COMPLETING) {
      return fail(LEASE_CODE.invalid_state, { lease: row });
    }
    if (this.#coneBusy(row.lease_id)) {
      if (row.state === LEASE_STATE.ACTIVE) {
        this.#updateLease.run({
          lease_id: row.lease_id,
          lease_epoch: row.lease_epoch,
          state: LEASE_STATE.COMPLETING,
        });
        this.#appendLog(cmd);
      }
      return okResult(this.get(row.lease_id));
    }
    this.#updateLease.run({
      lease_id: row.lease_id,
      lease_epoch: row.lease_epoch,
      state: LEASE_STATE.COMPLETED,
    });
    this.#appendLog(cmd);
    return okResult(this.get(row.lease_id));
  }
}
