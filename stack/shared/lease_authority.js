// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// D3 runtime authority graph. Same AUDIT_DB as events. Not a TTL.
//
// Snapshot (source of authority): lease_id, parent_lease_id, campaign_id,
// lease_epoch, state. campaign_id is the root lease_id, written at mint from a
// parent-chain walk (not copied from the parent's column) and never updated.
// Extending a parent whose campaign_id disagrees with that walk is campaign_drift.
// The parent chain remains the ground truth; the column is a derived join key.
// States: ACTIVE → DRAINING → REVOKED. EXPIRED is not implemented.
// Commands: mint | renew | authority_change | revoke | complete_drain.
// Replay: command_id apply-once. Payload mismatch on the same id is fail-closed.
// Fencing: renew and authority_change CAS on expected_epoch.
// authority_change bumps lease_epoch. revoke does not.
// Successful non-replay commands also append authority_history (own hash chain).
// Node / OTEL are not written here.

import {
  bindAuthorityChain,
  migrateAuthorityChain,
} from "./authority_chain.js";

export const LEASE_STATE = {
  ACTIVE: "ACTIVE",
  DRAINING: "DRAINING",
  REVOKED: "REVOKED",
};

export const LEASE_OP = {
  mint: "mint",
  renew: "renew",
  authority_change: "authority_change",
  revoke: "revoke",
  complete_drain: "complete_drain",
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
};

const OPS = new Set(Object.values(LEASE_OP));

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
  };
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

function snapshot(row) {
  if (!row) return null;
  return {
    lease_id: row.lease_id,
    parent_lease_id: row.parent_lease_id ?? null,
    campaign_id: row.campaign_id ?? (row.parent_lease_id ? null : row.lease_id),
    lease_epoch: row.lease_epoch,
    state: row.state,
    envelope: row.envelope ?? null,
    policy_digest: row.policy_digest ?? null,
    egress: parseEgress(row.egress),
    cred_ref: row.cred_ref ?? null,
  };
}

function fail(code, extra = {}) {
  return {
    ok: false,
    replay: extra.replay === true,
    code,
    lease: extra.lease ?? null,
    error: extra.error ?? code,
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
      cred_ref         TEXT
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
  if (!cols.includes("cred_ref")) {
    db.exec("ALTER TABLE leases ADD COLUMN cred_ref TEXT");
  }
  ensureCampaignJoin(db, "lease_commands", "lease_id");
  ensureCampaignJoin(db, "authority_history", "lease_id");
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

export class LeaseAuthority {
  #db;
  #getLease;
  #insertLease;
  #updateLease;
  #getCommand;
  #insertCommand;
  #authority;
  #tx;

  constructor(db) {
    if (!db) {
      throw new Error("LeaseAuthority requires a sqlite handle");
    }
    migrateLeaseAuthority(db);
    this.#db = db;
    this.#getLease = db.prepare(
      "SELECT lease_id, parent_lease_id, campaign_id, lease_epoch, state, envelope, policy_digest, egress, cred_ref FROM leases WHERE lease_id = ?",
    );
    this.#insertLease = db.prepare(`
      INSERT INTO leases (
        lease_id, parent_lease_id, campaign_id, lease_epoch, created_at, state, envelope, policy_digest, egress, cred_ref
      ) VALUES (
        @lease_id, @parent_lease_id, @campaign_id, @lease_epoch, @created_at, @state, @envelope, @policy_digest, @egress, @cred_ref
      )
    `);
    this.#updateLease = db.prepare(`
      UPDATE leases SET lease_epoch = @lease_epoch, state = @state WHERE lease_id = @lease_id
    `);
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
    this.#tx = db.transaction((cmd) => this.#applyInner(cmd));
  }

  get(lease_id) {
    if (!lease_id) return null;
    return snapshot(this.#getLease.get(lease_id));
  }

  /** Writer + descendants. Used by M1 envelopes; not a new id namespace. */
  cone(lease_id) {
    if (!lease_id) return [];
    return this.#db
      .prepare(
        `WITH RECURSIVE tree(lease_id) AS (
           SELECT lease_id FROM leases WHERE lease_id = ?
           UNION ALL
           SELECT l.lease_id FROM leases l JOIN tree t ON l.parent_lease_id = t.lease_id
         )
         SELECT lease_id FROM tree`,
      )
      .all(lease_id)
      .map((r) => r.lease_id);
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

  #replayOrConflict(cmd) {
    const prev = this.#getCommand.get(cmd.command_id);
    if (!prev) return null;
    const same = prev.payload === JSON.stringify(payloadOf(cmd));
    if (!same) {
      return fail(LEASE_CODE.conflict, { error: "command_id payload mismatch" });
    }
    const lease = this.get(prev.lease_id);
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
    let campaign_id = lease_id;
    if (parent_lease_id) {
      const parent = this.get(parent_lease_id);
      if (!parent) return fail(LEASE_CODE.not_found, { error: "parent lease not found" });
      if (parent.state !== LEASE_STATE.ACTIVE) {
        return fail(LEASE_CODE.parent_not_active, { lease: parent });
      }
      const root_id = walkRootId((id) => this.get(id), parent);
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
    this.#insertLease.run({
      lease_id,
      parent_lease_id,
      campaign_id,
      lease_epoch: 1,
      created_at: nowEpoch(),
      state: LEASE_STATE.ACTIVE,
      envelope: cmd.envelope ?? null,
      policy_digest: cmd.policy_digest ?? null,
      egress: egressPayload(cmd.egress),
      cred_ref: cmd.cred_ref ?? null,
    });
    return okResult(this.get(lease_id));
  }

  #casActive(cmd) {
    const row = this.get(cmd.lease_id);
    if (!row) return { row: null, err: fail(LEASE_CODE.not_found) };
    if (cmd.expected_epoch == null || cmd.expected_epoch !== row.lease_epoch) {
      return { row, err: fail(LEASE_CODE.epoch_mismatch, { lease: row }) };
    }
    if (row.state !== LEASE_STATE.ACTIVE) {
      return { row, err: fail(LEASE_CODE.not_active, { lease: row }) };
    }
    if (row.parent_lease_id) {
      const parent = this.get(row.parent_lease_id);
      if (!parent) return { row, err: fail(LEASE_CODE.not_found, { error: "parent lease not found" }) };
      if (parent.state !== LEASE_STATE.ACTIVE) {
        return { row, err: fail(LEASE_CODE.parent_not_active, { lease: row }) };
      }
    }
    return { row, err: null };
  }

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
    return okResult(this.get(row.lease_id));
  }

  #revoke(cmd) {
    if (!cmd.lease_id) return fail(LEASE_CODE.invalid_op, { error: "revoke requires lease_id" });
    const row = this.get(cmd.lease_id);
    if (!row) return fail(LEASE_CODE.not_found);
    if (row.state === LEASE_STATE.ACTIVE) {
      this.#updateLease.run({
        lease_id: row.lease_id,
        lease_epoch: row.lease_epoch,
        state: LEASE_STATE.DRAINING,
      });
    }
    return okResult(this.get(cmd.lease_id));
  }

  #completeDrain(cmd) {
    if (!cmd.lease_id) {
      return fail(LEASE_CODE.invalid_op, { error: "complete_drain requires lease_id" });
    }
    const row = this.get(cmd.lease_id);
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
    }
    return okResult(this.get(cmd.lease_id));
  }
}
