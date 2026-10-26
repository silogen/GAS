// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authority log inside the desk ledger (freeze plan id L4): append-only
// authority history, one hash-linked chain, in the envelope the freeze fixes
// at rung 1 (LINEAGE_IDENTITY_AUTHORITY_FREEZE.md §7, "freeze the bytes").
//
//   L4Record  seq, type, lease_id, parent_lease_id, epoch, state, spec_id,
//             prev_hash (32 bytes, zero on genesis), payload_sha256
//   L4Head    hash = SHA-256(prev_hash ‖ record_bytes), seq
//
// record_bytes is encodeRecord() byte for byte; authority_log.vectors.json
// pins it so a verifier in another language can reproduce it.
//
// Only transitions are recorded: mint (root), hop (child mint), renew (epoch
// bump), revoke (to DRAINING, then to REVOKED), end, and admission for key
// gates (publish grant mint and apply). The per-call renew that fences an admit
// changes nothing and writes nothing here: toolcalls never enter this log.
//
// AuthorityFold replays the log into what STATE must say. The lease authority
// compares every row it is about to act on with the fold, so a leases or
// publish_grants row edited outside the broker is refused, not believed.
//
// authority_history (authority_chain.js) is the older pointer chain. It is
// still written for its readers; checkpoints cover this log, not that one.

import { createHash } from "node:crypto";

import { canonicalJson } from "./canonical_json.js";

export const L4_TYPE = {
  mint: "mint",
  hop: "hop",
  renew: "renew",
  revoke: "revoke",
  end: "end",
  admission: "admission",
};
const L4_TYPES = new Set(Object.values(L4_TYPE));

export const GENESIS_PREV = "0".repeat(64);

/** Lease columns the log fixes. A row that differs from the fold is refused. */
export const LEASE_FIELDS = [
  "parent_lease_id",
  "lease_epoch",
  "state",
  "campaign_id",
  "envelope",
  "policy_digest",
  "egress",
  "cred_ref",
];

/**
 * publish_grants columns fixed at mint. An explicit list, so a later
 * ALTER TABLE or the campaign_id join backfill cannot change old digests.
 * consumed_at / apply_receipt are the apply, covered by grantApplyDigest.
 */
const GRANT_FIXED = [
  "command_id",
  "lease_id",
  "writer_lease_id",
  "publish_lease_id",
  "repo",
  "remote",
  "ref",
  "approval",
  "manifest",
  "commit_sha",
  "precondition",
  "expected_old",
  "effect_type",
  "verifiability",
  "reversibility",
  "grant_id",
  "valid_until",
  "credential_handle",
  "dest",
  "effect_id",
  "named_approver",
  "approval_latency_ms",
  "precondition_source",
  "created_at",
];

const MAGIC = Buffer.from("GASL4v1\n", "ascii");

/**
 * L4 type for a lease command that changed STATE. `renew` never changes STATE,
 * so it has no type; an op added to LEASE_OP must be mapped here or the write fails.
 */
export function l4TypeForLeaseOp(op, row) {
  switch (op) {
    case "mint":
      return row?.parent_lease_id ? L4_TYPE.hop : L4_TYPE.mint;
    case "authority_change":
      return L4_TYPE.renew;
    case "revoke":
    case "complete_drain":
      return L4_TYPE.revoke;
    case "renew":
      return null;
    default:
      throw new Error(`authority_log: lease op ${op} has no L4 type`);
  }
}

export function sha256hex(data) {
  return createHash("sha256").update(typeof data === "string" ? Buffer.from(data, "utf8") : data).digest("hex");
}

function u64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
}

function i64(n) {
  const b = Buffer.alloc(8);
  b.writeBigInt64BE(BigInt(n));
  return b;
}

function str(s) {
  const v = Buffer.from(String(s), "utf8");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(v.length);
  return Buffer.concat([len, v]);
}

function optStr(s) {
  return s == null ? Buffer.from([0]) : Buffer.concat([Buffer.from([1]), str(s)]);
}

function optI64(n) {
  return n == null ? Buffer.from([0]) : Buffer.concat([Buffer.from([1]), i64(n)]);
}

function hash32(hexStr) {
  const b = Buffer.from(String(hexStr || ""), "hex");
  if (b.length !== 32) throw new Error(`authority_log: expected a 32-byte hash, got ${hexStr}`);
  return b;
}

/**
 * record_bytes: "GASL4v1\n", u64 seq, str type, str lease_id, opt-str parent,
 * opt-i64 epoch, opt-str state, opt-str spec_id, 32-byte prev_hash,
 * 32-byte payload_sha256. Integers big-endian; str = u32 length + UTF-8;
 * opt = 0x00 absent or 0x01 then the value.
 */
export function encodeRecord(r) {
  return Buffer.concat([
    MAGIC,
    u64(r.seq),
    str(r.type),
    str(r.lease_id),
    optStr(r.parent_lease_id),
    optI64(r.epoch),
    optStr(r.state),
    optStr(r.spec_id),
    hash32(r.prev_hash),
    hash32(r.payload_sha256),
  ]);
}

export function recordHead(prevHashHex, recordBytes) {
  return sha256hex(Buffer.concat([hash32(prevHashHex), recordBytes]));
}

export function migrateAuthorityLog(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS authority_log (
      seq              INTEGER PRIMARY KEY,
      type             TEXT NOT NULL,
      lease_id         TEXT NOT NULL,
      parent_lease_id  TEXT,
      epoch            INTEGER,
      state            TEXT,
      spec_id          TEXT,
      prev_hash        TEXT NOT NULL,
      payload_sha256   TEXT NOT NULL,
      payload          TEXT NOT NULL,
      record           BLOB NOT NULL,
      head             TEXT NOT NULL,
      time             REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS authority_log_by_lease ON authority_log(lease_id);
    CREATE TABLE IF NOT EXISTS ledger_meta (
      key    TEXT PRIMARY KEY,
      value  TEXT NOT NULL
    );
  `);
}

/** Prepared appends. append() must run inside the caller's write transaction. */
export function bindAuthorityLog(db) {
  const last = db.prepare("SELECT seq, head FROM authority_log ORDER BY seq DESC LIMIT 1");
  const insert = db.prepare(`
    INSERT INTO authority_log (
      seq, type, lease_id, parent_lease_id, epoch, state, spec_id,
      prev_hash, payload_sha256, payload, record, head, time
    ) VALUES (
      @seq, @type, @lease_id, @parent_lease_id, @epoch, @state, @spec_id,
      @prev_hash, @payload_sha256, @payload, @record, @head, @time
    )
  `);
  return {
    append({ type, lease_id, parent_lease_id = null, epoch = null, state = null, spec_id = null, payload = {}, time }) {
      if (!L4_TYPES.has(type)) throw new Error(`authority_log: unknown type ${type}`);
      if (!lease_id) throw new Error("authority_log: lease_id required");
      const prev = last.get();
      const payloadText = canonicalJson(payload);
      const fields = {
        seq: (prev?.seq ?? 0) + 1,
        type,
        lease_id: String(lease_id),
        parent_lease_id: parent_lease_id ?? null,
        epoch: epoch ?? null,
        state: state ?? null,
        spec_id: spec_id ?? null,
        prev_hash: prev?.head ?? GENESIS_PREV,
        payload_sha256: sha256hex(payloadText),
      };
      const record = encodeRecord(fields);
      const row = {
        ...fields,
        payload: payloadText,
        record,
        head: recordHead(fields.prev_hash, record),
        time: time ?? Date.now() / 1000,
      };
      insert.run(row);
      return row;
    },
  };
}

/** Check that rows extend (prevSeq, prevHead) and that every stored field is the one that was hashed. */
export function verifyAuthorityRows(rows, { prevSeq = 0, prevHead = GENESIS_PREV } = {}) {
  let seq = prevSeq;
  let head = prevHead;
  for (const row of rows) {
    const at = `seq ${row.seq}`;
    if (row.seq !== seq + 1) return { ok: false, error: `authority_log gap before ${at}` };
    if (row.prev_hash !== head) return { ok: false, error: `authority_log prev_hash mismatch at ${at}` };
    if (sha256hex(row.payload) !== row.payload_sha256) {
      return { ok: false, error: `authority_log payload changed at ${at}` };
    }
    let record;
    try {
      record = encodeRecord(row);
    } catch (e) {
      return { ok: false, error: `authority_log unreadable at ${at}: ${e.message}` };
    }
    if (!Buffer.from(row.record).equals(record)) {
      return { ok: false, error: `authority_log record fields changed at ${at}` };
    }
    const h = recordHead(row.prev_hash, record);
    if (h !== row.head) return { ok: false, error: `authority_log head mismatch at ${at}` };
    seq = row.seq;
    head = h;
  }
  return { ok: true, seq, head };
}

/** Digest of a publish_grants row's fixed columns, as stored. */
export function grantDigest(row) {
  const fixed = {};
  for (const k of GRANT_FIXED) fixed[k] = row?.[k] ?? null;
  return sha256hex(canonicalJson(fixed));
}

export function grantApplyDigest(row) {
  return sha256hex(canonicalJson({ consumed_at: row?.consumed_at ?? null, apply_receipt: row?.apply_receipt ?? null }));
}

/** What STATE must say, replayed from the log. */
export class AuthorityFold {
  #seq = 0;
  #head = GENESIS_PREV;
  #leases = new Map();
  #grants = new Map();
  #broken = null;
  #stmts = null;

  get seq() {
    return this.#seq;
  }

  get head() {
    return this.#head;
  }

  get broken() {
    return this.#broken;
  }

  leaseIds() {
    return [...this.#leases.keys()];
  }

  reset() {
    this.#seq = 0;
    this.#head = GENESIS_PREV;
    this.#leases = new Map();
    this.#grants = new Map();
    this.#broken = null;
  }

  /** Catch up with the log. A rolled-back or replaced tail is rebuilt from scratch. */
  sync(db) {
    this.#stmts ||= {
      at: db.prepare("SELECT head FROM authority_log WHERE seq = ?"),
      after: db.prepare("SELECT * FROM authority_log WHERE seq > ? ORDER BY seq"),
    };
    if (this.#seq > 0 && this.#stmts.at.get(this.#seq)?.head !== this.#head) this.reset();
    const rows = this.#stmts.after.all(this.#seq);
    if (rows.length === 0 || this.#broken) return this;
    const v = verifyAuthorityRows(rows, { prevSeq: this.#seq, prevHead: this.#head });
    if (!v.ok) {
      this.#broken = v.error;
      return this;
    }
    for (const row of rows) this.#apply(row);
    this.#seq = v.seq;
    this.#head = v.head;
    return this;
  }

  #apply(row) {
    let p;
    try {
      p = JSON.parse(row.payload);
    } catch {
      this.#broken = `authority_log payload is not JSON at seq ${row.seq}`;
      return;
    }
    switch (row.type) {
      case L4_TYPE.mint:
      case L4_TYPE.hop:
        this.#leases.set(row.lease_id, {
          parent_lease_id: row.parent_lease_id ?? null,
          lease_epoch: row.epoch,
          state: row.state,
          campaign_id: p.campaign_id ?? null,
          envelope: p.envelope ?? null,
          policy_digest: p.policy_digest ?? null,
          egress: p.egress ?? null,
          cred_ref: p.cred_ref ?? null,
        });
        break;
      case L4_TYPE.renew:
      case L4_TYPE.revoke:
      case L4_TYPE.end: {
        const cur = this.#leases.get(row.lease_id);
        if (!cur) {
          this.#broken = `authority_log ${row.type} for unknown lease ${row.lease_id} at seq ${row.seq}`;
          return;
        }
        this.#leases.set(row.lease_id, { ...cur, lease_epoch: row.epoch, state: row.state });
        break;
      }
      case L4_TYPE.admission:
        if (p.kind === "grant.mint" || p.kind === "grant.adopt") {
          this.#grants.set(p.command_id, { digest: p.grant_digest, apply: p.apply_digest ?? null });
        } else if (p.kind === "grant.apply") {
          const g = this.#grants.get(p.command_id);
          if (!g) {
            this.#broken = `authority_log apply for unknown grant ${p.command_id} at seq ${row.seq}`;
            return;
          }
          g.apply = p.apply_digest;
        }
        break;
      default:
        this.#broken = `authority_log unknown type ${row.type} at seq ${row.seq}`;
    }
  }

  /** Null when the raw leases row agrees with the log. */
  compareLease(raw) {
    if (this.#broken) return { field: "authority_log", detail: this.#broken };
    const want = this.#leases.get(raw.lease_id);
    if (!want) return { field: "lease_id", detail: "leases row has no authority_log record" };
    for (const f of LEASE_FIELDS) {
      const have = raw[f] ?? null;
      if (have !== (want[f] ?? null)) return { field: f, row_value: have, log_value: want[f] ?? null };
    }
    return null;
  }

  /** Null when the raw publish_grants row agrees with the log. */
  compareGrant(raw) {
    if (this.#broken) return { field: "authority_log", detail: this.#broken };
    const want = this.#grants.get(raw.command_id);
    if (!want) return { field: "command_id", detail: "publish_grants row has no authority_log record" };
    if (grantDigest(raw) !== want.digest) return { field: "grant", detail: "fixed grant columns changed" };
    const consumed = raw.consumed_at != null || raw.apply_receipt != null;
    if (consumed && grantApplyDigest(raw) !== want.apply) return { field: "apply", detail: "apply outcome changed" };
    if (!consumed && want.apply) return { field: "apply", detail: "applied grant shows as unspent" };
    return null;
  }
}

/**
 * First open with this log: record every existing lease and grant once, as
 * the starting snapshot, anchored to the older chain's tip. A later open
 * whose start marker is gone, or whose log is empty under leases or grants it
 * would have recorded, is broken, not re-adopted. A started ledger that has
 * minted nothing yet is empty and fine; deleting its witnessed history is the
 * checkpoints' and the witness's to find.
 */
export function startAuthorityLog(db, log) {
  const meta = db.prepare("SELECT value FROM ledger_meta WHERE key = 'l4_started'").get();
  const count = db.prepare("SELECT COUNT(*) AS n FROM authority_log").get().n;
  if (meta) {
    if (count > 0) return { broken: null };
    const rows = (t) => (tableExists(db, t) ? db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n : 0);
    const unlogged = rows("leases") + rows("publish_grants");
    return unlogged ? { broken: `authority_log is empty but was started, under ${unlogged} lease and grant rows` } : { broken: null };
  }
  if (count > 0) return { broken: "authority_log has records but no start marker" };
  const legacyTip = tableExists(db, "authority_history")
    ? db.prepare("SELECT data FROM authority_history ORDER BY id DESC LIMIT 1").get()
    : null;
  const legacy_authority_head = legacyTip ? sha256hex(legacyTip.data) : null;
  const leases = tableExists(db, "leases")
    ? db
        .prepare(
          `SELECT lease_id, parent_lease_id, campaign_id, lease_epoch, state, envelope, policy_digest, egress, cred_ref
             FROM leases ORDER BY created_at, rowid`,
        )
        .all()
    : [];
  const grants = tableExists(db, "publish_grants")
    ? db.prepare("SELECT * FROM publish_grants ORDER BY created_at, rowid").all()
    : [];
  db.transaction(() => {
    for (const raw of leases) {
      log.append({
        type: raw.parent_lease_id ? L4_TYPE.hop : L4_TYPE.mint,
        lease_id: raw.lease_id,
        parent_lease_id: raw.parent_lease_id ?? null,
        epoch: raw.lease_epoch,
        state: raw.state,
        payload: {
          op: "adopt",
          campaign_id: raw.campaign_id ?? null,
          envelope: raw.envelope ?? null,
          policy_digest: raw.policy_digest ?? null,
          egress: raw.egress ?? null,
          cred_ref: raw.cred_ref ?? null,
          legacy_authority_head,
        },
      });
    }
    for (const g of grants) {
      const consumed = g.consumed_at != null || g.apply_receipt != null;
      log.append({
        type: L4_TYPE.admission,
        lease_id: g.publish_lease_id || g.lease_id,
        payload: {
          kind: "grant.adopt",
          command_id: g.command_id,
          grant_id: g.grant_id ?? null,
          grant_digest: grantDigest(g),
          apply_digest: consumed ? grantApplyDigest(g) : null,
          legacy_authority_head,
        },
      });
    }
    db.prepare("INSERT INTO ledger_meta (key, value) VALUES ('l4_started', ?)").run(
      JSON.stringify({ time: Date.now() / 1000, adopted_leases: leases.length, adopted_grants: grants.length, legacy_authority_head }),
    );
  })();
  return { broken: null };
}

function tableExists(db, name) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name));
}
