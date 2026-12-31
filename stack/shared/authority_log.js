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
// bump, a legacy root's first expiry, an identity stamp), revoke (to DRAINING,
// then to REVOKED), end (to COMPLETING, COMPLETED or EXPIRED), and admission
// for key gates (publish grant mint and apply), for a lease's dependency
// on another's work (`lease.depends`, never removed), and for an operator's
// withdrawal of a catalog row and its restore (`row.withdraw`, `row.restore`,
// on the pseudo lease id `row:<label>`). The per-call renew that fences
// an admit changes nothing and writes nothing here: toolcalls never enter this
// log. The sliding expiry an admitted call moves is carried by that call's
// axis.toolcall.intent event instead (`expiry`); a mint record notes the TTL
// its lease slides by (`ttl_sec`).
//
// AuthorityFold replays the log, and those intents, into what STATE must say.
// The lease authority compares every row it is about to act on with the fold,
// so a leases or publish_grants row edited outside the broker is refused, not
// believed.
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

/** Admission kinds for an operator's withdrawal of a catalog row, and its restore. */
export const ROW_KIND = Object.freeze({ withdraw: "row.withdraw", restore: "row.restore" });

/** The pseudo lease id a row's withdrawal records are filed under. */
export const rowRecordId = (label) => `row:${label}`;

/** The row label a lease's authority stamp names (authority_epoch.js stampText), or null. */
export function stampLabel(text) {
  try {
    const label = JSON.parse(text)?.label;
    return typeof label === "string" && label ? label : null;
  } catch {
    return null;
  }
}

/** The event whose `expiry` explains an admitted call's sliding expiry. */
export const INTENT_EVENT = "axis.toolcall.intent";

const PRINCIPAL_FIELDS = ["principal_user", "principal_tenant", "principal_workspace", "principal_uid", "principal_source"];

/**
 * Lease columns the log fixes, besides `expiry` (sameExpiry). A row that
 * differs from the fold is refused.
 */
export const LEASE_FIELDS = [
  "parent_lease_id",
  "lease_epoch",
  "state",
  "campaign_id",
  "envelope",
  "policy_digest",
  "egress",
  "axis",
  "cred_ref",
  "subagent_depth",
  "authority_epoch",
  "succeeds",
  ...PRINCIPAL_FIELDS,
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

/** The admission kind that records a lease's dependency on another lease's work. */
export const DEPENDS_KIND = "lease.depends";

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
    case "complete":
      return L4_TYPE.end;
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
    seq() {
      return last.get()?.seq ?? 0;
    },
    /** The last record's seq and head; {seq: 0, head: GENESIS_PREV} when empty. */
    tip() {
      const row = last.get();
      return { seq: row?.seq ?? 0, head: row?.head ?? GENESIS_PREV };
    },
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

/** An expiry as the lease authority reads it: a number, or null when absent or not one. */
export function expiryValue(v) {
  if (v == null || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** leases.expiry is a TEXT column: compare at the 15 significant digits any SQLite keeps. */
function sameExpiry(a, b) {
  const norm = (v) => {
    const n = expiryValue(v);
    return n == null ? null : Number(n.toPrecision(15));
  };
  return norm(a) === norm(b);
}

/** (log seq, event id): a log record is (seq, 0), an intent (the log seq it followed, its id). */
function laterThan(a, b) {
  return a[0] > b[0] || (a[0] === b[0] && a[1] > b[1]);
}

/** What STATE must say, replayed from the log and the intents after it. */
export class AuthorityFold {
  #seq = 0;
  #head = GENESIS_PREV;
  #intent = { id: 0, data: null };
  #leases = new Map();
  #grants = new Map();
  #depends = new Map();
  // Per lease, the seq of its mint record; per row label, its last withdrawal
  // and whether a restore has lifted it since.
  #minted = new Map();
  #rows = new Map();
  #broken = null;
  #stmts = null;
  #intentStmts = null;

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

  /** The leases whose work `lease_id` was recorded as depending on, in the order recorded. */
  dependencies(lease_id) {
    return [...(this.#depends.get(lease_id) ?? [])];
  }

  reset() {
    this.#seq = 0;
    this.#head = GENESIS_PREV;
    this.#intent = { id: 0, data: null };
    this.#leases = new Map();
    this.#grants = new Map();
    this.#depends = new Map();
    this.#minted = new Map();
    this.#rows = new Map();
    this.#broken = null;
  }

  /** The withdrawal in force for row `label`, or null. A new lease under it is not minted. */
  rowWithdrawal(label) {
    const w = label ? this.#rows.get(label) : null;
    return w && !w.restored ? w : null;
  }

  /** The last withdrawal of row `label` recorded at `at` (epoch seconds) or
   *  after, whether or not it has been restored since, or null. */
  rowWithdrawnSince(label, at) {
    const w = label ? this.#rows.get(label) : null;
    return w && !(w.time < at) ? w : null;
  }

  /** Every row withdrawal in force, oldest first. */
  rowWithdrawals() {
    return [...this.#rows.values()].filter((w) => !w.restored).sort((a, b) => a.seq - b.seq);
  }

  /**
   * The withdrawal that ends `lease_id`: the last one of the row its stamp
   * names, recorded after the lease was minted, whether or not it has been
   * restored since. A restore lets new leases be minted; it does not bring
   * back the ones the withdrawal ended. Null for a lease no row stamps.
   */
  withdrawnLease(lease_id) {
    const lease = lease_id ? this.#leases.get(lease_id) : null;
    const label = lease ? stampLabel(lease.authority_epoch) : null;
    const w = label ? this.#rows.get(label) : null;
    return w && w.seq > (this.#minted.get(lease_id) ?? 0) ? w : null;
  }

  /** The first lease from `lease_id` up its parents that a withdrawal ended, with that withdrawal; null when none did. */
  withdrawnChain(lease_id) {
    let id = lease_id;
    for (let hops = 0; id && hops < 64; hops += 1) {
      const w = this.withdrawnLease(id);
      if (w) return { lease_id: id, withdrawal: w };
      id = this.#leases.get(id)?.parent_lease_id ?? null;
    }
    return null;
  }

  /** Catch up with the log, then the intents. A rolled-back or replaced tail is rebuilt from scratch. */
  sync(db) {
    this.#stmts ||= {
      at: db.prepare("SELECT head FROM authority_log WHERE seq = ?"),
      after: db.prepare("SELECT * FROM authority_log WHERE seq > ? ORDER BY seq"),
    };
    const intents = this.#intents(db);
    if (this.#seq > 0 && this.#stmts.at.get(this.#seq)?.head !== this.#head) this.reset();
    if (this.#intent.id > 0 && intents?.at.get(this.#intent.id)?.data !== this.#intent.data) this.reset();
    if (this.#broken) return this;
    const rows = this.#stmts.after.all(this.#seq);
    if (rows.length > 0) {
      const v = verifyAuthorityRows(rows, { prevSeq: this.#seq, prevHead: this.#head });
      if (!v.ok) {
        this.#broken = v.error;
        return this;
      }
      for (const row of rows) this.#apply(row);
      this.#seq = v.seq;
      this.#head = v.head;
    }
    if (intents) {
      for (const row of intents.after.iterate(this.#intent.id, INTENT_EVENT)) this.#applyIntent(row);
    }
    return this;
  }

  #intents(db) {
    if (!this.#intentStmts && tableExists(db, "events")) {
      this.#intentStmts = {
        at: db.prepare("SELECT data FROM events WHERE id = ?"),
        after: db.prepare("SELECT id, data FROM events WHERE id > ? AND event = ? ORDER BY id"),
      };
    }
    return this.#intentStmts;
  }

  /** An admitted call's slide: the root's expiry and its lease's. */
  #applyIntent(row) {
    this.#intent = { id: row.id, data: row.data };
    let e;
    try {
      e = JSON.parse(row.data);
    } catch {
      return;
    }
    const x = e?.expiry;
    if (!x || typeof x !== "object") return;
    const at = [Number(x.log_seq) || 0, row.id];
    this.#slide(x.root_lease_id, x.root, at);
    if (e.lease_id && e.lease_id !== x.root_lease_id) this.#slide(e.lease_id, x.lease, at);
  }

  #slide(lease_id, expiry, at) {
    const cur = lease_id ? this.#leases.get(lease_id) : null;
    if (!cur || expiryValue(expiry) == null || !laterThan(at, cur.expiry_at)) return;
    this.#leases.set(lease_id, { ...cur, expiry, expiry_at: at });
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
      case L4_TYPE.hop: {
        const lease = {
          parent_lease_id: row.parent_lease_id ?? null,
          lease_epoch: row.epoch,
          state: row.state,
          campaign_id: p.campaign_id ?? null,
          envelope: p.envelope ?? null,
          policy_digest: p.policy_digest ?? null,
          egress: p.egress ?? null,
          axis: p.axis ?? null,
          cred_ref: p.cred_ref ?? null,
          subagent_depth: p.subagent_depth ?? null,
          authority_epoch: p.authority_epoch ?? null,
          succeeds: p.succeeds ?? null,
          expiry: p.expiry ?? null,
          expiry_at: [row.seq, 0],
        };
        for (const f of PRINCIPAL_FIELDS) lease[f] = p[f] ?? null;
        this.#leases.set(row.lease_id, lease);
        this.#minted.set(row.lease_id, row.seq);
        break;
      }
      case L4_TYPE.renew:
      case L4_TYPE.revoke:
      case L4_TYPE.end: {
        const cur = this.#leases.get(row.lease_id);
        if (!cur) {
          this.#broken = `authority_log ${row.type} for unknown lease ${row.lease_id} at seq ${row.seq}`;
          return;
        }
        const next = { ...cur, lease_epoch: row.epoch, state: row.state };
        if (p.expiry !== undefined) Object.assign(next, { expiry: p.expiry, expiry_at: [row.seq, 0] });
        for (const f of PRINCIPAL_FIELDS) if (p[f] !== undefined) next[f] = p[f];
        this.#leases.set(row.lease_id, next);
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
        } else if (p.kind === DEPENDS_KIND) {
          const source = typeof p.source_lease_id === "string" ? p.source_lease_id : "";
          if (source === row.lease_id) {
            this.#broken = `authority_log dependency of ${row.lease_id} on itself at seq ${row.seq}`;
            return;
          }
          if (!this.#leases.has(row.lease_id) || !this.#leases.has(source)) {
            this.#broken = `authority_log dependency of ${row.lease_id} on unknown lease ${source || "(none)"} at seq ${row.seq}`;
            return;
          }
          const deps = this.#depends.get(row.lease_id) ?? new Set();
          deps.add(source);
          this.#depends.set(row.lease_id, deps);
        } else if (p.kind === ROW_KIND.withdraw && typeof p.label === "string" && p.label) {
          this.#rows.set(p.label, { ...p, seq: row.seq, time: row.time, restored: null });
        } else if (p.kind === ROW_KIND.restore) {
          const w = this.#rows.get(p.label);
          if (!w || w.restored || w.withdrawal_id !== p.withdrawal_id) {
            this.#broken = `authority_log restore of ${p.label} names no withdrawal in force at seq ${row.seq}`;
            return;
          }
          w.restored = { ...p, seq: row.seq, time: row.time };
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
    if (!sameExpiry(raw.expiry, want.expiry)) {
      return { field: "expiry", row_value: raw.expiry ?? null, log_value: want.expiry ?? null };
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
 * checkpoints' and the witness's to find. `ttlSec`: the sliding TTL adopted
 * leases renew with.
 */
export function startAuthorityLog(db, log, { ttlSec = null } = {}) {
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
          `SELECT lease_id, parent_lease_id, campaign_id, lease_epoch, state, expiry, envelope, policy_digest, egress,
                  axis, cred_ref, subagent_depth, authority_epoch, succeeds, principal_user, principal_tenant, principal_workspace, principal_uid, principal_source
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
          axis: raw.axis ?? null,
          cred_ref: raw.cred_ref ?? null,
          // Only on a subagent's lease, so every other record's bytes are as before.
          ...(raw.subagent_depth != null ? { subagent_depth: raw.subagent_depth } : {}),
          ...(raw.authority_epoch != null ? { authority_epoch: raw.authority_epoch } : {}),
          ...(raw.succeeds != null ? { succeeds: raw.succeeds } : {}),
          principal_user: raw.principal_user ?? null,
          principal_tenant: raw.principal_tenant ?? null,
          principal_workspace: raw.principal_workspace ?? null,
          ...(raw.principal_uid != null
            ? { principal_uid: raw.principal_uid, principal_source: raw.principal_source ?? null }
            : {}),
          expiry: expiryValue(raw.expiry),
          ttl_sec: ttlSec,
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

/** True once this ledger's authority log has been started (its leases are then recorded, not adopted). */
export function authorityLogStarted(db) {
  return tableExists(db, "ledger_meta") && Boolean(db.prepare("SELECT 1 FROM ledger_meta WHERE key = 'l4_started'").get());
}

function tableExists(db, name) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name));
}
