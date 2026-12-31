// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Signed checkpoints of the desk ledger, and the desk side of the witness.
//
// Three logs are Merkle trees over their rows (merkle.js): the authority log
// (L4 record bytes, by seq), events (the stored `data`, by id) and
// device_samples (the stored `data`, by id). A checkpoint commits to each
// tree's size and root, plus the authority log's linear head, and is signed
// (ledger_signer.js). It goes to a witness off the desk (stack/witness/) with
// a consistency proof from the last checkpoint the witness accepted. The
// witness keeps hashes only and refuses any checkpoint whose trees do not
// extend what it already holds, so a rewrite of witnessed history is caught
// however validly the new head is signed.
//
// Checkpoints are cut from the tiles, which are a cache. A rolling audit
// re-reads rows against the tiles a chunk per tick, starting over at every
// start, so a row edited in place without touching the tiles is still found
// within one audit cycle. A row count that disagrees with the tiles is found
// at start.
//
// With an attestor (broker/attestation.js) each checkpoint goes to the witness
// with a TPM quote over the writer's measurements, against a nonce the
// witness issued for it; without one it goes marked unattested, with the
// reason, and the witness says so in its cosignature. Each checkpoint names
// what it was made under (`measured`), so sent again after a reboot it is not
// taken for one made under what the writer runs then.
//
// Cadence: a checkpoint per interval when anything was written, a heartbeat
// when idle, and one at start, stop and suspend. The witness treats silence
// after a stop or suspend checkpoint as expected and any other silence as an
// alarm. Nothing here admits or refuses a tool call; that stays the broker's.
//
// With a snapshot directory (the installed services' gas-audit group), a
// consistent read-only copy of the ledger is written there after a checkpoint
// at most once per snapshot interval, and after every stop or suspend.
// Readers use the copy; only the gateway's account opens the live file.

import { createHash, createPublicKey, randomUUID, verify } from "node:crypto";
import { chmodSync, readFileSync, renameSync, rmSync } from "node:fs";
import { join } from "node:path";
import Database from "better-sqlite3";

import { GENESIS_PREV } from "./authority_log.js";
import { canonicalJson } from "./canonical_json.js";
import { EMPTY_ROOT, TileStore, leafHash, nodeHash, streamingRoot } from "./merkle.js";
import { signerFromEnv, verifySignature } from "./ledger_signer.js";

export const CHECKPOINT_KIND = "gas.ledger.checkpoint";
export const CHECKPOINT_VERSION = 1;

export const CHECKPOINT_LOGS = {
  authority: { table: "authority_log", key: "seq", leaf: "record" },
  events: { table: "events", key: "id", leaf: "data" },
  device_samples: { table: "device_samples", key: "id", leaf: "data" },
};
export const LOG_NAMES = Object.keys(CHECKPOINT_LOGS);

/** Witness answers that may clear once IT acts; everything else is an alarm. */
const RETRYABLE = new Set(["not_enrolled", "unknown_key", "ak_unpinned"]);
// The witness keeps nonces in memory: after it restarts, one issued before is unknown there.
const RETRY_WITH_NEW_NONCE = new Set(["nonce_unknown", "nonce_expired"]);

/** Seconds until a timed tick asks a witness that did not answer again: doubled per failure, capped. */
const RETRY_FIRST_S = 30;
const RETRY_MAX_S = 300;

/** Self-reports held while the witness is unreachable; the earliest are kept. */
const MAX_UNSENT_REPORTS = 100;

const hex = (b) => Buffer.from(b).toString("hex");

export function checkpointBytes(body) {
  return Buffer.from(canonicalJson(body), "utf8");
}

export function checkpointHash(body) {
  return createHash("sha256").update(checkpointBytes(body)).digest("hex");
}

export function migrateCheckpoints(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS ledger_meta (
      key    TEXT PRIMARY KEY,
      value  TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS ledger_checkpoints (
      seq           INTEGER PRIMARY KEY,
      body          TEXT NOT NULL,
      body_hash     TEXT NOT NULL,
      signature     TEXT NOT NULL,
      created_at    REAL NOT NULL,
      witnessed_at  REAL,
      witness       TEXT
    );
  `);
}

/** This ledger's id for the witness. Created once; a copied file keeps it. */
export function ensureLedgerId(db) {
  migrateCheckpoints(db);
  const get = db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'");
  const row = get.get();
  if (row) return row.value;
  db.prepare("INSERT OR IGNORE INTO ledger_meta (key, value) VALUES ('ledger_id', ?)").run(randomUUID());
  return get.get().value;
}

/** Rows after `afterKey`, a page at a time (no open iterator while tiles are written). */
function* rowsAfter(db, name, afterKey, pageSize = 1000) {
  const { table, key, leaf } = CHECKPOINT_LOGS[name];
  const page = db.prepare(`SELECT ${key} AS k, ${leaf} AS leaf FROM ${table} WHERE ${key} > ? ORDER BY ${key} LIMIT ?`);
  let after = afterKey;
  for (;;) {
    const rows = page.all(after, pageSize);
    if (rows.length === 0) return;
    yield rows;
    after = rows[rows.length - 1].k;
    if (rows.length < pageSize) return;
  }
}

function authorityHeadAt(db, seq) {
  if (!seq) return null;
  return db.prepare("SELECT head FROM authority_log WHERE seq = ?").get(seq)?.head ?? null;
}

function sameLogs(a, b) {
  return LOG_NAMES.every(
    (n) => a?.[n]?.size === b?.[n]?.size && a?.[n]?.root === b?.[n]?.root && (a?.[n]?.head ?? null) === (b?.[n]?.head ?? null),
  );
}

/**
 * Recompute each log's root from its rows, ignoring the tiles, and compare it
 * with `against` (a checkpoint body's logs). For audits and the CLI.
 */
export function auditLedger(db, against) {
  const problems = [];
  const logs = {};
  for (const name of LOG_NAMES) {
    const want = against?.[name];
    if (!want) continue;
    const { table, key, leaf } = CHECKPOINT_LOGS[name];
    const it = db.prepare(`SELECT ${leaf} AS leaf FROM ${table} ORDER BY ${key} LIMIT ?`).iterate(want.size);
    const { size, root } = streamingRoot((function* () {
      for (const row of it) yield leafHash(row.leaf);
    })());
    const ok = size === want.size && hex(root) === want.root;
    logs[name] = { size, root: hex(root), expected_size: want.size, expected_root: want.root, ok };
    if (!ok) problems.push(`${name}: rows give size ${size} root ${hex(root)}, checkpoint has size ${want.size} root ${want.root}`);
    if (name === "authority" && want.head != null) {
      const head = authorityHeadAt(db, want.size) ?? GENESIS_PREV;
      if (head !== want.head) problems.push(`authority: head at seq ${want.size} is ${head}, checkpoint has ${want.head}`);
    }
  }
  return { ok: problems.length === 0, logs, problems };
}

/**
 * True when `witnessed` is the witness's Ed25519 cosignature over this
 * ledger, seq and body hash. With no pinned witness key there is nothing to check.
 */
export function cosignatureOk(witnessPublicKeyPem, witnessed, { ledger_id, seq, body_hash }) {
  if (!witnessPublicKeyPem) return true;
  const s = witnessed?.statement;
  if (!s || s.kind !== "gas.ledger.cosignature" || s.ledger_id !== ledger_id || s.seq !== seq || s.body_hash !== body_hash) {
    return false;
  }
  try {
    return verify(null, Buffer.from(canonicalJson(s), "utf8"), createPublicKey(witnessPublicKeyPem), Buffer.from(String(witnessed.signature || ""), "base64"));
  } catch {
    return false;
  }
}

/**
 * What the witness said about each local checkpoint, from the cosignatures
 * the ledger kept: `attested` (with the AK's trust, the start generation and
 * the measurements the witness matched to its pins), `witnessed_not_attested`
 * (with why), `not_witnessed`, or `cosignature_invalid` under the pinned
 * witness key. Consecutive checkpoints with the same verdict and measurements
 * are one run. Without a witness key the cosignatures are read, not checked.
 */
export function attestationReport(rows, { ledgerId, witnessPublicKeyPem = null }) {
  const runs = [];
  const counts = { attested: 0, witnessed_not_attested: 0, not_witnessed: 0, cosignature_invalid: 0 };
  for (const row of rows) {
    let witnessed = null;
    try {
      witnessed = JSON.parse(row.witness ?? "null");
    } catch {
      witnessed = { unreadable: true };
    }
    let entry;
    if (!witnessed) entry = { verdict: "not_witnessed" };
    else if (!witnessed.statement || !cosignatureOk(witnessPublicKeyPem, witnessed, { ledger_id: ledgerId, seq: row.seq, body_hash: row.body_hash })) {
      entry = { verdict: "cosignature_invalid" };
    } else {
      const a = witnessed.statement.attestation;
      if (a?.status === "attested") {
        entry = {
          verdict: "attested",
          trust: a.trust,
          ak_key_id: a.ak_key_id,
          generation: a.generation,
          measurements: a.measurements,
          catalog_manifest: a.catalog_manifest,
        };
      } else {
        entry = { verdict: "witnessed_not_attested", reason: a?.reason ?? "cosigned without an attestation verdict (a witness from before attestation)" };
      }
    }
    counts[entry.verdict] += 1;
    const last = runs.at(-1);
    if (last && last.to === row.seq - 1 && canonicalJson({ ...last, from: 0, to: 0 }) === canonicalJson({ ...entry, from: 0, to: 0 })) last.to = row.seq;
    else runs.push({ from: row.seq, to: row.seq, ...entry });
  }
  return { cosignatures_checked: Boolean(witnessPublicKeyPem), counts, runs };
}

/** HTTP client for the witness (stack/witness/witnessd.mjs). */
export class WitnessClient {
  #url;
  #timeoutMs;
  #fetch;

  constructor({ url, timeoutMs = 10_000, fetchImpl = globalThis.fetch }) {
    if (!/^https?:\/\/.+/.test(String(url || ""))) throw new Error(`witness url must be http(s), got ${url}`);
    this.#url = String(url).replace(/\/+$/, "");
    this.#timeoutMs = timeoutMs;
    this.#fetch = fetchImpl;
  }

  async #call(method, path, body) {
    const res = await this.#fetch(`${this.#url}${path}`, {
      method,
      headers: body ? { "content-type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    let json = null;
    try {
      json = await res.json();
    } catch {
      json = null;
    }
    return { status: res.status, json };
  }

  /** Last accepted checkpoint, null if none yet. Throws when the witness cannot answer. */
  async latest(ledgerId) {
    const { status, json } = await this.#call("GET", `/v1/ledgers/${encodeURIComponent(ledgerId)}/latest`);
    if (status === 200) return json;
    if (status === 404) return null;
    const err = new Error(`witness latest: ${json?.alarm || json?.error || `http ${status}`}`);
    err.alarm = json?.alarm ?? null;
    throw err;
  }

  /**
   * A 5xx is the witness, or a proxy in front of it, failing to answer, not a
   * verdict on what was sent: it throws, as an unreachable witness does.
   */
  async #post(path, body) {
    const res = await this.#call("POST", path, body);
    if (res.status >= 500) throw new Error(`witness: http ${res.status}${res.json?.error ? ` (${res.json.error})` : ""}`);
    return res;
  }

  /** A fresh nonce for one checkpoint's quote, for a request signed with the ledger key. Throws when the witness gives none. */
  async challenge(ledgerId, signed) {
    const { status, json } = await this.#call("POST", `/v1/ledgers/${encodeURIComponent(ledgerId)}/challenge`, signed);
    if (status === 200 && /^[0-9a-f]{64}$/.test(String(json?.nonce))) return json.nonce;
    const why = status === 404
      ? "http 404: this witness is from before attested checkpoints and gives no nonces; upgrade it"
      : `${json?.alarm || json?.error || `http ${status}`}${json?.alarm && json?.detail ? ` (${json.detail})` : ""}`;
    const err = new Error(`witness challenge: ${why}`);
    err.alarm = json?.alarm ?? null;
    throw err;
  }

  submit(payload) {
    return this.#post("/v1/checkpoints", payload);
  }

  selfReport(ledgerId, report) {
    return this.#post(`/v1/ledgers/${encodeURIComponent(ledgerId)}/self-report`, report);
  }
}

export class LedgerCheckpointer {
  #db;
  #signer;
  #witness;
  #witnessKey;
  #tiles;
  #ledgerId;
  #intervalMs;
  #heartbeatMs;
  #auditRows;
  #log;
  #emit;
  #now;
  #stmts;
  #timer = null;
  #chain = Promise.resolve();
  #revokeTick = null;
  #halted = false;
  #witnessed = null;
  #refused = null;
  #retryAt = 0;
  #unanswered = 0;
  #lastError = null;
  #notSent = null;
  #audit = new Map();
  #auditProblems = [];
  #reported = new Set();
  #unsentReports = [];
  #snapshotDir = null;
  #snapshotEveryS = 900;
  #snapshotAt = -Infinity;
  #snapshotSeq = 0;
  #attestor = null;
  #unattested = "this ledger's writer does not attest";
  #begun = false;

  constructor({
    db,
    signer,
    witness = null,
    witnessPublicKeyPem = null,
    attestor = null,
    unattestedReason = null,
    intervalMs = 60_000,
    heartbeatMs = 300_000,
    auditRowsPerTick = 5_000,
    snapshotDir = null,
    snapshotIntervalMs = 900_000,
    log = () => {},
    emit = () => {},
    now = () => Date.now() / 1000,
  }) {
    if (!db) throw new Error("LedgerCheckpointer requires a sqlite handle");
    if (!signer) throw new Error("LedgerCheckpointer requires a signer");
    migrateCheckpoints(db);
    this.#db = db;
    this.#signer = signer;
    this.#witness = witness;
    this.#witnessKey = witnessPublicKeyPem;
    this.#tiles = new TileStore(db);
    this.#ledgerId = ensureLedgerId(db);
    this.#intervalMs = intervalMs;
    this.#heartbeatMs = heartbeatMs;
    this.#auditRows = auditRowsPerTick;
    this.#snapshotDir = snapshotDir || null;
    this.#snapshotEveryS = snapshotIntervalMs / 1000;
    this.attest({ attestor, reason: unattestedReason });
    this.#log = log;
    this.#emit = emit;
    this.#now = now;
    this.#stmts = {
      last: db.prepare("SELECT seq, body, body_hash, signature FROM ledger_checkpoints ORDER BY seq DESC LIMIT 1"),
      at: db.prepare("SELECT seq, body, body_hash, signature, witnessed_at FROM ledger_checkpoints WHERE seq = ?"),
      all: db.prepare("SELECT seq, body, body_hash FROM ledger_checkpoints ORDER BY seq"),
      insert: db.prepare(
        "INSERT INTO ledger_checkpoints (seq, body, body_hash, signature, created_at) VALUES (?, ?, ?, ?, ?)",
      ),
      pending: db.prepare(
        "SELECT seq, body, body_hash, signature FROM ledger_checkpoints WHERE witnessed_at IS NULL ORDER BY seq LIMIT 50",
      ),
      witnessed: db.prepare("UPDATE ledger_checkpoints SET witnessed_at = ?, witness = ? WHERE seq = ?"),
      keepCosignature: db.prepare("UPDATE ledger_checkpoints SET witness = COALESCE(witness, ?) WHERE seq = ?"),
      witnessedUpTo: db.prepare(
        "UPDATE ledger_checkpoints SET witnessed_at = COALESCE(witnessed_at, ?) WHERE seq <= ?",
      ),
      covering: db.prepare(
        `SELECT seq, body, body_hash, signature, witness FROM ledger_checkpoints
         WHERE witness IS NOT NULL AND witness != 'null' AND json_extract(body, '$.logs.authority.size') >= ?
         ORDER BY seq LIMIT 1`,
      ),
    };
    const seen = db
      .prepare("SELECT seq, body, body_hash FROM ledger_checkpoints WHERE witnessed_at IS NOT NULL ORDER BY seq DESC LIMIT 1")
      .get();
    if (seen) this.#witnessed = { seq: seen.seq, body_hash: seen.body_hash, logs: JSON.parse(seen.body).logs };
  }

  get ledgerId() {
    return this.#ledgerId;
  }

  /** Quote each checkpoint with `attestor`, or (null) send each marked unattested for `reason`. */
  attest({ attestor = null, reason = null } = {}) {
    this.#attestor = attestor;
    if (reason) this.#unattested = String(reason);
  }

  health() {
    const last = this.#stmts.last.get();
    return {
      ledger_id: this.#ledgerId,
      key_id: this.#signer.keyId,
      attested: Boolean(this.#attestor),
      last_seq: last?.seq ?? 0,
      witnessed_seq: this.#witnessed?.seq ?? 0,
      refused: this.#refused,
      audit_problems: this.#auditProblems.slice(0, 20),
      last_error: this.#lastError,
    };
  }

  #lastCheckpoint() {
    const row = this.#stmts.last.get();
    return row ? { ...row, body: JSON.parse(row.body) } : null;
  }

  /**
   * Check the ledger against its own tiles and checkpoints, then against the
   * witness. With enforce, a rollback, fork or rewrite throws (production
   * refuses to start) unless rollbackOverride names a reason, which is recorded;
   * so does a witness that cannot vouch for the ledger (unreachable, or an
   * answer the pinned witness key did not cosign). With begin false the first
   * checkpoint waits for begin(): the broker measures what it runs under first.
   */
  async start({ enforce = false, rollbackOverride = "", begin = true } = {}) {
    const problems = this.#checkLocal();
    const witness = await this.#syncWitness();
    const all = [...problems, ...witness.problems];
    if (enforce && witness.unverified) all.push(witness.unverified);
    if (all.length) {
      this.#emit("axis.ledger.integrity", { ledger_id: this.#ledgerId, problems: all });
      this.#log(`ledger integrity: ${all.join("; ")}`);
      const override = String(rollbackOverride || "").trim();
      if (enforce && !override) {
        throw new Error(`ledger integrity: ${all.join("; ")}`);
      }
      if (override) this.#emit("axis.ledger.rollback_override", { ledger_id: this.#ledgerId, reason: override, problems: all });
    }
    if (begin) await this.begin();
    return { ok: all.length === 0, problems: all };
  }

  /** The start checkpoint, then one per interval. */
  async begin() {
    if (this.#halted || this.#begun) return;
    this.#begun = true;
    this.#auditStep(Math.max(this.#auditRows, 100_000));
    await this.tick("start");
    if (!this.#halted && this.#intervalMs > 0) {
      this.#timer = setInterval(() => {
        this.tick("interval").catch((e) => this.#log(`checkpoint: ${e.message || e}`));
      }, this.#intervalMs);
      this.#timer.unref?.();
    }
  }

  #checkLocal() {
    const problems = [];
    for (const name of LOG_NAMES) {
      const { table, key } = CHECKPOINT_LOGS[name];
      const st = this.#tiles.state(name);
      const rows = this.#db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE ${key} <= ?`).get(st.last_key).n;
      if (rows !== st.size) problems.push(`${name}: ${rows} rows up to ${key} ${st.last_key}, tree has ${st.size} leaves`);
    }
    let prev = null;
    for (const row of this.#stmts.all.iterate()) {
      const body = JSON.parse(row.body);
      if (checkpointHash(body) !== row.body_hash) problems.push(`checkpoint ${row.seq}: body changed`);
      if ((body.prev ?? null) !== (prev?.body_hash ?? null)) problems.push(`checkpoint ${row.seq}: prev does not link`);
      prev = row;
    }
    const last = this.#lastCheckpoint();
    if (last) {
      for (const name of LOG_NAMES) {
        const want = last.body.logs?.[name];
        if (!want) continue;
        const st = this.#tiles.state(name);
        if (st.size < want.size) {
          problems.push(`${name}: tree has ${st.size} leaves, last checkpoint has ${want.size}`);
        } else if (hex(this.#tiles.root(name, want.size)) !== want.root) {
          problems.push(`${name}: tree root at ${want.size} differs from last checkpoint`);
        }
      }
    }
    return problems;
  }

  /**
   * What the witness's latest checkpoint shows against this ledger, and
   * `unverified`: why the witness could not vouch for it (null when it could).
   */
  async #syncWitness() {
    if (!this.#witness) return { problems: [], unverified: null };
    let latest;
    try {
      latest = await this.#witness.latest(this.#ledgerId);
    } catch (e) {
      this.#lastError = e.message || String(e);
      if (e.alarm !== "not_enrolled") {
        this.#emit("axis.ledger.witness_unreachable", { ledger_id: this.#ledgerId, error: this.#lastError });
        this.#log(`witness: ${this.#lastError}`);
        this.#notSent = this.#lastError;
        return { problems: [], unverified: `witness unreachable: ${this.#lastError}` };
      }
      latest = null;
    }
    if (!latest) {
      const acknowledged = this.#witnessed;
      this.#witnessed = null;
      // Nothing held is normal until IT enrolls the ledger, not after it acknowledged a checkpoint.
      const problems = acknowledged
        ? [`the witness holds no checkpoint for this ledger, but acknowledged checkpoint ${acknowledged.seq}`]
        : [];
      return { problems, unverified: null };
    }
    const trusted =
      checkpointHash(latest.body) === latest.body_hash &&
      cosignatureOk(this.#witnessKey, latest.witnessed, { ledger_id: this.#ledgerId, seq: latest.seq, body_hash: latest.body_hash });
    if (!trusted) {
      this.#lastError = "witness answer is not cosigned by the pinned witness key";
      this.#emit("axis.ledger.witness_untrusted", { ledger_id: this.#ledgerId, seq: latest.seq });
      this.#log(`witness: ${this.#lastError}`);
      return { problems: [], unverified: this.#lastError };
    }
    const problems = [];
    const local = this.#stmts.at.get(latest.seq);
    const lastSeq = this.#stmts.last.get()?.seq ?? 0;
    if (!local) {
      problems.push(
        latest.seq > lastSeq
          ? `rollback: witness holds checkpoint ${latest.seq}, this ledger ends at ${lastSeq}`
          : `checkpoint ${latest.seq} the witness holds is missing here`,
      );
    } else if (local.body_hash !== latest.body_hash) {
      problems.push(`fork: checkpoint ${latest.seq} here differs from the one the witness holds`);
    }
    for (const name of LOG_NAMES) {
      const want = latest.body?.logs?.[name];
      if (!want) continue;
      const st = this.#tiles.state(name);
      if (st.size < want.size) {
        problems.push(`${name}: ${st.size} leaves here, witness holds ${want.size}`);
      } else if (hex(this.#tiles.root(name, want.size)) !== want.root) {
        problems.push(`${name}: rows here differ from the history the witness holds`);
      }
    }
    this.#witnessed = { seq: latest.seq, body_hash: latest.body_hash, logs: latest.body.logs };
    if (problems.length === 0) {
      this.#stmts.witnessedUpTo.run(this.#now(), latest.seq);
      // Its answer to this one may have been lost.
      this.#stmts.keepCosignature.run(JSON.stringify(latest.witnessed), latest.seq);
    }
    return { problems, unverified: null };
  }

  /** One checkpoint (if due) and a witness round. Serialized. */
  tick(reason = "interval") {
    const run = this.#chain.then(() => this.#tickInner(reason));
    this.#chain = run.catch(() => {});
    return run;
  }

  /**
   * A revoke was committed: checkpoint now instead of at the next interval,
   * so the witness holds it before anything else happens. Revokes committed
   * before the queued checkpoint starts share it. Resolves with the witness
   * receipt for that checkpoint (witnessFor), or null; when the witness did
   * not acknowledge it, axis.ledger.revoke_unwitnessed, and the checkpoint is
   * sent with the next ones. So too when no checkpoint could be made (the TPM
   * did not sign): `seq` is null, the next tick makes one, and this rejects.
   */
  revoked() {
    if (this.#revokeTick) return this.#revokeTick;
    const run = this.#chain.then(async () => {
      this.#revokeTick = null;
      let body;
      try {
        body = await this.#tickInner("revoke");
      } catch (e) {
        this.#lastError = e.message || String(e);
        if (this.#witness && !this.#halted) {
          this.#emit("axis.ledger.revoke_unwitnessed", {
            ledger_id: this.#ledgerId,
            seq: null,
            authority_size: this.#db.prepare("SELECT COUNT(*) AS n FROM authority_log").get().n,
            error: this.#lastError,
          });
        }
        throw e;
      }
      if (!body) return null;
      const size = body.logs.authority.size;
      const receipt = this.witnessFor(size);
      if (!receipt && this.#witness) {
        this.#emit("axis.ledger.revoke_unwitnessed", {
          ledger_id: this.#ledgerId,
          seq: body.seq,
          authority_size: size,
          error: this.#refused?.alarm ?? this.#lastError ?? null,
        });
      }
      return receipt;
    });
    this.#chain = run.catch(() => {});
    this.#revokeTick = run;
    return run;
  }

  /**
   * The first checkpoint the witness cosigned whose authority log reaches
   * `authoritySeq`: {seq, body, body_hash, signature, witnessed}, or null.
   * `witnessed` is the witness's {statement, signature}: that record was in
   * its hands no later than `statement.witnessed_at` (cosignatureOk checks it).
   */
  witnessFor(authoritySeq) {
    const row = this.#stmts.covering.get(Number(authoritySeq));
    if (!row) return null;
    return {
      seq: row.seq,
      body: JSON.parse(row.body),
      body_hash: row.body_hash,
      signature: row.signature,
      witnessed: JSON.parse(row.witness),
    };
  }

  async #tickInner(reason) {
    if (this.#halted) return null;
    const logs = this.#db.transaction(() => this.#syncTiles()).immediate();
    // A revoke checkpoint runs on the ledger writer's thread before the witness
    // sees it; the re-read is left to the timed ticks, which cover every row.
    if (reason !== "revoke") this.#auditStep(this.#auditRows);
    const last = this.#lastCheckpoint();
    const timed = reason === "interval";
    if (!timed || this.#now() >= this.#retryAt) await this.#sendUnsentReports();
    let why = reason;
    if (last && sameLogs(last.body.logs, logs) && timed) {
      if (this.#now() - last.body.time < this.#heartbeatMs / 1000) {
        await this.#submitPending({ force: false });
        return null;
      }
      why = "heartbeat";
    }
    const measured = await this.#madeUnder();
    if (this.#halted) return null;
    const body = {
      v: CHECKPOINT_VERSION,
      kind: CHECKPOINT_KIND,
      ledger_id: this.#ledgerId,
      seq: (last?.seq ?? 0) + 1,
      time: this.#now(),
      reason: why,
      prev: last?.body_hash ?? null,
      logs,
      ...(measured ? { measured } : {}),
      key_id: this.#signer.keyId,
      alg: this.#signer.alg,
    };
    const bytes = checkpointBytes(body);
    const signature = await this.#signer.sign(bytes);
    if (this.#halted) return null;
    this.#stmts.insert.run(body.seq, bytes.toString("utf8"), createHash("sha256").update(bytes).digest("hex"), signature, this.#now());
    await this.#submitPending({ force: !timed });
    const closing = reason === "stop" || reason === "suspend";
    if (this.#snapshotDir && (closing || this.#now() - this.#snapshotAt >= this.#snapshotEveryS)) {
      await this.#writeSnapshot(body.seq);
    }
    return body;
  }

  /** A consistent copy for readers: one file, rollback journal, group-readable. */
  async #writeSnapshot(seq) {
    if (seq === this.#snapshotSeq || this.#halted) return;
    const tmp = join(this.#snapshotDir, `.audit.db.${process.pid}.tmp`);
    try {
      rmSync(tmp, { force: true });
      await this.#db.backup(tmp);
      const copy = new Database(tmp);
      try {
        copy.prepare("INSERT OR REPLACE INTO ledger_meta (key, value) VALUES ('snapshot_at', ?)").run(String(this.#now()));
        copy.pragma("journal_mode = DELETE");
      } finally {
        copy.close();
      }
      chmodSync(tmp, 0o640);
      renameSync(tmp, join(this.#snapshotDir, "audit.db"));
      this.#snapshotSeq = seq;
      this.#snapshotAt = this.#now();
    } catch (e) {
      rmSync(tmp, { force: true });
      this.#lastError = `snapshot: ${e.message || e}`;
      this.#log(this.#lastError);
    }
  }

  #syncTiles() {
    const logs = {};
    for (const name of LOG_NAMES) {
      let st = this.#tiles.state(name);
      for (const rows of rowsAfter(this.#db, name, st.last_key)) {
        st = this.#tiles.append(name, rows.map((row) => ({ key: row.k, leaf: row.leaf })));
      }
      logs[name] = { size: st.size, root: hex(st.size ? this.#tiles.root(name, st.size) : EMPTY_ROOT) };
    }
    logs.authority.head = authorityHeadAt(this.#db, logs.authority.size) ?? GENESIS_PREV;
    return logs;
  }

  /** Re-read up to `budget` rows per log against the tiles, wrapping at the end. */
  #auditStep(budget) {
    if (this.#halted) return;
    for (const name of LOG_NAMES) {
      const { table, key, leaf } = CHECKPOINT_LOGS[name];
      const st = this.#tiles.state(name);
      if (st.size === 0) continue;
      const cur = this.#audit.get(name) ?? { idx: 0, key: 0 };
      const rows = this.#db
        .prepare(`SELECT ${key} AS k, ${leaf} AS leaf FROM ${table} WHERE ${key} > ? AND ${key} <= ? ORDER BY ${key} LIMIT ?`)
        .all(cur.key, st.last_key, budget);
      for (const row of rows) {
        if (cur.idx >= st.size) {
          this.#auditProblem(name, cur.idx, row.k, "more rows than tree leaves");
          break;
        }
        if (!leafHash(row.leaf).equals(this.#tiles.tile(name, 0, cur.idx))) {
          this.#auditProblem(name, cur.idx, row.k, "row differs from the leaf that was checkpointed");
        }
        let level = 0;
        let idx = cur.idx;
        while (idx % 2 === 1) {
          const want = nodeHash(this.#tiles.tile(name, level, idx - 1), this.#tiles.tile(name, level, idx));
          if (!want.equals(this.#tiles.tile(name, level + 1, Math.floor(idx / 2)))) {
            this.#auditProblem(name, cur.idx, row.k, `tile at level ${level + 1} does not match its children`);
          }
          level += 1;
          idx = Math.floor(idx / 2);
        }
        cur.idx += 1;
        cur.key = row.k;
      }
      if (rows.length < budget) {
        if (cur.idx < st.size) this.#auditProblem(name, cur.idx, cur.key, "fewer rows than tree leaves");
        this.#audit.set(name, { idx: 0, key: 0 });
      } else {
        this.#audit.set(name, cur);
      }
    }
  }

  #auditProblem(log, idx, key, problem) {
    const id = `${log}:${idx}:${problem}`;
    if (this.#reported.has(id)) return;
    this.#reported.add(id);
    const detail = { ledger_id: this.#ledgerId, log, leaf: idx, row_key: key, problem };
    this.#auditProblems.push(detail);
    this.#emit("axis.ledger.audit_failed", detail);
    this.#log(`ledger audit: ${log} leaf ${idx} (row ${key}): ${problem}`);
    this.#selfReport(detail);
  }

  async #selfReport(detail) {
    if (!this.#witness) return;
    const report = { kind: "gas.ledger.self_report", ledger_id: this.#ledgerId, time: this.#now(), key_id: this.#signer.keyId, detail };
    let signed;
    try {
      signed = { report, signature: await this.#signer.sign(checkpointBytes(report)) };
    } catch (e) {
      this.#lastError = e.message || String(e);
      return;
    }
    try {
      await this.#witness.selfReport(this.#ledgerId, signed);
    } catch (e) {
      this.#lastError = e.message || String(e);
      if (this.#unsentReports.length < MAX_UNSENT_REPORTS) this.#unsentReports.push(signed);
    }
  }

  /** The witness did not answer: timed ticks leave it alone for a while, longer each time. */
  #backOff(e) {
    this.#lastError = e.message || String(e);
    this.#retryAt = this.#now() + Math.min(RETRY_FIRST_S * 2 ** this.#unanswered, RETRY_MAX_S);
    this.#unanswered += 1;
  }

  /** Self-reports the witness could not be reached for, oldest first; stops at the first failure. */
  async #sendUnsentReports() {
    while (this.#unsentReports.length && this.#witness && !this.#halted) {
      try {
        await this.#witness.selfReport(this.#ledgerId, this.#unsentReports[0]);
      } catch (e) {
        this.#backOff(e);
        return;
      }
      this.#unsentReports.shift();
    }
  }

  /** What this checkpoint is made under. One is made even when the TPM does not answer; the witness then does not call it attested. */
  async #madeUnder() {
    if (!this.#attestor) return null;
    try {
      return await this.#attestor.state();
    } catch (e) {
      this.#lastError = e.message || String(e);
      this.#reportNotSent(e);
      return null;
    }
  }

  /** A nonce for one quote; the request is signed, as the witness gives one to this desk only. */
  async #challenge() {
    const request = { kind: "gas.ledger.challenge", ledger_id: this.#ledgerId, key_id: this.#signer.keyId, id: randomUUID(), time: this.#now() };
    return this.#witness.challenge(this.#ledgerId, { request, signature: await this.#signer.sign(checkpointBytes(request)) });
  }

  /** Why checkpoints wait unsent, in the log and the ledger once per reason until one is taken. */
  #reportNotSent(e) {
    const error = e.message || String(e);
    if (this.#notSent === error) return;
    this.#notSent = error;
    this.#emit("axis.ledger.witness_unreachable", { ledger_id: this.#ledgerId, error });
    this.#log(`checkpoints wait unwitnessed: ${error}`);
  }

  /**
   * Send every unacknowledged checkpoint in order. One at or below what the
   * witness holds is either a replay it confirms or a fork it alarms on.
   * Timed ticks honour the retry backoff; every other tick, a revoke's
   * included, does not. A resend is the same bytes, which the witness confirms
   * if it already has them. A 4xx is its verdict: only RETRYABLE ones are sent again.
   */
  async #submitPending({ force = false } = {}) {
    if (!this.#witness || this.#refused || this.#halted) return;
    if (!force && this.#now() < this.#retryAt) return;
    for (const row of this.#stmts.pending.all()) {
      const body = JSON.parse(row.body);
      const from = this.#witnessed;
      const proofs = { from_seq: from?.seq ?? 0, logs: {} };
      for (const name of LOG_NAMES) {
        const m = from?.logs?.[name]?.size ?? 0;
        const n = body.logs[name].size;
        proofs.logs[name] = m <= n ? this.#tiles.proof(name, m, n).map(hex) : [];
      }
      let res;
      try {
        const attestation = this.#attestor
          ? await this.#attestor.quote(await this.#challenge(), row.body_hash)
          : { status: "unattested", reason: this.#unattested };
        res = await this.#witness.submit({ checkpoint: body, signature: row.signature, proofs, attestation });
      } catch (e) {
        this.#reportNotSent(e);
        // A challenge refused until IT acts waits as a refused checkpoint does.
        if (RETRYABLE.has(e.alarm)) {
          this.#lastError = e.message || String(e);
          this.#retryAt = this.#now() + 60;
        } else {
          this.#backOff(e);
        }
        return;
      }
      this.#unanswered = 0;
      this.#notSent = null;
      if (this.#halted) return;
      if (res.status === 200 && res.json?.ok) {
        if (!cosignatureOk(this.#witnessKey, res.json.witnessed, { ledger_id: this.#ledgerId, seq: body.seq, body_hash: row.body_hash })) {
          this.#lastError = "witness acknowledgement is not cosigned by the pinned witness key";
          this.#retryAt = this.#now() + 60;
          this.#emit("axis.ledger.witness_untrusted", { ledger_id: this.#ledgerId, seq: body.seq });
          return;
        }
        this.#stmts.witnessed.run(this.#now(), JSON.stringify(res.json.witnessed ?? null), body.seq);
        if (body.seq > (this.#witnessed?.seq ?? 0)) {
          this.#witnessed = { seq: body.seq, body_hash: row.body_hash, logs: body.logs };
        }
        this.#lastError = null;
        continue;
      }
      if (res.json?.error === "stale_base" && res.json?.latest) {
        const local = this.#stmts.at.get(res.json.latest.seq);
        if (local && local.body_hash === res.json.latest.body_hash) {
          this.#witnessed = { seq: res.json.latest.seq, body_hash: local.body_hash, logs: JSON.parse(local.body).logs };
          return;
        }
      }
      const alarm = res.json?.alarm || res.json?.error || `http_${res.status}`;
      if (RETRYABLE.has(alarm) || RETRY_WITH_NEW_NONCE.has(alarm)) {
        if (this.#lastError !== alarm) this.#log(`witness: ${alarm} (${RETRYABLE.has(alarm) ? "waiting for IT enrollment" : "retrying with a new nonce"})`);
        this.#lastError = alarm;
        this.#retryAt = this.#now() + 60;
        return;
      }
      this.#refused = { seq: body.seq, alarm, detail: res.json?.detail ?? null };
      this.#emit("axis.ledger.witness_refused", { ledger_id: this.#ledgerId, ...this.#refused });
      this.#log(`witness refused checkpoint ${body.seq}: ${alarm}${res.json?.detail ? ` (${res.json.detail})` : ""}`);
      return;
    }
  }

  /** Final checkpoint (reason stop or suspend), then stop the timer. */
  async stop(reason = "stop") {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
    if (this.#halted) return null;
    try {
      return await this.tick(reason);
    } catch (e) {
      this.#log(`checkpoint ${reason}: ${e.message || e}`);
      return null;
    }
  }

  /** Stop without a final checkpoint (the database is closing). */
  halt() {
    if (this.#timer) clearInterval(this.#timer);
    this.#timer = null;
    this.#halted = true;
  }
}

/**
 * Gateway wiring from env. Off unless LEDGER_SIGNER is set (production
 * requires it, see gas_profile.js). Returns { checkpointer, ready }.
 */
export function ledgerCheckpointsFromEnv({ sink, env = process.env, log = () => {}, emit = () => {}, enforce = false, begin = true }) {
  if (String(env.LEDGER_CHECKPOINTS || "").trim() === "off") return { checkpointer: null, ready: Promise.resolve(null) };
  const signer = signerFromEnv(env);
  if (!signer) return { checkpointer: null, ready: Promise.resolve(null) };
  const url = String(env.LEDGER_WITNESS_URL || "").trim();
  const pinned = String(env.LEDGER_WITNESS_PUBKEY_FILE || "").trim();
  const checkpointer = sink.createCheckpointer({
    signer,
    witness: url ? new WitnessClient({ url }) : null,
    witnessPublicKeyPem: pinned ? readFileSync(pinned, "utf8") : null,
    intervalMs: Number(env.LEDGER_CHECKPOINT_INTERVAL_MS || 60_000),
    heartbeatMs: Number(env.LEDGER_HEARTBEAT_MS || 300_000),
    auditRowsPerTick: Number(env.LEDGER_AUDIT_ROWS_PER_TICK || 5_000),
    snapshotDir: String(env.LEDGER_SNAPSHOT_DIR || "").trim() || null,
    snapshotIntervalMs: Number(env.LEDGER_SNAPSHOT_INTERVAL_MS || 900_000),
    log,
    emit,
  });
  const ready = checkpointer.start({ enforce, rollbackOverride: env.LEDGER_ROLLBACK_OVERRIDE || "", begin });
  return { checkpointer, ready };
}

/**
 * What the ledger's writer (the broker, or a gateway on its own ledger) runs
 * before it serves: refuse a ledger that moved to another writer, check STATE
 * against the authority log (production refuses on a mismatch; otherwise each
 * mismatching row refuses on its own), then start checkpoints. Returns
 * ledgerCheckpointsFromEnv's { checkpointer, ready }. With begin false the
 * caller sends the first checkpoint (checkpointer.begin()) once it measured.
 */
export function startLedgerChecks({ sink, env = process.env, log = () => {}, emit = () => {}, production = false, begin = true }) {
  if (sink.moved?.()) throw new Error(sink.health().lastError);
  const integrity = sink.integrity?.() ?? { ok: true };
  if (!integrity.ok) {
    const what = integrity.broken || integrity.mismatches.map((m) => `${m.lease_id || m.command_id} ${m.field}`).join(", ");
    if (production) throw new Error(`ledger integrity: ${what}`);
    log(`integrity: ${what}`);
  }
  return ledgerCheckpointsFromEnv({ sink, env, log, emit, enforce: production, begin });
}

export { verifySignature };
