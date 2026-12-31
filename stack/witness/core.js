// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the witness decides. A desk submits a signed checkpoint (each log's
// Merkle size and root) and a consistency proof from the last checkpoint this
// witness accepted for that ledger. The witness accepts only if:
//
//   - IT enrolled the ledger, and the signing key is active for it
//   - the signature verifies with that key
//   - a checkpoint number it already holds has the same body (else fork)
//   - no log shrank (else rollback)
//   - every log's proof shows the old tree is a prefix of the new one
//     (else inconsistent: witnessed history was rewritten)
//
// It then stores the checkpoint, cosigns it, and answers. Every refusal is an
// alarm. A ledger that goes quiet without a stop or suspend checkpoint is an
// alarm too (checkSilence). The witness never receives rows, only hashes.

import { createPublicKey, randomUUID, sign } from "node:crypto";

import { canonicalJson } from "../shared/canonical_json.js";
import { CHECKPOINT_KIND, LOG_NAMES, RECOVERY_KIND, checkpointBytes, checkpointHash } from "../shared/ledger_checkpoint.js";
import { CHECKPOINT_ALG, keyIdOf, verifySignature } from "../shared/ledger_signer.js";
import { EMPTY_ROOT, verifyConsistency } from "../shared/merkle.js";

const HEX64 = /^[0-9a-f]{64}$/;
const QUIET_REASONS = new Set(["stop", "suspend"]);
const MAX_PROOF = 64;
/** A recovery is for a start about to happen, not a standing pass. */
const MAX_RECOVERY_S = 86_400;

const isNat = (n) => Number.isInteger(n) && n >= 0;

function refuse(status, alarm, detail, extra = {}) {
  return { status, json: { ok: false, alarm, detail }, alarm: { alarm, detail, ...extra } };
}

/** Shape check; returns a problem string or null. */
export function checkpointProblem(body) {
  if (!body || typeof body !== "object") return "checkpoint is not an object";
  if (body.v !== 1 || body.kind !== CHECKPOINT_KIND) return "unknown checkpoint version or kind";
  if (typeof body.ledger_id !== "string" || !body.ledger_id) return "ledger_id missing";
  if (!Number.isInteger(body.seq) || body.seq < 1) return "seq must be a positive integer";
  if (typeof body.time !== "number") return "time missing";
  if (typeof body.reason !== "string") return "reason missing";
  if (body.prev !== null && !HEX64.test(String(body.prev))) return "prev must be null or a sha256";
  if (!HEX64.test(String(body.key_id))) return "key_id missing";
  if (body.alg !== CHECKPOINT_ALG) return `alg must be ${CHECKPOINT_ALG}`;
  for (const name of LOG_NAMES) {
    const l = body.logs?.[name];
    if (!l || !isNat(l.size) || !HEX64.test(String(l.root))) return `logs.${name} must have size and root`;
  }
  return null;
}

export function enrolledKey(store, ledgerId, keyId) {
  const ledger = store.enrolled().ledgers[ledgerId];
  if (!ledger) return { ledger: null, key: null };
  return { ledger, key: (ledger.keys || []).find((k) => k.key_id === keyId) ?? null };
}

function cosign(store, { ledger_id, seq, body_hash, witnessed_at }) {
  const wk = store.witnessKey();
  const statement = { kind: "gas.ledger.cosignature", ledger_id, seq, body_hash, witnessed_at, witness_key_id: wk.keyId };
  const signature = sign(null, Buffer.from(canonicalJson(statement), "utf8"), wk.privateKey).toString("base64");
  return { statement, signature };
}

function decode(proof) {
  if (!Array.isArray(proof) || proof.length > MAX_PROOF || !proof.every((h) => HEX64.test(String(h)))) return null;
  return proof.map((h) => Buffer.from(h, "hex"));
}

/**
 * One submission. Returns { status, json, alarm? }; the caller records the
 * alarm (with ledger and seq) and answers with json.
 */
export function acceptCheckpoint(store, payload, { now = Date.now() / 1000 } = {}) {
  const body = payload?.checkpoint;
  const problem = checkpointProblem(body);
  if (problem) return refuse(400, "malformed", problem);
  const ledgerId = body.ledger_id;
  const at = { ledger_id: ledgerId, seq: body.seq, key_id: body.key_id };

  const { ledger, key } = enrolledKey(store, ledgerId, body.key_id);
  if (!ledger) return refuse(403, "not_enrolled", "IT has not enrolled this ledger", at);
  if (!key) return refuse(403, "unknown_key", "this key is not enrolled for this ledger", at);
  if (key.status !== "active") return refuse(403, "revoked_key", key.reason || "key revoked", at);

  const bytes = checkpointBytes(body);
  if (!verifySignature(key.public_key_pem, bytes, payload.signature)) {
    return refuse(403, "bad_signature", "signature does not verify with the enrolled key", at);
  }
  const body_hash = checkpointHash(body);
  const last = store.latest(ledgerId);

  if (last && body.seq <= last.seq) {
    const held = store.at(ledgerId, body.seq);
    if (held && held.body_hash === body_hash) {
      return { status: 200, json: { ok: true, replay: true, witnessed: held.witnessed } };
    }
    return refuse(409, "fork", `checkpoint ${body.seq} differs from the one already witnessed`, {
      ...at,
      witnessed_seq: last.seq,
    });
  }

  if (last) {
    const fromSeq = payload?.proofs?.from_seq;
    if (fromSeq !== last.seq) {
      return {
        status: 409,
        json: { ok: false, error: "stale_base", latest: { seq: last.seq, body_hash: last.body_hash } },
      };
    }
    if (body.seq === last.seq + 1 && body.prev !== last.body_hash) {
      return refuse(409, "prev_mismatch", `checkpoint ${body.seq} does not follow ${last.seq}`, { ...at, witnessed_seq: last.seq });
    }
    for (const name of LOG_NAMES) {
      const old = last.body.logs[name];
      const cur = body.logs[name];
      if (cur.size < old.size) {
        return refuse(409, "rollback", `${name} shrank from ${old.size} to ${cur.size}`, { ...at, witnessed_seq: last.seq });
      }
    }
    for (const name of LOG_NAMES) {
      const old = last.body.logs[name];
      const cur = body.logs[name];
      const proof = decode(payload?.proofs?.logs?.[name]);
      if (!proof) return refuse(400, "malformed", `proofs.logs.${name} must be a list of sha256`, at);
      const ok = verifyConsistency(
        old.size,
        old.size === 0 ? EMPTY_ROOT : Buffer.from(old.root, "hex"),
        cur.size,
        Buffer.from(cur.root, "hex"),
        proof,
      );
      if (!ok) {
        return refuse(409, "inconsistent", `${name}: the first ${old.size} rows are not the ones witnessed`, {
          ...at,
          witnessed_seq: last.seq,
        });
      }
    }
  }

  const witnessed = cosign(store, { ledger_id: ledgerId, seq: body.seq, body_hash, witnessed_at: now });
  store.append(ledgerId, {
    seq: body.seq,
    body_hash,
    body,
    signature: payload.signature,
    key_id: body.key_id,
    received_at: now,
    witnessed,
  });
  return { status: 200, json: { ok: true, witnessed } };
}

/** A desk reporting its own audit failure, signed with its enrolled key. */
export function acceptSelfReport(store, ledgerId, payload) {
  const report = payload?.report;
  if (!report || report.ledger_id !== ledgerId || report.kind !== "gas.ledger.self_report") {
    return refuse(400, "malformed", "self-report must name this ledger");
  }
  const { key } = enrolledKey(store, ledgerId, report.key_id);
  if (!key || key.status !== "active") return refuse(403, "unknown_key", "self-report key is not active for this ledger");
  if (!verifySignature(key.public_key_pem, checkpointBytes(report), payload.signature)) {
    return refuse(403, "bad_signature", "self-report signature does not verify");
  }
  return {
    status: 200,
    json: { ok: true },
    alarm: { alarm: "self_reported", detail: report.detail ?? null, ledger_id: ledgerId, key_id: report.key_id },
  };
}

/**
 * Alarms for enrolled ledgers whose last checkpoint is older than maxSilenceS
 * and was not a stop or suspend. `seen` dedupes to one alarm per silence.
 */
export function checkSilence(store, { now = Date.now() / 1000, maxSilenceS = 900, seen = new Set() } = {}) {
  const out = [];
  for (const [ledgerId, ledger] of Object.entries(store.enrolled().ledgers)) {
    if (!(ledger.keys || []).some((k) => k.status === "active")) continue;
    const last = store.latest(ledgerId);
    const since = last ? last.received_at : ledger.enrolled_at;
    if (last && QUIET_REASONS.has(last.body.reason)) continue;
    if (now - since <= maxSilenceS) continue;
    const key = `${ledgerId}:${last?.seq ?? 0}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      alarm: "silence",
      ledger_id: ledgerId,
      seq: last?.seq ?? 0,
      detail: last
        ? `no checkpoint for ${Math.round(now - since)} s after ${last.body.reason} checkpoint ${last.seq}`
        : `enrolled ${Math.round(now - since)} s ago, no checkpoint yet`,
    });
  }
  return out;
}

/** IT enrolls (or adds a key to) a ledger. */
export function enroll(store, { ledgerId, publicKeyPem, desk = "", owner = "", by, now = Date.now() / 1000 }) {
  if (!by) throw new Error("enroll needs --by <who is enrolling>");
  const pub = createPublicKey(publicKeyPem);
  if (pub.asymmetricKeyType !== "ec" || pub.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error("ledger keys must be ECC P-256");
  }
  const key_id = keyIdOf(pub);
  const doc = store.enrolled();
  store.ledgerPath(ledgerId);
  const ledger = (doc.ledgers[ledgerId] ||= { desk, owner, enrolled_by: by, enrolled_at: now, keys: [] });
  if (ledger.keys.some((k) => k.key_id === key_id)) throw new Error(`key ${key_id} is already enrolled for ${ledgerId}`);
  ledger.keys.push({
    key_id,
    public_key_pem: pub.export({ type: "spki", format: "pem" }),
    alg: CHECKPOINT_ALG,
    status: "active",
    added_at: now,
    added_by: by,
  });
  store.saveEnrolled(doc);
  return { ledger_id: ledgerId, key_id };
}

/**
 * IT's recovery of a ledger whose desk now holds it up to checkpoint `seq`
 * (`bodyHash`; 0 and null when it holds none): restored from a backup, or
 * starting while it cannot reach this witness. The ledger's history here goes
 * back to the last checkpoint held at or before `seq`, so its next checkpoints
 * are accepted, not refused as a fork; the ones set aside stay in its file.
 * A different checkpoint `seq` held here is a fork, not a restore: refused.
 * Returns a statement signed with the witness key that lets that ledger start
 * despite what its start finds (LEDGER_RECOVERY_FILE) until `validForS` passes.
 */
export function recover(store, { ledgerId, seq, bodyHash = null, by, reason, validForS = 3600, now = Date.now() / 1000 }) {
  if (!by || !reason) throw new Error("recover needs --by and --reason");
  if (!store.enrolled().ledgers[ledgerId]) throw new Error(`ledger ${ledgerId} is not enrolled`);
  if (!isNat(seq)) throw new Error("--seq must be a whole number");
  if (seq === 0 ? bodyHash != null : !HEX64.test(String(bodyHash))) {
    throw new Error(seq === 0 ? "checkpoint 0 has no --body-hash" : "--body-hash must be the checkpoint's sha256");
  }
  if (!(Number.isInteger(validForS) && validForS > 0 && validForS <= MAX_RECOVERY_S)) {
    throw new Error(`--valid-for must be 1 to ${MAX_RECOVERY_S} seconds`);
  }
  const held = seq > 0 ? store.at(ledgerId, seq) : null;
  if (held && held.body_hash !== bodyHash) {
    throw new Error(`checkpoint ${seq} held here differs: a fork, not a restore; collect the desk's ledger`);
  }
  const wk = store.witnessKey();
  const last = store.latest(ledgerId);
  let to = Math.min(seq, last?.seq ?? 0);
  while (to > 0 && !store.at(ledgerId, to)) to -= 1;
  const recovery_id = randomUUID();
  const rewound = last && to < last.seq ? { from: last.seq, to } : null;
  if (rewound) store.rewind(ledgerId, { rewind_to: to, recovery_id, by, reason, at: now, set_aside: [to + 1, last.seq] });
  const statement = {
    kind: RECOVERY_KIND,
    recovery_id,
    ledger_id: ledgerId,
    seq,
    body_hash: bodyHash,
    by,
    reason,
    issued_at: now,
    expires_at: now + validForS,
    witness_key_id: wk.keyId,
  };
  const signature = sign(null, Buffer.from(canonicalJson(statement), "utf8"), wk.privateKey).toString("base64");
  store.alarm({
    alarm: "recovery",
    ledger_id: ledgerId,
    seq,
    recovery_id,
    by,
    detail: reason,
    ...(rewound ? { rewound_from: rewound.from, rewound_to: rewound.to } : {}),
  });
  return { statement, signature, rewound };
}

export function revokeKey(store, { ledgerId, keyId, by, reason, now = Date.now() / 1000 }) {
  if (!by || !reason) throw new Error("revoke-key needs --by and --reason");
  const doc = store.enrolled();
  const key = doc.ledgers[ledgerId]?.keys?.find((k) => k.key_id === keyId);
  if (!key) throw new Error(`no key ${keyId} for ledger ${ledgerId}`);
  Object.assign(key, { status: "revoked", revoked_at: now, revoked_by: by, reason });
  store.saveEnrolled(doc);
  return key;
}
