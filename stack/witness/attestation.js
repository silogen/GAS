// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the witness requires of a checkpoint's TPM attestation.
//
// Once IT pins an attestation key (AK) for a ledger, the witness cosigns a
// checkpoint only with a quote that:
//
//   - names the pinned AK and verifies under it        (else ak_unpinned, quote_signature)
//   - carries a nonce this witness issued, once        (else nonce_unknown, nonce_expired, nonce_reused)
//   - binds that nonce and this checkpoint's body hash (else quote_binding)
//   - is over the pinned PCR, whose value the event
//     log the desk sent replays to                     (else pcr_mismatch)
//   - and every measurement in that log is pinned:
//     code, AXIS policy and lease limits by digest,
//     the catalog by the catalog key's signature       (else measurement_unpinned, catalog_unsigned,
//                                                             measurement_incomplete)
//
// Each checkpoint names what it was made under. It is cosigned as attested
// only when the quoted log passes through that state: one made before the
// desk's last reboot, or that does not say, is cosigned as unattested with
// the reason, and is an alarm (made_unattested), as a later start under
// pinned settings cannot vouch for it.
//
// A nonce is given only to a request the desk signed with its ledger key, so
// no one else can use up the few kept open.
//
// Without a pinned AK it cosigns the checkpoint as unattested and says so in
// the cosignature. The AK is pinned in two steps: enroll-ak makes a
// credential only the TPM that holds both the AK and the given endorsement
// key (EK) can open, and confirm-ak checks what the desk recovered. With an EK
// certificate that chains to a CA IT pinned, the trust is ek-certified; with
// no certificate, or an AK created outside the endorsement hierarchy, it is
// owner-pinned: IT's word that the key it was given is this desk's TPM.

import { X509Certificate, createHash, randomBytes, timingSafeEqual } from "node:crypto";

import { parseAnchors, verifyAuthority } from "../shared/authority_manifest.js";
import {
  COMPONENTS,
  TPM_ALG,
  akKeyId,
  akProblem,
  ekCertificateProblem,
  makeCredential,
  parsePublic,
  parseQuote,
  parseTpmSignature,
  qualifyingData,
  replayPcr,
  verifyTpmSignature,
} from "../shared/tpm_attest.js";

export const NONCE_TTL_S = 120;
export const DEFAULT_PCR = 15;
export const CHALLENGE_KIND = "gas.ledger.challenge";
/** How far a desk's clock may be from the witness's when it asks for a nonce. */
export const CHALLENGE_SKEW_S = 300;
const MAX_OPEN = 16;
const MAX_USED = 4096;
const MAX_EVENTS = 1024;
const CREDENTIAL_TTL_S = 86_400;
const HEX64 = /^[0-9a-f]{64}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

const sha256hex = (b) => createHash("sha256").update(b).digest("hex");

/** Nonces the witness issued, per ledger: each is good once, for NONCE_TTL_S. */
export class Challenges {
  #open = new Map();
  #used = new Map();
  #asked = new Map();

  /** False when this signed request was already answered: a captured one gets no second nonce. */
  first(ledgerId, id, now = Date.now() / 1000) {
    for (const [k, until] of this.#asked) if (until < now) this.#asked.delete(k);
    const key = `${ledgerId}:${id}`;
    if (this.#asked.has(key)) return false;
    this.#asked.set(key, now + 2 * CHALLENGE_SKEW_S);
    return true;
  }

  issue(ledgerId, now = Date.now() / 1000) {
    const open = this.#open.get(ledgerId) ?? new Map();
    for (const [n, exp] of open) if (exp < now) open.delete(n);
    while (open.size >= MAX_OPEN) open.delete(open.keys().next().value);
    const nonce = randomBytes(32).toString("hex");
    open.set(nonce, now + NONCE_TTL_S);
    this.#open.set(ledgerId, open);
    return { nonce, expires_at: now + NONCE_TTL_S };
  }

  /** ok | unknown | expired | reused. Any answer but unknown spends the nonce. */
  take(ledgerId, nonce, now = Date.now() / 1000) {
    if (this.#used.get(nonce) === ledgerId) return "reused";
    const open = this.#open.get(ledgerId);
    const exp = open?.get(nonce);
    if (exp === undefined) return "unknown";
    open.delete(nonce);
    this.#used.set(nonce, ledgerId);
    while (this.#used.size > MAX_USED) this.#used.delete(this.#used.keys().next().value);
    return exp < now ? "expired" : "ok";
  }
}

const refuse = (status, alarm, detail) => ({ ok: false, status, alarm, detail });
const b64 = (v, what) => {
  if (typeof v !== "string" || !v || v.length % 4 !== 0 || !BASE64.test(v)) throw new Error(`${what} is not base64`);
  return Buffer.from(v, "base64");
};

/** The event log's shape; throws on the first problem. */
function readEvents(events) {
  if (!Array.isArray(events) || events.length === 0 || events.length > MAX_EVENTS) {
    throw new Error(`events must list 1 to ${MAX_EVENTS} measurements`);
  }
  return events.map((e, i) => {
    if (!e || typeof e !== "object") throw new Error(`events[${i}] is not an object`);
    if (!Number.isSafeInteger(e.gen) || e.gen < 1) throw new Error(`events[${i}].gen must be a positive whole number`);
    if (!COMPONENTS.includes(e.component)) throw new Error(`events[${i}].component ${e.component} is not one of ${COMPONENTS.join(", ")}`);
    if (typeof e.digest !== "string" || !DIGEST.test(e.digest)) throw new Error(`events[${i}].digest must be sha256:<64 hex>`);
    return e;
  });
}

/** The manifest version and digest that signed `digest` as the catalog, or a refusal. */
function catalogSigned(event, anchors) {
  if (!anchors) return { problem: "IT pinned no catalog anchors for this ledger" };
  try {
    const m = verifyAuthority({
      manifestBytes: b64(event.evidence?.manifest, "the catalog's manifest"),
      signatureBytes: b64(event.evidence?.signature, "the manifest's signature"),
      anchors,
    });
    if (m.files.get("catalog") !== event.digest) return { problem: `manifest v${m.version} names catalog ${m.files.get("catalog")}, not ${event.digest}` };
    return { version: m.version, digest: m.digest, key_id: m.key_id };
  } catch (e) {
    return { problem: e.message || String(e) };
  }
}

/**
 * The witness's decision on one checkpoint's attestation: { ok: true,
 * statement, evidence } or { ok: false, status, alarm, detail }. `statement`
 * goes into the cosignature.
 */
export function judgeAttestation(ledger, { ledgerId, bodyHash, measured = null, attestation, challenges, now = Date.now() / 1000 }) {
  const cfg = ledger?.attestation ?? null;
  const ak = cfg?.ak ?? null;
  const att = attestation && typeof attestation === "object" ? attestation : null;
  if (!att || att.status !== "quoted") {
    const reason = String(att?.reason || "the desk sent no attestation").slice(0, 200);
    if (ak) return refuse(403, "unattested", `IT pinned attestation key ${ak.key_id.slice(0, 16)}… for this ledger; this checkpoint came unattested (${reason})`);
    return { ok: true, statement: { status: "unattested", reason }, evidence: null };
  }
  if (!ak) return refuse(403, "ak_unpinned", "the checkpoint is quoted, but IT pinned no attestation key for this ledger");
  if (att.ak_key_id !== ak.key_id) {
    return refuse(403, "ak_unpinned", `quoted by key ${String(att.ak_key_id).slice(0, 16)}…, the pinned key is ${ak.key_id.slice(0, 16)}…`);
  }

  let quoteBytes;
  let quote;
  let sig;
  let events;
  try {
    if (!HEX64.test(String(att.nonce))) throw new Error("nonce must be 64 hex digits");
    quoteBytes = b64(att.quote, "quote");
    quote = parseQuote(quoteBytes);
    sig = parseTpmSignature(b64(att.signature, "signature"));
    events = readEvents(att.events);
  } catch (e) {
    return refuse(400, "malformed", `attestation: ${e.message || e}`);
  }
  const akPub = parsePublic(Buffer.from(ak.public, "base64"));
  if (!verifyTpmSignature(akPub.key, quoteBytes, sig)) return refuse(403, "quote_signature", "the quote does not verify with the pinned attestation key");

  const spent = challenges.take(ledgerId, att.nonce, now);
  if (spent === "unknown") return refuse(403, "nonce_unknown", "the quote's nonce is not one this witness issued for this ledger");
  if (spent === "reused") return refuse(403, "nonce_reused", "the quote's nonce was already used: a replayed quote");
  if (spent === "expired") return refuse(403, "nonce_expired", `the quote came more than ${NONCE_TTL_S} s after its nonce`);
  if (!quote.extraData.equals(qualifyingData(att.nonce, bodyHash))) {
    return refuse(403, "quote_binding", "the quote's qualifying data does not name this checkpoint and nonce");
  }

  const pcr = cfg.pcr ?? DEFAULT_PCR;
  const bank = quote.banks.length === 1 ? quote.banks[0] : null;
  if (!bank || bank.hash !== TPM_ALG.SHA256 || bank.pcrs.length !== 1 || bank.pcrs[0] !== pcr) {
    const got = quote.banks.map((b) => `0x${b.hash.toString(16)}:${b.pcrs.join(",")}`).join(" ");
    return refuse(403, "pcr_mismatch", `the quote is over ${got || "no PCR"}, not sha256 PCR ${pcr}`);
  }
  const pcrValue = replayPcr(events);
  if (!createHash("sha256").update(pcrValue).digest().equals(quote.pcrDigest)) {
    return refuse(403, "pcr_mismatch", `the event log replays PCR ${pcr} to ${pcrValue.toString("hex")}, not the value the TPM quoted`);
  }

  let anchors = null;
  try {
    anchors = cfg.catalog_anchors ? parseAnchors(Buffer.from(JSON.stringify(cfg.catalog_anchors))) : null;
  } catch (e) {
    return refuse(500, "catalog_unsigned", `the pinned catalog anchors do not parse: ${e.message || e}`);
  }
  const pins = cfg.pins ?? {};
  const latestGen = Math.max(...events.map((e) => e.gen));
  const latest = new Set();
  const catalogs = new Map();
  for (const e of events) {
    if (e.component === "catalog") {
      const signed = catalogSigned(e, anchors);
      if (signed.problem) return refuse(403, "catalog_unsigned", `catalog ${e.digest} (start ${e.gen}): ${signed.problem}`);
      catalogs.set(e.digest, signed);
    } else if (!(pins[e.component] ?? []).includes(e.digest)) {
      return refuse(403, "measurement_unpinned", `${e.component} ${e.digest} (start ${e.gen}) is not pinned`);
    }
    if (e.gen === latestGen) latest.add(e.component);
  }
  const missing = COMPONENTS.filter((c) => !latest.has(c));
  if (missing.length) return refuse(403, "measurement_incomplete", `start ${latestGen} measured no ${missing.join(", ")}`);
  const evidence = { nonce: att.nonce, quote: att.quote, signature: att.signature, events };

  const made = madeUnder(measured, events, pins);
  if (made.problem) return { ok: true, statement: { status: "unattested", reason: made.problem }, evidence, alarm: "made_unattested", detail: made.problem };
  const { generation, measurements } = made;
  const catalog = catalogs.get(measurements.catalog);

  return {
    ok: true,
    statement: {
      status: "attested",
      trust: ak.trust,
      ak_key_id: ak.key_id,
      pcr,
      pcr_value: pcrValue.toString("hex"),
      reset_count: quote.resetCount,
      generation,
      measurements,
      catalog_manifest: { version: catalog.version, digest: catalog.digest },
    },
    evidence,
  };
}

/**
 * The start and measurements a checkpoint was made under, when the quoted log
 * shows them: { generation, measurements }, or { problem } saying why this
 * quote does not vouch for it.
 */
function madeUnder(measured, events, pins) {
  const claimed = measured?.components;
  if (!HEX64.test(String(measured?.pcr_value)) || !claimed || typeof claimed !== "object") return { problem: "the checkpoint does not say what it was made under" };
  let pcr = null;
  const upTo = events.findIndex((e) => {
    pcr = replayPcr([e], pcr ?? undefined);
    return pcr.toString("hex") === measured.pcr_value;
  });
  if (upTo < 0) {
    const unpinned = COMPONENTS.filter((c) => c !== "catalog" && !(pins[c] ?? []).includes(claimed[c]));
    return {
      problem: unpinned.length
        ? `made in an earlier boot under ${unpinned.map((c) => `${c} ${String(claimed[c]).slice(0, 80)}`).join(", ")}, not pinned`
        : "made in an earlier boot, which this quote does not cover",
    };
  }
  const generation = events[upTo].gen;
  const measurements = {};
  for (const e of events.slice(0, upTo + 1)) if (e.gen === generation) measurements[e.component] = e.digest;
  const wrong = COMPONENTS.filter((c) => !measurements[c] || claimed[c] !== measurements[c]);
  if (wrong.length) return { problem: `the checkpoint names another ${wrong.join(", ")} than the quoted log at that point` };
  return { generation, measurements };
}

function ledgerOf(store, ledgerId) {
  const doc = store.enrolled();
  const ledger = doc.ledgers[ledgerId];
  if (!ledger) throw new Error(`ledger ${ledgerId} is not enrolled; enroll its signing key first`);
  return { doc, ledger };
}

/**
 * IT's first step: check the AK, and with an EK make the credential only
 * their TPM can open. Returns { credential (Buffer) | null, key_id, trust }.
 * ownerPinned without an EK pins the AK at once.
 */
export function enrollAk(store, { ledgerId, akPublic, ekPublic = null, ekCert = null, ekCas = [], pcr = DEFAULT_PCR, by, now = Date.now() / 1000 }) {
  if (!by) throw new Error("enroll-ak needs --by <who is enrolling>");
  if (!Number.isInteger(pcr) || pcr < 8 || pcr > 15) throw new Error("--pcr must be 8 to 15 (0-7 are firmware's, 16-23 can be reset without a reboot)");
  const ak = parsePublic(akPublic);
  const problem = akProblem(ak);
  if (problem) throw new Error(`the AK is ${problem}`);
  if (ak.key.asymmetricKeyType !== "ec") throw new Error("the AK must be ECC P-256 (tpm2_createak -G ecc -s ecdsa)");
  const key_id = akKeyId(ak.key);
  const { doc, ledger } = ledgerOf(store, ledgerId);
  // Once an AK is in force every checkpoint is judged against the pins, and a refusal stands until the desk restarts.
  const pins = ledger.attestation?.pins ?? {};
  const unpinned = ["code", "axis_policy", "lease_limits"].filter((c) => !pins[c]?.length);
  if (!ledger.attestation?.catalog_anchors) unpinned.push("catalog anchors");
  if (unpinned.length) throw new Error(`pin what this desk may run before its AK (witness-admin pin ...): nothing pinned for ${unpinned.join(", ")}`);
  const record = { key_id, public: Buffer.from(akPublic).toString("base64"), pcr, requested_by: by, requested_at: now };
  ledger.attestation ||= {};
  if (!ekPublic) {
    if (ekCert) throw new Error("an EK certificate needs the EK it certifies (--ek-pub)");
    ledger.attestation.pending = null;
    pinAk(ledger, { ...record, trust: "owner-pinned", ek: null }, by, now);
    store.saveEnrolled(doc);
    return { credential: null, key_id, trust: "owner-pinned" };
  }
  const ek = parsePublic(ekPublic);
  let trust = "owner-pinned";
  let ek_cert_subject = null;
  if (ekCert) {
    if (ekCas.length === 0) throw new Error("an EK certificate needs the CA certificates it chains to (--ek-ca)");
    const why = ekCertificateProblem(ekCert, ek.key, ekCas);
    if (why) throw new Error(`EK certificate refused: ${why}`);
    trust = "ek-certified";
    // Empty under the TCG EK Credential Profile, which names the TPM in subjectAltName.
    const cert = new X509Certificate(ekCert);
    ek_cert_subject = (cert.subject || cert.subjectAltName || "").replace(/\n/g, ", ") || null;
  }
  const secret = randomBytes(32);
  const credential = makeCredential(ek, ak.name, secret);
  ledger.attestation.pending = {
    ...record,
    trust,
    ek: { key_id: akKeyId(ek.key), cert_subject: ek_cert_subject },
    secret_sha256: sha256hex(secret),
    expires_at: now + CREDENTIAL_TTL_S,
  };
  store.saveEnrolled(doc);
  return { credential, key_id, trust };
}

function pinAk(ledger, rec, by, now) {
  const { secret_sha256: _s, expires_at: _e, ...kept } = rec;
  if (ledger.attestation.ak) (ledger.attestation.previous_aks ||= []).push({ ...ledger.attestation.ak, replaced_at: now, replaced_by: by });
  ledger.attestation.ak = { ...kept, pinned_by: by, pinned_at: now };
  ledger.attestation.pcr = rec.pcr;
}

/** IT's second step: the secret the desk's TPM recovered pins the AK. */
export function confirmAk(store, { ledgerId, secretHex, by, now = Date.now() / 1000 }) {
  if (!by) throw new Error("confirm-ak needs --by <who is confirming>");
  const { doc, ledger } = ledgerOf(store, ledgerId);
  const pending = ledger.attestation?.pending;
  if (!pending) throw new Error(`no attestation key is waiting for ${ledgerId}; run enroll-ak first`);
  if (pending.expires_at < now) throw new Error("the credential expired; run enroll-ak again");
  const got = Buffer.from(sha256hex(Buffer.from(String(secretHex).trim(), "hex")), "hex");
  if (!timingSafeEqual(got, Buffer.from(pending.secret_sha256, "hex"))) {
    throw new Error("that is not the secret: the AK is not in the TPM that holds this EK");
  }
  ledger.attestation.pending = null;
  pinAk(ledger, pending, by, now);
  store.saveEnrolled(doc);
  return ledger.attestation.ak;
}

/**
 * What measurements IT accepts for a ledger: digests for code, AXIS policy
 * and lease limits (added to what is pinned, or replacing it), and the
 * authority anchors whose signature makes a catalog acceptable.
 */
export function pinMeasurements(store, { ledgerId, code = [], axisPolicy = [], leaseLimits = [], anchors = null, replace = false, by, now = Date.now() / 1000 }) {
  if (!by) throw new Error("pin needs --by <who is pinning>");
  const { doc, ledger } = ledgerOf(store, ledgerId);
  ledger.attestation ||= {};
  const pins = replace ? {} : { ...(ledger.attestation.pins ?? {}) };
  for (const [name, list] of [["code", code], ["axis_policy", axisPolicy], ["lease_limits", leaseLimits]]) {
    for (const d of list) if (!DIGEST.test(d)) throw new Error(`${name} pin ${d} is not sha256:<64 hex>`);
    pins[name] = [...new Set([...(pins[name] ?? []), ...list])];
  }
  ledger.attestation.pins = pins;
  if (anchors) {
    parseAnchors(Buffer.from(JSON.stringify(anchors)));
    ledger.attestation.catalog_anchors = anchors;
  }
  ledger.attestation.pins_by = by;
  ledger.attestation.pins_at = now;
  store.saveEnrolled(doc);
  return { pins, anchors: Boolean(ledger.attestation.catalog_anchors) };
}
