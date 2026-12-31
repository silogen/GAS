// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// TPM 2.0 attestation, read in plain Node: the structures tpm2-tools writes
// (TPM2B_PUBLIC, a quote's TPMS_ATTEST, TPMT_SIGNATURE), the PCR the desk's
// measurements replay to, what a quote must carry as qualifying data, the
// credential IT makes to prove an attestation key (AK) lives beside an
// endorsement key (EK), and the EK certificate's chain. The witness imports
// this module and nothing that needs a TPM.
//
// Measurement events (broker/attestation.js) are extended into one PCR:
//   ext  = SHA-256(canonical JSON { v: 1, gen, component, digest })
//   PCR' = SHA-256(PCR || ext)
// starting from 32 zero bytes at boot. A quote is over that PCR alone, with
// qualifying data SHA-256("gas-attest/1\n" || nonce || checkpoint body hash).

import {
  X509Certificate,
  constants,
  createCipheriv,
  createHash,
  createHmac,
  createPublicKey,
  publicEncrypt,
  randomBytes,
  verify,
} from "node:crypto";

import { canonicalJson } from "./canonical_json.js";

export const TPM_ALG = Object.freeze({
  RSA: 0x0001,
  SHA256: 0x000b,
  NULL: 0x0010,
  RSASSA: 0x0014,
  ECDSA: 0x0018,
  ECC: 0x0023,
});
export const TPM_ECC_NIST_P256 = 0x0003;
export const TPM_GENERATED = 0xff544347;
export const TPM_ST_ATTEST_QUOTE = 0x8018;

export const OBJECT = Object.freeze({
  fixedTPM: 0x00000002,
  fixedParent: 0x00000010,
  sensitiveDataOrigin: 0x00000020,
  restricted: 0x00010000,
  decrypt: 0x00020000,
  sign: 0x00040000,
});
const AK_ATTRIBUTES = OBJECT.fixedTPM | OBJECT.fixedParent | OBJECT.sensitiveDataOrigin | OBJECT.restricted | OBJECT.sign;

export const COMPONENTS = Object.freeze(["code", "catalog", "axis_policy", "lease_limits"]);
export const QUALIFYING_PREFIX = "gas-attest/1\n";
export const CREDENTIAL_MAGIC = 0xbadcc0de;
const ZERO_PCR = Buffer.alloc(32);

const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

class Reader {
  constructor(buf, what) {
    this.buf = Buffer.from(buf);
    this.off = 0;
    this.what = what;
  }
  need(n) {
    if (this.off + n > this.buf.length) throw new Error(`${this.what}: truncated at byte ${this.off}`);
  }
  u8() {
    this.need(1);
    return this.buf.readUInt8(this.off++);
  }
  u16() {
    this.need(2);
    const v = this.buf.readUInt16BE(this.off);
    this.off += 2;
    return v;
  }
  u32() {
    this.need(4);
    const v = this.buf.readUInt32BE(this.off);
    this.off += 4;
    return v;
  }
  u64() {
    this.need(8);
    const v = this.buf.readBigUInt64BE(this.off);
    this.off += 8;
    return v;
  }
  bytes(n) {
    this.need(n);
    const v = this.buf.subarray(this.off, this.off + n);
    this.off += n;
    return Buffer.from(v);
  }
  tpm2b() {
    return this.bytes(this.u16());
  }
  end() {
    if (this.off !== this.buf.length) throw new Error(`${this.what}: ${this.buf.length - this.off} bytes after the end`);
  }
}

const u16 = (n) => {
  const b = Buffer.alloc(2);
  b.writeUInt16BE(n);
  return b;
};
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
const tpm2b = (buf) => Buffer.concat([u16(buf.length), Buffer.from(buf)]);
const b64url = (buf) => Buffer.from(buf).toString("base64url");

function readSymmetric(r) {
  const alg = r.u16();
  if (alg === TPM_ALG.NULL) return { alg };
  return { alg, keyBits: r.u16(), mode: r.u16() };
}

function readScheme(r) {
  const scheme = r.u16();
  return scheme === TPM_ALG.NULL ? { scheme } : { scheme, hash: r.u16() };
}

/**
 * A TPM2B_PUBLIC (tpm2_createak -u, tpm2_createek -u, tpm2_readpublic -o):
 * { type, nameAlg, attributes, symmetric, key (KeyObject), name (Buffer),
 *   bytes (the TPMT_PUBLIC) }. RSA and ECC P-256 keys with a SHA-256 name.
 */
export function parsePublic(buf) {
  const outer = new Reader(buf, "TPM2B_PUBLIC");
  const bytes = outer.tpm2b();
  outer.end();
  const r = new Reader(bytes, "TPMT_PUBLIC");
  const type = r.u16();
  const nameAlg = r.u16();
  const attributes = r.u32();
  r.tpm2b();
  if (nameAlg !== TPM_ALG.SHA256) throw new Error(`TPMT_PUBLIC: name algorithm 0x${nameAlg.toString(16)} is not SHA-256`);
  let key;
  let symmetric;
  let scheme;
  if (type === TPM_ALG.ECC) {
    symmetric = readSymmetric(r);
    scheme = readScheme(r);
    const curve = r.u16();
    readScheme(r);
    const x = r.tpm2b();
    const y = r.tpm2b();
    if (curve !== TPM_ECC_NIST_P256) throw new Error(`TPMT_PUBLIC: ECC curve 0x${curve.toString(16)} is not NIST P-256`);
    key = createPublicKey({ key: { kty: "EC", crv: "P-256", x: b64url(x), y: b64url(y) }, format: "jwk" });
  } else if (type === TPM_ALG.RSA) {
    symmetric = readSymmetric(r);
    scheme = readScheme(r);
    r.u16();
    const exponent = r.u32() || 65537;
    const n = r.tpm2b();
    const e = Buffer.from(exponent.toString(16).padStart(6, "0"), "hex");
    key = createPublicKey({ key: { kty: "RSA", n: b64url(n), e: b64url(e) }, format: "jwk" });
  } else {
    throw new Error(`TPMT_PUBLIC: key type 0x${type.toString(16)} is not RSA or ECC`);
  }
  r.end();
  return { type, nameAlg, attributes, symmetric, scheme, key, bytes, name: Buffer.concat([u16(nameAlg), sha256(bytes)]) };
}

/** Why `pub` cannot be an attestation key (a TPM-resident restricted signer), or null. */
export function akProblem(pub) {
  const missing = Object.entries(OBJECT)
    .filter(([, bit]) => bit & AK_ATTRIBUTES && !(pub.attributes & bit))
    .map(([n]) => n);
  if (missing.length) return `not an attestation key: lacks ${missing.join(", ")}`;
  if (pub.attributes & OBJECT.decrypt) return "not an attestation key: it can also decrypt";
  return null;
}

/** The key id witnesses and ledgers use: SHA-256 of the DER SubjectPublicKeyInfo, hex. */
export function akKeyId(key) {
  return createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex");
}

/** A quote's TPMS_ATTEST (tpm2_quote -m). */
export function parseQuote(buf) {
  const r = new Reader(buf, "TPMS_ATTEST");
  const magic = r.u32();
  const type = r.u16();
  if (magic !== TPM_GENERATED) throw new Error("TPMS_ATTEST: not generated by a TPM (magic)");
  if (type !== TPM_ST_ATTEST_QUOTE) throw new Error(`TPMS_ATTEST: type 0x${type.toString(16)} is not a quote`);
  const qualifiedSigner = r.tpm2b();
  const extraData = r.tpm2b();
  const clock = r.u64();
  const resetCount = r.u32();
  const restartCount = r.u32();
  const safe = r.u8();
  const firmwareVersion = r.u64();
  const count = r.u32();
  if (count > 8) throw new Error("TPMS_ATTEST: too many PCR banks");
  const banks = [];
  for (let i = 0; i < count; i += 1) {
    const hash = r.u16();
    const select = r.bytes(r.u8());
    const pcrs = [];
    select.forEach((byte, j) => {
      for (let bit = 0; bit < 8; bit += 1) if (byte & (1 << bit)) pcrs.push(j * 8 + bit);
    });
    banks.push({ hash, pcrs });
  }
  const pcrDigest = r.tpm2b();
  r.end();
  return { qualifiedSigner, extraData, clock, resetCount, restartCount, safe, firmwareVersion, banks, pcrDigest };
}

/** A TPMT_SIGNATURE (tpm2_quote -s, the default tss format). ECDSA or RSASSA over SHA-256. */
export function parseTpmSignature(buf) {
  const r = new Reader(buf, "TPMT_SIGNATURE");
  const alg = r.u16();
  const hash = r.u16();
  if (hash !== TPM_ALG.SHA256) throw new Error("TPMT_SIGNATURE: hash is not SHA-256");
  let out;
  if (alg === TPM_ALG.ECDSA) out = { alg, hash, r: r.tpm2b(), s: r.tpm2b() };
  else if (alg === TPM_ALG.RSASSA) out = { alg, hash, sig: r.tpm2b() };
  else throw new Error(`TPMT_SIGNATURE: scheme 0x${alg.toString(16)} is not ECDSA or RSASSA`);
  r.end();
  return out;
}

/** True when `sig` (parsed) is `key`'s signature over `message`. */
export function verifyTpmSignature(key, message, sig) {
  try {
    if (sig.alg === TPM_ALG.ECDSA) {
      if (key.asymmetricKeyType !== "ec" || sig.r.length > 32 || sig.s.length > 32) return false;
      const pad = (b) => Buffer.concat([Buffer.alloc(32 - b.length), b]);
      return verify("sha256", message, { key, dsaEncoding: "ieee-p1363" }, Buffer.concat([pad(sig.r), pad(sig.s)]));
    }
    return key.asymmetricKeyType === "rsa" && verify("sha256", message, key, sig.sig);
  } catch {
    return false;
  }
}

/** What one measurement extends: SHA-256 of its canonical JSON. */
export function eventExtension(event) {
  return sha256(Buffer.from(canonicalJson({ v: 1, gen: event.gen, component: event.component, digest: event.digest }), "utf8"));
}

/** The PCR value `events` extend to from boot (32 zero bytes). */
export function replayPcr(events, from = ZERO_PCR) {
  let pcr = Buffer.from(from);
  for (const e of events) pcr = sha256(pcr, eventExtension(e));
  return pcr;
}

/** The qualifying data a quote for this nonce and checkpoint must carry. */
export function qualifyingData(nonceHex, bodyHashHex) {
  return sha256(Buffer.from(QUALIFYING_PREFIX, "utf8"), Buffer.from(String(nonceHex), "hex"), Buffer.from(String(bodyHashHex), "hex"));
}

/** KDFa (TPM 2.0 part 1, 11.4.10.2) with SHA-256. */
export function kdfa(key, label, contextU, contextV, bits) {
  const out = [];
  const bytes = Math.ceil(bits / 8);
  for (let i = 1, have = 0; have < bytes; i += 1) {
    const block = createHmac("sha256", key)
      .update(Buffer.concat([u32(i), Buffer.from(`${label}\0`, "utf8"), Buffer.from(contextU), Buffer.from(contextV), u32(bits)]))
      .digest();
    out.push(block);
    have += block.length;
  }
  return Buffer.concat(out).subarray(0, bytes);
}

/**
 * TPM2_MakeCredential in software, for an RSA EK: the file
 * tpm2_activatecredential -i reads. Only the TPM holding both that EK and a
 * key named `akName` can recover `secret` from it.
 */
export function makeCredential(ek, akName, secret, { seed = randomBytes(32) } = {}) {
  if (ek.type !== TPM_ALG.RSA) throw new Error("credential activation needs an RSA endorsement key (tpm2_createek -G rsa)");
  if (ek.symmetric?.alg === TPM_ALG.NULL || !ek.symmetric?.keyBits) throw new Error("the endorsement key has no symmetric algorithm");
  const encSeed = publicEncrypt(
    { key: ek.key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256", oaepLabel: Buffer.from("IDENTITY\0", "utf8") },
    seed,
  );
  const symKey = kdfa(seed, "STORAGE", akName, Buffer.alloc(0), ek.symmetric.keyBits);
  const cipher = createCipheriv(`aes-${ek.symmetric.keyBits}-cfb`, symKey, Buffer.alloc(16));
  const encIdentity = Buffer.concat([cipher.update(tpm2b(secret)), cipher.final()]);
  const hmacKey = kdfa(seed, "INTEGRITY", Buffer.alloc(0), Buffer.alloc(0), 256);
  const outerHmac = createHmac("sha256", hmacKey).update(Buffer.concat([encIdentity, akName])).digest();
  const idObject = tpm2b(Buffer.concat([tpm2b(outerHmac), encIdentity]));
  return Buffer.concat([u32(CREDENTIAL_MAGIC), u32(1), idObject, tpm2b(encSeed)]);
}

/**
 * Why `ekCert` does not certify `ekKey` under one of `caCerts`, or null. The
 * chain runs from the EK certificate through the given certificates to one
 * that signs itself; every certificate in it must be one IT pinned. EK
 * certificates name a chip for its life, so their dates are not checked.
 */
export function ekCertificateProblem(ekCert, ekKey, caCerts) {
  let cert;
  let cas;
  try {
    cert = new X509Certificate(ekCert);
    cas = caCerts.map((c) => new X509Certificate(c));
  } catch (e) {
    return `unreadable certificate: ${e.message || e}`;
  }
  const spki = (k) => k.export({ type: "spki", format: "der" });
  if (!spki(cert.publicKey).equals(spki(ekKey))) return "the EK certificate is for another key";
  // An EK certificate's subject is empty (TCG EK Credential Profile): it names the TPM in subjectAltName.
  const named = (c) => (c.subject || c.subjectAltName || "a certificate with no name").replace(/\n/g, ", ");
  for (let depth = 0; depth < 6; depth += 1) {
    const issuer = cas.find((ca) => cert.checkIssued(ca) && cert.verify(ca.publicKey));
    if (!issuer) return `no pinned CA signed ${named(cert)} (issuer ${cert.issuer.replace(/\n/g, ", ")})`;
    if (issuer.checkIssued(issuer) && issuer.verify(issuer.publicKey)) return null;
    cert = issuer;
  }
  return "the EK certificate chain is too long";
}

/** For tests: the bytes tpm2_quote -m writes. */
export function encodeQuote({ signerName, extraData, pcrs, pcrDigest, clock = 1n, resetCount = 0, restartCount = 0, firmware = 0n }) {
  const select = Buffer.alloc(3);
  for (const p of pcrs) select[p >> 3] |= 1 << (p & 7);
  return Buffer.concat([
    u32(TPM_GENERATED),
    u16(TPM_ST_ATTEST_QUOTE),
    tpm2b(signerName),
    tpm2b(extraData),
    u64(clock),
    u32(resetCount),
    u32(restartCount),
    Buffer.from([1]),
    u64(firmware),
    u32(1),
    u16(TPM_ALG.SHA256),
    Buffer.from([select.length]),
    select,
    tpm2b(pcrDigest),
  ]);
}

/** For tests: a TPMT_SIGNATURE from an IEEE P1363 ECDSA signature (r || s). */
export function encodeEcdsaSignature(p1363) {
  const raw = Buffer.from(p1363);
  return Buffer.concat([u16(TPM_ALG.ECDSA), u16(TPM_ALG.SHA256), tpm2b(raw.subarray(0, 32)), tpm2b(raw.subarray(32))]);
}

/** For tests: a TPM2B_PUBLIC for a P-256 public KeyObject with these attributes. */
export function encodeEccPublic(key, attributes = AK_ATTRIBUTES) {
  const jwk = key.export({ format: "jwk" });
  const tpmt = Buffer.concat([
    u16(TPM_ALG.ECC),
    u16(TPM_ALG.SHA256),
    u32(attributes | 0x40),
    tpm2b(Buffer.alloc(0)),
    u16(TPM_ALG.NULL),
    u16(TPM_ALG.ECDSA),
    u16(TPM_ALG.SHA256),
    u16(TPM_ECC_NIST_P256),
    u16(TPM_ALG.NULL),
    tpm2b(Buffer.from(jwk.x, "base64url")),
    tpm2b(Buffer.from(jwk.y, "base64url")),
  ]);
  return tpm2b(tpmt);
}
