// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { X509Certificate, createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  OBJECT,
  akProblem,
  ekCertificateProblem,
  encodeEccPublic,
  encodeEcdsaSignature,
  encodeQuote,
  eventExtension,
  makeCredential,
  parsePublic,
  parseQuote,
  parseTpmSignature,
  qualifyingData,
  replayPcr,
  verifyTpmSignature,
} from "./tpm_attest.js";

// Written by tpm2-tools 5.6 against swtpm 0.7.3: an RSA EK, an ECC AK made
// under it with tpm2_createak, PCR 15 extended twice with SHA-256("x"), and
// tpm2_quote over it with the qualifying data below.
const fixture = (name) => readFileSync(join(dirname(fileURLToPath(import.meta.url)), "testdata", "tpm", name));
const FIXTURE_QUALIFYING = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const sha256 = (b) => createHash("sha256").update(b).digest();

test("a quote tpm2_quote wrote parses and verifies under the AK tpm2_createak wrote", () => {
  const ak = parsePublic(fixture("ak.pub"));
  assert.ok(ak.name.equals(fixture("ak.name")), "the AK's name is nameAlg || SHA-256(TPMT_PUBLIC)");
  assert.equal(akProblem(ak), null);
  const msg = fixture("quote.msg");
  const q = parseQuote(msg);
  assert.equal(q.extraData.toString("hex"), FIXTURE_QUALIFYING);
  assert.deepEqual(q.banks, [{ hash: 0x000b, pcrs: [15] }]);
  let pcr15 = Buffer.alloc(32);
  for (let i = 0; i < 2; i += 1) pcr15 = sha256(Buffer.concat([pcr15, sha256("x")]));
  assert.ok(q.pcrDigest.equals(sha256(pcr15)));
  const sig = parseTpmSignature(fixture("quote.sig"));
  assert.equal(verifyTpmSignature(ak.key, msg, sig), true);
  const flipped = Buffer.from(msg);
  flipped[flipped.length - 1] ^= 1;
  assert.equal(verifyTpmSignature(ak.key, flipped, sig), false);
  assert.equal(verifyTpmSignature(generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey, msg, sig), false);
});

test("an endorsement key is not an attestation key, and a credential is only made for an RSA EK", () => {
  const ek = parsePublic(fixture("ek.pub"));
  assert.match(akProblem(ek), /lacks sign/);
  const ak = parsePublic(fixture("ak.pub"));
  const cred = makeCredential(ek, ak.name, Buffer.alloc(32, 1));
  assert.equal(cred.readUInt32BE(0), 0xbadcc0de);
  assert.equal(cred.readUInt32BE(4), 1);
  assert.throws(() => makeCredential(ak, ak.name, Buffer.alloc(32)), /RSA endorsement key/);
});

test("structures with trailing or missing bytes are refused", () => {
  assert.throws(() => parsePublic(Buffer.concat([fixture("ak.pub"), Buffer.from([0])])), /after the end/);
  assert.throws(() => parseQuote(fixture("quote.msg").subarray(0, 40)), /truncated/);
  const notQuote = Buffer.from(fixture("quote.msg"));
  notQuote.writeUInt16BE(0x8014, 4);
  assert.throws(() => parseQuote(notQuote), /not a quote/);
  assert.throws(() => parseTpmSignature(Buffer.from([0, 0x14, 0, 0x04, 0, 0])), /not SHA-256/);
});

test("a key that can decrypt, or is not restricted, is not an attestation key", () => {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const all = OBJECT.fixedTPM | OBJECT.fixedParent | OBJECT.sensitiveDataOrigin | OBJECT.restricted | OBJECT.sign;
  assert.equal(akProblem(parsePublic(encodeEccPublic(publicKey))), null);
  assert.match(akProblem(parsePublic(encodeEccPublic(publicKey, all | OBJECT.decrypt))), /decrypt/);
  assert.match(akProblem(parsePublic(encodeEccPublic(publicKey, all & ~OBJECT.restricted))), /restricted/);
  assert.match(akProblem(parsePublic(encodeEccPublic(publicKey, all & ~OBJECT.fixedTPM))), /fixedTPM/);
});

test("the PCR replays each measurement in order, and the qualifying data binds nonce and checkpoint", () => {
  const events = [
    { gen: 1, component: "code", digest: `sha256:${"a".repeat(64)}` },
    { gen: 1, component: "catalog", digest: `sha256:${"b".repeat(64)}`, evidence: { manifest: "ignored" } },
  ];
  let pcr = Buffer.alloc(32);
  for (const e of events) pcr = sha256(Buffer.concat([pcr, eventExtension(e)]));
  assert.ok(replayPcr(events).equals(pcr));
  assert.ok(!replayPcr([...events].reverse()).equals(pcr));
  assert.ok(eventExtension(events[1]).equals(eventExtension({ ...events[1], evidence: { manifest: "other" } })), "evidence is checked by signature, not extended");

  const n = "1".repeat(64);
  const h = "2".repeat(64);
  assert.equal(qualifyingData(n, h).length, 32);
  assert.ok(!qualifyingData(n, h).equals(qualifyingData("3".repeat(64), h)));
  assert.ok(!qualifyingData(n, h).equals(qualifyingData(n, "3".repeat(64))));
});

test("encodeQuote and encodeEcdsaSignature round-trip for the witness's tests", () => {
  const ak = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const quote = encodeQuote({ signerName: Buffer.alloc(34), extraData: Buffer.alloc(32, 9), pcrs: [15], pcrDigest: Buffer.alloc(32, 8), resetCount: 4 });
  const q = parseQuote(quote);
  assert.deepEqual(q.banks, [{ hash: 0x000b, pcrs: [15] }]);
  assert.equal(q.resetCount, 4);
  const sig = parseTpmSignature(encodeEcdsaSignature(sign("sha256", quote, { key: ak.privateKey, dsaEncoding: "ieee-p1363" })));
  assert.equal(verifyTpmSignature(ak.publicKey, quote, sig), true);
});

// Nuvoton's EK certificates (and the TCG EK Credential Profile) leave the
// subject empty and name the TPM in subjectAltName; Node then has no subject.
test("an EK certificate with an empty subject is checked against the pinned CA", (t) => {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
  } catch {
    t.skip("no openssl to make the certificates");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "ek-cert-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const at = (f) => join(dir, f);
  const ssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "ignore", "pipe"] });
  ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Test TPM Root CA", "-days", "1");
  const ek = generateKeyPairSync("rsa", { modulusLength: 2048 });
  writeFileSync(at("ek.pub.pem"), ek.publicKey.export({ type: "spki", format: "pem" }));
  ssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "csr.key", "-subj", "/CN=placeholder", "-out", "ek.csr");
  writeFileSync(at("ext.cnf"), "subjectAltName=critical,dirName:tpm\nbasicConstraints=critical,CA:FALSE\n[tpm]\nCN=test TPM\n");
  ssl("x509", "-req", "-in", "ek.csr", "-force_pubkey", "ek.pub.pem", "-subj", "/", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1", "-extfile", "ext.cnf", "-out", "ek.crt");
  const cert = readFileSync(at("ek.crt"));
  assert.ok(!new X509Certificate(cert).subject, "the certificate under test has no subject (undefined or empty, by Node build)");

  assert.equal(ekCertificateProblem(cert, ek.publicKey, [readFileSync(at("ca.pem"))]), null);
  assert.equal(ekCertificateProblem(cert, ek.publicKey, []), "no pinned CA signed DirName:CN=test TPM (issuer CN=Test TPM Root CA)");
  assert.equal(ekCertificateProblem(cert, generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey, [readFileSync(at("ca.pem"))]), "the EK certificate is for another key");
});
