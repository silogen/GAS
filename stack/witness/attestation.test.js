// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { WitnessStore } from "./store.js";
import { acceptChallenge, acceptCheckpoint, enroll, revokeKey } from "./core.js";
import { CHALLENGE_SKEW_S, Challenges, NONCE_TTL_S, confirmAk, enrollAk, pinMeasurements } from "./attestation.js";
import { ANCHORS_KIND, MANIFEST_KIND, signManifest } from "../shared/authority_manifest.js";
import { CHECKPOINT_KIND, checkpointBytes, checkpointHash, cosignatureOk } from "../shared/ledger_checkpoint.js";
import { SoftwareSigner, writeSoftwareKey } from "../shared/ledger_signer.js";
import { EMPTY_ROOT } from "../shared/merkle.js";
import { encodeEccPublic, encodeEcdsaSignature, encodeQuote, parsePublic, qualifyingData, replayPcr } from "../shared/tpm_attest.js";

const LEDGER = "LEDGER-A";
const digest = (s) => `sha256:${createHash("sha256").update(s).digest("hex")}`;
const PINS = { code: digest("code v1"), axis_policy: digest("policy v1"), lease_limits: digest("limits v1") };
const CATALOG = digest("catalog v7");

function authority(catalog = CATALOG) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const anchors = {
    schema_version: 1,
    kind: ANCHORS_KIND,
    keys: [{ key_id: "catalog-key", alg: "ed25519", public_key: publicKey.export({ type: "spki", format: "der" }).toString("base64") }],
  };
  const signed = (cat) => {
    const manifest = Buffer.from(
      JSON.stringify({
        schema_version: 1,
        kind: MANIFEST_KIND,
        version: 7,
        created_at: "2026-12-01T00:00:00Z",
        created_by: "it",
        files: { catalog: cat, "envelope/ReadOnly": digest("ro"), "envelope/ExecuteLocal": digest("el"), "envelope/WriteCapable": digest("el") },
      }),
    );
    const sig = Buffer.from(JSON.stringify(signManifest(manifest, privateKey, "catalog-key")));
    return { manifest: manifest.toString("base64"), signature: sig.toString("base64") };
  };
  return { anchors, evidence: signed(catalog), signed };
}

function startEvents(gen, { code = PINS.code, catalog = CATALOG, evidence }) {
  return [
    { gen, component: "code", digest: code },
    { gen, component: "catalog", digest: catalog, evidence },
    { gen, component: "axis_policy", digest: PINS.axis_policy },
    { gen, component: "lease_limits", digest: PINS.lease_limits },
  ];
}

/** What a checkpoint made at the end of `events` names. */
function madeAt(events) {
  const gen = events.at(-1).gen;
  return { gen, pcr_value: replayPcr(events).toString("hex"), components: Object.fromEntries(events.filter((e) => e.gen === gen).map((e) => [e.component, e.digest])) };
}

async function setup(fn) {
  const dir = mkdtempSync(join(tmpdir(), "witness-attest-"));
  try {
    const store = new WitnessStore(dir);
    store.initKey();
    const { publicKeyPem } = writeSoftwareKey(join(dir, "desk.key"));
    const signer = new SoftwareSigner({ keyFile: join(dir, "desk.key") });
    enroll(store, { ledgerId: LEDGER, publicKeyPem, by: "it" });
    const ak = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const auth = authority();
    await fn({ store, signer, ak, auth, challenges: new Challenges(), dir });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function pinAll(store, ak, auth) {
  pinMeasurements(store, { ledgerId: LEDGER, code: [PINS.code], axisPolicy: [PINS.axis_policy], leaseLimits: [PINS.lease_limits], anchors: auth.anchors, by: "it" });
  return enrollAk(store, { ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey), by: "it" }).key_id;
}

const empty = { size: 0, root: EMPTY_ROOT.toString("hex") };
function body(signer, seq) {
  return { v: 1, kind: CHECKPOINT_KIND, ledger_id: LEDGER, seq, time: 1000 + seq, reason: "interval", prev: null, logs: { authority: { ...empty, head: null }, events: empty, device_samples: empty }, key_id: signer.keyId, alg: signer.alg };
}

function quoteFor(ak, keyId, { nonce, bodyHash, events, pcr = 15, pcrValue = replayPcr(events) }) {
  const quote = encodeQuote({
    signerName: Buffer.alloc(34),
    extraData: qualifyingData(nonce, bodyHash),
    pcrs: [pcr],
    pcrDigest: createHash("sha256").update(pcrValue).digest(),
  });
  const signature = encodeEcdsaSignature(sign("sha256", quote, { key: ak.privateKey, dsaEncoding: "ieee-p1363" }));
  return { status: "quoted", ak_key_id: keyId, nonce, quote: quote.toString("base64"), signature: signature.toString("base64"), pcr, events };
}

async function submit(store, signer, b, attestation, challenges, now = 2000) {
  const proofs = { from_seq: b.seq - 1, logs: { authority: [], events: [], device_samples: [] } };
  return acceptCheckpoint(store, { checkpoint: b, signature: await signer.sign(checkpointBytes(b)), proofs, attestation }, { now, challenges });
}

test("an attested checkpoint is cosigned with its measurements in the statement", async () => {
  await setup(async ({ store, signer, ak, auth, challenges }) => {
    const keyId = pinAll(store, ak, auth);
    const b = { ...body(signer, 1), measured: madeAt(startEvents(1, auth)) };
    const { nonce } = challenges.issue(LEDGER, 2000);
    const out = await submit(store, signer, b, quoteFor(ak, keyId, { nonce, bodyHash: checkpointHash(b), events: startEvents(1, auth) }), challenges);
    assert.equal(out.status, 200, JSON.stringify(out.json));
    const s = out.json.witnessed.statement.attestation;
    assert.equal(s.status, "attested");
    assert.equal(s.trust, "owner-pinned");
    assert.deepEqual(s.measurements, { code: PINS.code, catalog: CATALOG, axis_policy: PINS.axis_policy, lease_limits: PINS.lease_limits });
    assert.equal(s.catalog_manifest.version, 7);
    assert.ok(cosignatureOk(store.witnessKey().publicKeyPem, out.json.witnessed, { ledger_id: LEDGER, seq: 1, body_hash: checkpointHash(b) }));
    assert.equal(store.latest(LEDGER).attestation.status, "attested");
  });
});

test("each way a quote can be wrong is refused with its own reason", async () => {
  await setup(async ({ store, signer, ak, auth, challenges }) => {
    const keyId = pinAll(store, ak, auth);
    const events = startEvents(1, auth);
    const b = { ...body(signer, 1), measured: madeAt(events) };
    const h = checkpointHash(b);
    const fresh = () => challenges.issue(LEDGER, 2000).nonce;
    const reason = async (att) => (await submit(store, signer, b, att, challenges)).alarm?.alarm ?? "accepted";

    assert.equal(await reason(quoteFor(ak, keyId, { nonce: "ab".repeat(32), bodyHash: h, events })), "nonce_unknown");

    const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
    assert.equal(await reason(quoteFor(other, "f".repeat(64), { nonce: fresh(), bodyHash: h, events })), "ak_unpinned");
    assert.equal(await reason(quoteFor(other, keyId, { nonce: fresh(), bodyHash: h, events })), "quote_signature");

    assert.equal(await reason(quoteFor(ak, keyId, { nonce: fresh(), bodyHash: h, events, pcr: 16 })), "pcr_mismatch");
    assert.equal(await reason(quoteFor(ak, keyId, { nonce: fresh(), bodyHash: h, events, pcrValue: Buffer.alloc(32, 7) })), "pcr_mismatch");

    const badCode = startEvents(1, { ...auth, code: digest("patched gateway") });
    assert.equal(await reason(quoteFor(ak, keyId, { nonce: fresh(), bodyHash: h, events: badCode })), "measurement_unpinned");

    const otherCheckpoint = body(signer, 2);
    assert.equal(await reason(quoteFor(ak, keyId, { nonce: fresh(), bodyHash: checkpointHash(otherCheckpoint), events })), "quote_binding");

    const good = quoteFor(ak, keyId, { nonce: fresh(), bodyHash: h, events });
    assert.equal(await reason(good), "accepted");
    const b2 = { ...body(signer, 2), prev: h };
    const replayed = await submit(store, signer, b2, good, challenges);
    assert.equal(replayed.alarm.alarm, "nonce_reused");

    const stale = challenges.issue(LEDGER, 2000).nonce;
    const late = await submit(store, signer, b2, quoteFor(ak, keyId, { nonce: stale, bodyHash: checkpointHash(b2), events }), challenges, 2000 + NONCE_TTL_S + 1);
    assert.equal(late.alarm.alarm, "nonce_expired");

    const unattested = await submit(store, signer, b2, { status: "unattested", reason: "GAS_ATTEST is off" }, challenges);
    assert.equal(unattested.alarm.alarm, "unattested");
    assert.equal(store.latest(LEDGER).seq, 1);
  });
});

test("a catalog change is accepted when the catalog key signed it, refused when it did not", async () => {
  await setup(async ({ store, signer, ak, auth, challenges }) => {
    const keyId = pinAll(store, ak, auth);
    const v8 = digest("catalog v8");
    const events = [...startEvents(1, auth), ...startEvents(2, { catalog: v8, evidence: auth.signed(v8) })];
    const b = { ...body(signer, 1), measured: madeAt(events) };
    const h = checkpointHash(b);
    const ok = await submit(store, signer, b, quoteFor(ak, keyId, { nonce: challenges.issue(LEDGER, 2000).nonce, bodyHash: h, events }), challenges);
    assert.equal(ok.status, 200, JSON.stringify(ok.json));
    assert.equal(ok.json.witnessed.statement.attestation.generation, 2);
    assert.equal(ok.json.witnessed.statement.attestation.measurements.catalog, v8);

    const b2 = { ...body(signer, 2), prev: h };
    const unsigned = [...events, ...startEvents(3, { catalog: digest("edited catalog"), evidence: auth.evidence })];
    const out = await submit(store, signer, b2, quoteFor(ak, keyId, { nonce: challenges.issue(LEDGER, 2000).nonce, bodyHash: checkpointHash(b2), events: unsigned }), challenges);
    assert.equal(out.alarm.alarm, "catalog_unsigned");

    const partial = [...events, { gen: 3, component: "code", digest: PINS.code }];
    const out2 = await submit(store, signer, b2, quoteFor(ak, keyId, { nonce: challenges.issue(LEDGER, 2000).nonce, bodyHash: checkpointHash(b2), events: partial }), challenges);
    assert.equal(out2.alarm.alarm, "measurement_incomplete");
  });
});

test("without a pinned AK a checkpoint is cosigned as unattested, and a quote is refused", async () => {
  await setup(async ({ store, signer, ak, auth, challenges }) => {
    const b = body(signer, 1);
    const out = await submit(store, signer, b, { status: "unattested", reason: "GAS_PROFILE=dev, GAS_ATTEST unset" }, challenges);
    assert.equal(out.status, 200);
    assert.deepEqual(out.json.witnessed.statement.attestation, { status: "unattested", reason: "GAS_PROFILE=dev, GAS_ATTEST unset" });
    assert.equal(store.latest(LEDGER).attestation.status, "unattested");

    const b2 = { ...body(signer, 2), prev: checkpointHash(b) };
    const quoted = quoteFor(ak, "a".repeat(64), { nonce: challenges.issue(LEDGER, 2000).nonce, bodyHash: checkpointHash(b2), events: startEvents(1, auth) });
    assert.equal((await submit(store, signer, b2, quoted, challenges)).alarm.alarm, "ak_unpinned");
  });
});

// The TCG EK Credential Profile leaves an EK certificate's subject empty and
// names the TPM in subjectAltName.
test("enroll-ak takes an EK certificate with an empty subject and records the TPM's name", async (t) => {
  try {
    execFileSync("openssl", ["version"], { stdio: "ignore" });
  } catch {
    t.skip("no openssl to make the certificates");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "witness-ek-cert-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "ignore", "pipe"] });
  const ekPublic = readFileSync(new URL("../shared/testdata/tpm/ek.pub", import.meta.url));
  writeFileSync(join(dir, "ek.pub.pem"), parsePublic(ekPublic).key.export({ type: "spki", format: "pem" }));
  ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Test TPM Root CA", "-days", "1");
  ssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "csr.key", "-subj", "/CN=placeholder", "-out", "ek.csr");
  writeFileSync(join(dir, "ext.cnf"), "subjectAltName=critical,dirName:tpm\nbasicConstraints=critical,CA:FALSE\n[tpm]\nCN=test TPM\n");
  ssl("x509", "-req", "-in", "ek.csr", "-force_pubkey", "ek.pub.pem", "-subj", "/", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1", "-extfile", "ext.cnf", "-out", "ek.crt");

  await setup(async ({ store, ak, auth }) => {
    pinMeasurements(store, { ledgerId: LEDGER, code: [PINS.code], axisPolicy: [PINS.axis_policy], leaseLimits: [PINS.lease_limits], anchors: auth.anchors, by: "it" });
    const r = enrollAk(store, {
      ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey), ekPublic,
      ekCert: readFileSync(join(dir, "ek.crt")), ekCas: [readFileSync(join(dir, "ca.pem"))], by: "it",
    });
    assert.equal(r.trust, "ek-certified");
    const pending = store.enrolled().ledgers[LEDGER].attestation.pending;
    assert.equal(pending.ek.cert_subject, "DirName:CN=test TPM");
  });
});

test("enroll-ak refuses a key that is not a restricted TPM signer, or before the pins; confirm-ak needs the recovered secret", async () => {
  await setup(async ({ store, ak, auth }) => {
    assert.throws(
      () => enrollAk(store, { ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey), by: "it" }),
      /pin what this desk may run before its AK .*code, axis_policy, lease_limits, catalog anchors/,
    );
    pinMeasurements(store, { ledgerId: LEDGER, code: [PINS.code], axisPolicy: [PINS.axis_policy], leaseLimits: [PINS.lease_limits], by: "it" });
    assert.throws(() => enrollAk(store, { ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey), by: "it" }), /nothing pinned for catalog anchors/);
    pinMeasurements(store, { ledgerId: LEDGER, anchors: auth.anchors, by: "it" });
    assert.throws(() => enrollAk(store, { ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey, 0x40000 | 0x2), by: "it" }), /lacks/);
    assert.throws(() => enrollAk(store, { ledgerId: "NOPE", akPublic: encodeEccPublic(ak.publicKey), by: "it" }), /not enrolled/);
    assert.throws(() => enrollAk(store, { ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey), by: "it", pcr: 7 }), /0-7/);
    for (const pcr of [16, 23]) assert.throws(() => enrollAk(store, { ledgerId: LEDGER, akPublic: encodeEccPublic(ak.publicKey), by: "it", pcr }), /8 to 15/);
    assert.throws(() => confirmAk(store, { ledgerId: LEDGER, secretHex: "00", by: "it" }), /enroll-ak first/);
    assert.throws(() => pinMeasurements(store, { ledgerId: LEDGER, code: ["sha256:nothex"], by: "it" }), /not sha256/);
  });
});

test("a quote vouches for the checkpoints its log passes through; one made in an earlier boot is cosigned as unattested, with an alarm", async () => {
  await setup(async ({ store, signer, ak, auth, challenges }) => {
    const keyId = pinAll(store, ak, auth);
    let prev = null;
    let seq = 0;
    const send = async (measured, events) => {
      seq += 1;
      const b = { ...body(signer, seq), prev, ...(measured ? { measured } : {}) };
      const out = await submit(store, signer, b, quoteFor(ak, keyId, { nonce: challenges.issue(LEDGER, 2000).nonce, bodyHash: checkpointHash(b), events }), challenges);
      assert.equal(out.status, 200, JSON.stringify(out.json));
      prev = checkpointHash(b);
      return { s: out.json.witnessed.statement.attestation, alarm: out.alarm?.alarm ?? null };
    };
    const first = startEvents(1, auth);
    const v8 = digest("catalog v8");
    const boot = [...first, ...startEvents(2, { catalog: v8, evidence: auth.signed(v8) })];
    // Made under start 1, sent after start 2 of the same boot.
    const earlier = await send(madeAt(first), boot);
    assert.deepEqual([earlier.s.status, earlier.s.generation, earlier.s.measurements.catalog, earlier.alarm], ["attested", 1, CATALOG, null]);

    // The desk rebooted and starts clean: what it made under other limits stays that.
    const loose = first.map((e) => (e.component === "lease_limits" ? { ...e, digest: digest("loose limits") } : e));
    const bad = await send(madeAt(loose), first);
    assert.equal(bad.s.status, "unattested");
    assert.match(bad.s.reason, /earlier boot under lease_limits sha256:\w{64}, not pinned/);
    assert.equal(bad.s.measurements, undefined);
    assert.equal(bad.alarm, "made_unattested");
    assert.equal((await send(madeAt(loose), first)).alarm, null, "one alarm for the run");

    const pinnedEarlier = await send(madeAt(boot), first);
    assert.deepEqual([pinnedEarlier.s.status, pinnedEarlier.alarm], ["unattested", "made_unattested"]);
    assert.match(pinnedEarlier.s.reason, /earlier boot, which this quote does not cover/);
    assert.match((await send(null, first)).s.reason, /does not say what it was made under/);
    const lying = madeAt(first);
    lying.components.lease_limits = digest("loose limits");
    assert.match((await send(lying, first)).s.reason, /names another lease_limits/);
    assert.equal((await send(madeAt(first), first)).s.status, "attested");
  });
});

test("a nonce goes only to a request the desk signed, once and near its time, so no one else can use them up", async () => {
  await setup(async ({ store, signer, dir }) => {
    const challenges = new Challenges();
    const ask = async (over = {}, { by = signer, now = 2000 } = {}) => {
      const request = { kind: "gas.ledger.challenge", ledger_id: LEDGER, key_id: signer.keyId, id: "r1", time: 2000, ...over };
      const payload = { request, signature: await by.sign(checkpointBytes(request)) };
      const out = acceptChallenge(store, LEDGER, payload, { now, challenges });
      return out.json.nonce ?? out.json.alarm;
    };
    const nonce = await ask();
    assert.match(nonce, /^[0-9a-f]{64}$/);
    writeSoftwareKey(join(dir, "other.key"));
    const other = new SoftwareSigner({ keyFile: join(dir, "other.key") });
    for (let i = 0; i < 40; i += 1) {
      assert.equal(await ask({ id: `x${i}` }, { by: other }), "challenge_unsigned");
      assert.equal(acceptChallenge(store, LEDGER, i % 2 ? {} : null, { now: 2000, challenges }).json.alarm, "challenge_unsigned");
      assert.equal(await ask(), "challenge_replayed");
    }
    assert.equal(challenges.take(LEDGER, nonce, 2001), "ok", "the desk's nonce is still there");
    assert.equal(await ask({ id: "r2", ledger_id: "LEDGER-B" }), "challenge_unsigned");
    assert.equal(await ask({ id: "r3" }, { now: 2000 + CHALLENGE_SKEW_S + 1 }), "challenge_time");
    assert.equal(await ask({ id: "r4", key_id: other.keyId }), "unknown_key");
    revokeKey(store, { ledgerId: LEDGER, keyId: signer.keyId, by: "it", reason: "TPM cleared" });
    assert.equal(await ask({ id: "r5" }), "revoked_key");
    assert.equal(acceptChallenge(store, "NOPE", {}, { now: 2000, challenges }).json.alarm, "not_enrolled");
  });
});
