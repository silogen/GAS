// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, closeSync, constants, copyFileSync, fstatSync, openSync, readFileSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import {
  ANCHORS_KIND,
  anchorsInsecure,
  authorityDigest,
  forgetAuthority,
  loadAuthority,
  manifestDigest,
  parseAnchors,
  signManifest,
  verifyAuthority,
} from "./authority_manifest.js";
import { checkAuthorityFiles } from "./authority_files.js";
import { authorityFixture, TEST_KEY_ID } from "./authority_test_support.js";
import { loadCapabilities } from "./axis_capabilities.js";
import { ENVELOPE, selectPolicyForEnvelope, verifyEnvelopePolicyDigest } from "./envelope_policy.js";
import { loadPinnedCatalog, productionGuard, verifyCatalogPin } from "./gas_profile.js";
import { loadLeaseLimits } from "./lease_limits.js";
import { startGate } from "../scripts/start_gate.mjs";
import { verifyAuthorityEnv } from "../scripts/verify_authority_manifest.mjs";

const D = (c) => `sha256:${c.repeat(64)}`;

function keyPair(type = "ed25519") {
  return type === "ed25519" ? generateKeyPairSync("ed25519") : generateKeyPairSync("ec", { namedCurve: "P-256" });
}

function anchorsFor(keys, extra = {}) {
  return Buffer.from(
    JSON.stringify({
      schema_version: 1,
      kind: ANCHORS_KIND,
      min_version: 0,
      keys: keys.map(({ key_id, alg, publicKey }) => ({
        key_id,
        alg,
        public_key: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
      })),
      revoked: [],
      ...extra,
    }),
  );
}

function manifestBytes(version, { files = {}, top = {} } = {}) {
  return Buffer.from(
    JSON.stringify({
      schema_version: 1,
      kind: "gas.authority-manifest",
      version,
      created_at: "2026-11-02T10:00:00Z",
      created_by: "test",
      files: { catalog: D("a"), "envelope/ReadOnly": D("b"), "envelope/ExecuteLocal": D("c"), "envelope/WriteCapable": D("d"), ...files },
      ...top,
    }),
  );
}

function signed(version, key, keyId = "k1", over = {}) {
  const bytes = manifestBytes(version, over);
  return { manifestBytes: bytes, signatureBytes: Buffer.from(JSON.stringify(signManifest(bytes, key.privateKey, keyId))) };
}

function refusal(fn) {
  try {
    fn();
  } catch (e) {
    return e.reason ?? e.message;
  }
  return null;
}

test("a manifest signed with an anchor key verifies, Ed25519 or ECDSA P-256", () => {
  for (const [type, alg] of [["ed25519", "ed25519"], ["ec", "ecdsa-p256-sha256"]]) {
    const key = keyPair(type);
    const anchors = parseAnchors(anchorsFor([{ key_id: "k1", alg, publicKey: key.publicKey }]));
    const s = signed(3, key);
    const a = verifyAuthority({ ...s, anchors });
    assert.equal(a.version, 3);
    assert.equal(a.key_id, "k1");
    assert.equal(a.digest, manifestDigest(s.manifestBytes));
    assert.equal(a.files.get("envelope/ReadOnly"), D("b"));
  }
});

test("a manifest is refused when a byte changed, the key is unknown or revoked, or the signature is not over its bytes", () => {
  const key = keyPair();
  const anchors = parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }]));
  const s = signed(3, key);
  const edited = Buffer.from(s.manifestBytes.toString("utf8").replace('"version":3', '"version":4'));
  assert.equal(refusal(() => verifyAuthority({ ...s, manifestBytes: edited, anchors })), "signature_invalid");
  assert.equal(refusal(() => verifyAuthority({ ...signed(3, keyPair()), anchors })), "signature_invalid");
  assert.equal(refusal(() => verifyAuthority({ ...signed(3, key, "k2"), anchors })), "key_unknown");
  const revoked = parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }], { revoked: ["k1"] }));
  assert.equal(refusal(() => verifyAuthority({ ...s, anchors: revoked })), "key_revoked");
  const otherAlg = Buffer.from(JSON.stringify({ key_id: "k1", alg: "ecdsa-p256-sha256", sig: Buffer.alloc(70).toString("base64") }));
  assert.equal(refusal(() => verifyAuthority({ ...s, signatureBytes: otherAlg, anchors })), "signature_invalid");
  // A signature over the file alone, without the fixed prefix, is not one.
  const bare = sign(null, s.manifestBytes, key.privateKey).toString("base64");
  const unprefixed = Buffer.from(JSON.stringify({ key_id: "k1", alg: "ed25519", sig: bare }));
  assert.equal(refusal(() => verifyAuthority({ ...s, signatureBytes: unprefixed, anchors })), "signature_invalid");
});

test("v100 accepted, then a validly signed v70 is a rollback; v100 again is fine, another v100 is not", () => {
  const key = keyPair();
  const anchors = parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }]));
  const v100 = signed(100, key);
  const accepted = verifyAuthority({ ...v100, anchors });
  const floor = { version: 100, digests: new Map([[100, accepted.digest]]) };
  const v70 = signed(70, key);
  assert.equal(verifyAuthority({ ...v70, anchors }).version, 70, "its signature holds on its own");
  assert.equal(refusal(() => verifyAuthority({ ...v70, anchors, floor })), "rollback");
  assert.equal(verifyAuthority({ ...v100, anchors, floor }).version, 100);
  const other100 = signed(100, key, "k1", { top: { created_by: "someone else" } });
  assert.equal(refusal(() => verifyAuthority({ ...other100, anchors, floor })), "version_reused");
  assert.equal(verifyAuthority({ ...signed(101, key), anchors, floor }).version, 101);
  // A box whose ledger has accepted nothing yet: the anchors' min_version is its floor.
  const min80 = parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }], { min_version: 80 }));
  assert.equal(refusal(() => verifyAuthority({ ...v70, anchors: min80 })), "rollback");
  assert.equal(verifyAuthority({ ...v100, anchors: min80 }).floor, 80);
});

test("manifests and anchors are read strictly", () => {
  const key = keyPair();
  const anchors = parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }]));
  const bad = (over) => refusal(() => verifyAuthority({ ...signed(1, key, "k1", over), anchors }));
  assert.equal(bad({ top: { extra: 1 } }), "manifest_invalid");
  assert.equal(bad({ top: { version: 0 } }), "manifest_invalid");
  assert.equal(bad({ files: { "envelope/ReadOnly": undefined } }), "manifest_invalid");
  assert.equal(bad({ files: { "envelope/Admin": D("e") } }), "manifest_invalid");
  assert.equal(bad({ files: { catalog: "sha256:abc" } }), "manifest_invalid");
  const ec = keyPair("ec");
  assert.equal(refusal(() => parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: ec.publicKey }]))), "anchors_invalid");
  const twice = [{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }, { key_id: "k1", alg: "ed25519", publicKey: key.publicKey }];
  assert.equal(refusal(() => parseAnchors(anchorsFor(twice))), "anchors_invalid");
  assert.equal(refusal(() => parseAnchors(Buffer.from("{}"))), "anchors_invalid");
});

test("with a manifest, a policy or the catalog rewritten together with its .digest pin is refused", (t) => {
  const f = authorityFixture(t, { version: 2 });
  assert.equal(verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, f.env).ok, true);
  assert.equal(verifyCatalogPin(f.catalog, { env: f.env }).match, true);
  assert.equal(loadCapabilities(f.policies, f.env).ok, true);
  assert.equal(loadLeaseLimits(f.policies, f.env).ok, true);
  assert.ok(checkAuthorityFiles(f.env).every((x) => x.ok));

  f.tamper(f.policy("axis-policy-readonly"));
  f.tamper(f.policy("axis-capabilities"));
  f.tamper(f.policy("lease-limits"));
  f.tamperCatalog((doc) => {
    doc.rows.find((r) => r.label === "Remediation").approval = "allow";
  });

  // Each pin now matches its edited file, which is all a pin can say.
  const pinsOnly = { AXIS_POLICY_DIR: f.policies, AXIS_CATALOG: f.catalog };
  assert.equal(verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, pinsOnly).ok, true);
  assert.equal(verifyCatalogPin(f.catalog, { env: pinsOnly }).match, true);

  assert.equal(verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, f.env).reason, "mismatch");
  assert.equal(verifyCatalogPin(f.catalog, { env: f.env }).reason, "mismatch");
  assert.equal(loadCapabilities(f.policies, f.env).reason, "capabilities_mismatch");
  assert.equal(loadLeaseLimits(f.policies, f.env).reason, "lease_limits_mismatch");
  assert.equal(loadPinnedCatalog(f.env), null);
  assert.deepEqual(
    checkAuthorityFiles(f.env).filter((x) => !x.ok).map((x) => x.name).sort(),
    ["axis-capabilities", "catalog", "envelope/ReadOnly", "lease-limits"],
  );
});

test("a manifest is read at schema_version 1, 2 or 3 and no other", () => {
  const key = keyPair();
  const anchors = parseAnchors(anchorsFor([{ key_id: "k1", alg: "ed25519", publicKey: key.publicKey }]));
  for (const v of [1, 2, 3]) assert.equal(verifyAuthority({ ...signed(1, key, "k1", { top: { schema_version: v } }), anchors }).schema_version, v);
  for (const v of [0, 4, "2", null]) {
    assert.equal(refusal(() => verifyAuthority({ ...signed(1, key, "k1", { top: { schema_version: v } }), anchors })), "manifest_invalid", String(v));
  }
});

test("a catalog at schema_version 2 is signed into a manifest at 2, and is not used under one at 1", (t) => {
  const f = authorityFixture(t, { version: 2 });
  assert.equal(loadAuthority(f.env).schema_version, 3, "the shipped catalog is at 3");
  f.tamperCatalog((doc) => {
    delete doc.schema_version;
    for (const r of doc.rows) delete r.approver;
  });
  f.sign({ version: 3 });
  forgetAuthority();
  assert.equal(loadAuthority(f.env).schema_version, 1, "a catalog without a schema_version signs at 1");
  f.tamperCatalog((doc) => {
    doc.schema_version = 2;
    doc.rows.find((r) => r.label === "Testing").approver = "self";
  });
  f.sign({ version: 4 });
  forgetAuthority();
  assert.equal(loadAuthority(f.env).schema_version, 2);
  assert.equal(loadPinnedCatalog(f.env)?.schema_version, 2);

  // The same files under a manifest at 1, which a process from before catalog version 2 accepts.
  const doc = JSON.parse(readFileSync(f.manifest, "utf8"));
  const old = Buffer.from(`${JSON.stringify({ ...doc, schema_version: 1, version: 5 }, null, 2)}\n`);
  writeFileSync(f.manifest, old);
  writeFileSync(`${f.manifest}.sig`, JSON.stringify(signManifest(old, createPrivateKey(readFileSync(f.keyPath)), TEST_KEY_ID)));
  forgetAuthority();
  assert.equal(loadAuthority(f.env).ok, true);
  assert.equal(authorityDigest("catalog", f.env), doc.files.catalog, "it names the catalog as it is");
  const logged = [];
  assert.equal(loadPinnedCatalog(f.env, { log: (m) => logged.push(m) }), null);
  assert.match(logged.join("\n"), /catalog schema_version 2 needs an authority manifest at schema_version 2, not 1/);
});

test("a catalog at schema_version 3 is signed into a manifest at 3, and is not used under one at 2", (t) => {
  const f = authorityFixture(t, { version: 2 });
  f.tamperCatalog((doc) => {
    doc.schema_version = 3;
  });
  f.sign({ version: 3 });
  forgetAuthority();
  assert.equal(loadAuthority(f.env).schema_version, 3);
  assert.equal(loadPinnedCatalog(f.env)?.schema_version, 3);

  // The same files under a manifest at 2, which a process that ignores a row's project accepts.
  const doc = JSON.parse(readFileSync(f.manifest, "utf8"));
  const old = Buffer.from(`${JSON.stringify({ ...doc, schema_version: 2, version: 4 }, null, 2)}\n`);
  writeFileSync(f.manifest, old);
  writeFileSync(`${f.manifest}.sig`, JSON.stringify(signManifest(old, createPrivateKey(readFileSync(f.keyPath)), TEST_KEY_ID)));
  forgetAuthority();
  assert.equal(loadAuthority(f.env).ok, true);
  const logged = [];
  assert.equal(loadPinnedCatalog(f.env, { log: (m) => logged.push(m) }), null);
  assert.match(logged.join("\n"), /catalog schema_version 3 needs an authority manifest at schema_version 3, not 2/);
});

test("a refused manifest refuses every file it would name, in dev too", (t) => {
  const f = authorityFixture(t, { version: 2 });
  writeFileSync(`${f.manifest}.sig`, JSON.stringify({ key_id: TEST_KEY_ID, alg: "ed25519", sig: Buffer.alloc(64).toString("base64") }));
  assert.equal(loadAuthority(f.env).reason, "signature_invalid");
  assert.equal(authorityDigest("catalog", f.env), null);
  assert.equal(verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, f.env).ok, false);
  assert.equal(selectPolicyForEnvelope(ENVELOPE.WriteCapable, f.env).policy, null);
  assert.equal(verifyCatalogPin(f.catalog, { env: f.env }).reason, "authority_refused");
  assert.equal(loadPinnedCatalog(f.env), null);
});

test("without a manifest the .digest pins decide, as before", () => {
  assert.equal(authorityDigest("catalog", {}), undefined);
  assert.equal(verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, {}).ok, true);
});

test("a process keeps the manifest it checked first; one replaced on disk is read at the next start", (t) => {
  const f = authorityFixture(t, { version: 2 });
  assert.equal(loadAuthority(f.env).version, 2);
  f.sign({ version: 3 });
  assert.equal(loadAuthority(f.env).version, 2);
  forgetAuthority();
  assert.equal(loadAuthority(f.env).version, 3);
});

test("production trusts anchors only when root alone can write them and their folder", (t) => {
  const f = authorityFixture(t, { version: 2 });
  const prod = { ...f.env, GAS_PROFILE: "production" };
  assert.equal(loadAuthority(f.env).ok, true);
  assert.equal(loadAuthority(prod).reason, "anchors_insecure");
  assert.ok(productionGuard(prod).reasons.includes("authority manifest anchors_insecure"));
  if (process.platform === "win32") {
    assert.match(anchorsInsecure(f.anchorsPath), /Windows/);
  } else {
    assert.match(anchorsInsecure(f.anchorsPath), /not root/);
    assert.equal(anchorsInsecure(f.anchorsPath, { trustedUids: [process.getuid()] }), null);
  }
});

test("anchors are read through one descriptor that follows no link; production checks that descriptor and every folder above it", { skip: process.platform === "win32" && "owners and links are POSIX" }, (t) => {
  const f = authorityFixture(t, { version: 2 });
  const uid = { trustedUids: [process.getuid()] };

  const link = join(dirname(f.anchorsPath), "anchors-link.json");
  symlinkSync(f.anchorsPath, link);
  for (const env of [{ ...f.env, GAS_AUTHORITY_ANCHORS: link }, { ...f.env, GAS_AUTHORITY_ANCHORS: link, GAS_PROFILE: "production" }]) {
    forgetAuthority();
    const r = loadAuthority(env);
    assert.equal(r.reason, "anchors_insecure", env.GAS_PROFILE ?? "dev");
    assert.match(r.error, /is a link/);
  }
  assert.match(anchorsInsecure(link, uid), /is a link/);

  // The descriptor's file must be the one the path names: a file swapped in after the open is refused.
  const fd = openSync(f.anchorsPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const opened = fstatSync(fd);
    copyFileSync(f.anchorsPath, `${f.anchorsPath}.new`);
    renameSync(`${f.anchorsPath}.new`, f.anchorsPath);
    assert.match(anchorsInsecure(f.anchorsPath, { ...uid, file: opened }), /was replaced after it was opened/);
    assert.equal(anchorsInsecure(f.anchorsPath, uid), null, "the file now at the path, checked on its own");
  } finally {
    closeSync(fd);
  }

  // A folder above the anchors that others can write, not sticky, lets them replace what is below it.
  const above = dirname(dirname(f.anchorsPath));
  chmodSync(above, 0o777);
  try {
    assert.equal(anchorsInsecure(f.anchorsPath, uid), `${above} is writable by its group or others`);
    chmodSync(above, 0o1777);
    assert.equal(anchorsInsecure(f.anchorsPath, uid), null, "a sticky folder lets only an entry's owner replace it");
  } finally {
    chmodSync(above, 0o700);
  }
});

test("the signing script refuses a version that does not go up; the start gate checks the manifest, not the pins", (t) => {
  const f = authorityFixture(t, { version: 2 });
  assert.throws(() => f.sign({ version: 2 }), /not above 2/);
  assert.equal(verifyAuthorityEnv(f.env).ok, true);
  assert.equal(startGate(f.env).ok, true);
  f.tamper(f.policy("axis-policy-execlocal"));
  const g = startGate(f.env);
  assert.equal(g.ok, false);
  assert.match(g.problems.join("\n"), /envelope\/ExecuteLocal mismatch/);
  assert.equal(startGate({ AXIS_POLICY_DIR: f.policies, AXIS_CATALOG: f.catalog }).ok, true);
});

test("a GAS_PROFILE that is neither production nor dev refuses the manifest and the start gate", (t) => {
  const f = authorityFixture(t);
  assert.equal(loadAuthority({ ...f.env, GAS_PROFILE: "dev" }).ok, true);
  const a = loadAuthority({ ...f.env, GAS_PROFILE: "Production" });
  assert.equal(a.ok, false);
  assert.equal(a.reason, "profile_invalid");
  const g = startGate({ AXIS_POLICY_DIR: f.policies, AXIS_CATALOG: f.catalog, GAS_PROFILE: "prod" });
  assert.equal(g.ok, false);
  assert.match(g.problems.join("\n"), /GAS_PROFILE="prod" is not a profile/);
});
