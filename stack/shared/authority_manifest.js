// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The authority manifest: the SHA-256 of every file a lease's authority comes
// from (the catalog, the envelope policies, the AXIS capabilities and the lease
// limits), with a version, signed by a key in a trust-anchor file. With a
// manifest configured, those files are trusted as it names them, not as the
// .digest pin beside each says: whoever can write a file can write its pin.
//
// A manifest below the floor is refused even when its signature holds. The
// floor is the anchors' min_version or, for the broker, the highest version
// its ledger accepted before, whichever is higher; and a version the ledger
// accepted names one manifest only. A process checks the manifest once and
// keeps it: a manifest changed on disk is read at the next start.
//
//   GAS_AUTHORITY_MANIFEST  the manifest (JSON); its signature is <manifest>.sig
//   GAS_AUTHORITY_ANCHORS   the trust anchors (JSON): signing keys, revoked key
//                           ids and min_version, read through one descriptor
//                           that follows no link. Production refuses anchors
//                           that anyone but root could write or replace: the
//                           file, and every folder above it.

import { createHash, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";

import { gasProfile } from "./profile_env.js";

export const MANIFEST_KIND = "gas.authority-manifest";
export const ANCHORS_KIND = "gas.authority-anchors";
export const SIGNED_PREFIX = "gas-authority-manifest/1\n";
export const ALGORITHMS = Object.freeze(["ed25519", "ecdsa-p256-sha256"]);
export const REQUIRED_FILES = Object.freeze([
  "catalog",
  "envelope/ReadOnly",
  "envelope/ExecuteLocal",
  "envelope/WriteCapable",
]);
export const OPTIONAL_FILES = Object.freeze(["axis-capabilities", "lease-limits"]);
// A manifest naming a catalog at schema_version 2 or 3 is itself at that
// version, which a process from before catalogs had it refuses: it would read
// the catalog and drop what it does not know, such as a row's approver, or
// not enforce what it ignores, such as a row's project.
export const MANIFEST_SCHEMA_VERSIONS = Object.freeze([1, 2, 3]);

const KNOWN_FILES = new Set([...REQUIRED_FILES, ...OPTIONAL_FILES]);
const KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_KEYS = 16;

export class AuthorityRefusal extends Error {
  constructor(reason, detail) {
    super(`${reason}: ${detail}`);
    this.reason = reason;
  }
}

function refuse(reason, detail) {
  throw new AuthorityRefusal(reason, detail);
}

function parseObject(bytes, what, reason) {
  let doc;
  try {
    doc = JSON.parse(Buffer.from(bytes).toString("utf8"));
  } catch {
    refuse(reason, `${what} is not JSON`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) refuse(reason, `${what} must be a JSON object`);
  return doc;
}

function onlyKeys(doc, allowed, what, reason) {
  for (const key of Object.keys(doc)) {
    if (!allowed.includes(key)) refuse(reason, `${what}: unknown field ${key}`);
  }
}

function base64(value, what, reason) {
  if (typeof value !== "string" || value.length % 4 !== 0 || !BASE64.test(value)) {
    refuse(reason, `${what} is not base64`);
  }
  return Buffer.from(value, "base64");
}

/** ed25519, ecdsa-p256-sha256 for a P-256 key, or null for any other key. */
export function keyAlgorithm(key) {
  if (key?.asymmetricKeyType === "ed25519") return "ed25519";
  if (key?.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1") {
    return "ecdsa-p256-sha256";
  }
  return null;
}

/** { min_version, keys: Map(key_id -> { alg, key }), revoked: Set }. Throws an AuthorityRefusal. */
export function parseAnchors(bytes) {
  const reason = "anchors_invalid";
  const doc = parseObject(bytes, "anchors", reason);
  onlyKeys(doc, ["schema_version", "kind", "min_version", "keys", "revoked"], "anchors", reason);
  if (doc.schema_version !== 1 || doc.kind !== ANCHORS_KIND) {
    refuse(reason, `want schema_version 1 and kind ${ANCHORS_KIND}`);
  }
  const min_version = doc.min_version ?? 0;
  if (!Number.isSafeInteger(min_version) || min_version < 0) refuse(reason, "min_version must be a whole number");
  if (!Array.isArray(doc.keys) || doc.keys.length === 0 || doc.keys.length > MAX_KEYS) {
    refuse(reason, `keys must list 1 to ${MAX_KEYS} keys`);
  }
  const keys = new Map();
  doc.keys.forEach((entry, i) => {
    const what = `keys[${i}]`;
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) refuse(reason, `${what} must be an object`);
    onlyKeys(entry, ["key_id", "alg", "public_key"], what, reason);
    if (typeof entry.key_id !== "string" || !KEY_ID.test(entry.key_id)) refuse(reason, `${what}.key_id is not a key id`);
    if (keys.has(entry.key_id)) refuse(reason, `${what}: key ${entry.key_id} is listed twice`);
    if (!ALGORITHMS.includes(entry.alg)) refuse(reason, `${what}.alg: want ${ALGORITHMS.join(" or ")}`);
    const der = base64(entry.public_key, `${what}.public_key`, reason);
    let key;
    try {
      key = createPublicKey({ key: der, format: "der", type: "spki" });
    } catch {
      refuse(reason, `${what}.public_key is not a DER SubjectPublicKeyInfo`);
    }
    if (keyAlgorithm(key) !== entry.alg) refuse(reason, `${what}: the key is not ${entry.alg}`);
    keys.set(entry.key_id, { alg: entry.alg, key });
  });
  const revoked = doc.revoked ?? [];
  if (!Array.isArray(revoked) || !revoked.every((id) => typeof id === "string" && KEY_ID.test(id))) {
    refuse(reason, "revoked must list key ids");
  }
  return { min_version, keys, revoked: new Set(revoked) };
}

/** { version, created_at, created_by, files: Map(name -> digest) }. Throws an AuthorityRefusal. */
export function parseManifest(bytes) {
  const reason = "manifest_invalid";
  const doc = parseObject(bytes, "manifest", reason);
  onlyKeys(doc, ["schema_version", "kind", "version", "created_at", "created_by", "files"], "manifest", reason);
  if (!MANIFEST_SCHEMA_VERSIONS.includes(doc.schema_version) || doc.kind !== MANIFEST_KIND) {
    refuse(reason, `want schema_version ${MANIFEST_SCHEMA_VERSIONS.slice(0, -1).join(", ")} or ${MANIFEST_SCHEMA_VERSIONS.at(-1)} and kind ${MANIFEST_KIND}`);
  }
  if (!Number.isSafeInteger(doc.version) || doc.version < 1) refuse(reason, "version must be a positive whole number");
  if (typeof doc.created_at !== "string" || Number.isNaN(Date.parse(doc.created_at))) {
    refuse(reason, "created_at must be a date");
  }
  if (typeof doc.created_by !== "string" || !doc.created_by.trim() || doc.created_by.length > 128) {
    refuse(reason, "created_by must name who built it");
  }
  if (!doc.files || typeof doc.files !== "object" || Array.isArray(doc.files)) refuse(reason, "files must be an object");
  const files = new Map();
  for (const [name, digest] of Object.entries(doc.files)) {
    if (!KNOWN_FILES.has(name)) refuse(reason, `files: ${name} is not an authority file`);
    if (typeof digest !== "string" || !DIGEST.test(digest)) refuse(reason, `files.${name}: want sha256:<64 hex digits>`);
    files.set(name, digest);
  }
  for (const name of REQUIRED_FILES) {
    if (!files.has(name)) refuse(reason, `files: ${name} is required`);
  }
  return { schema_version: doc.schema_version, version: doc.version, created_at: doc.created_at, created_by: doc.created_by, files };
}

/** { key_id, alg, sig: Buffer }. Throws an AuthorityRefusal. */
export function parseSignature(bytes) {
  const reason = "signature_invalid";
  const doc = parseObject(bytes, "signature", reason);
  onlyKeys(doc, ["key_id", "alg", "sig"], "signature", reason);
  if (typeof doc.key_id !== "string" || !KEY_ID.test(doc.key_id)) refuse(reason, "key_id is not a key id");
  if (!ALGORITHMS.includes(doc.alg)) refuse(reason, `alg: want ${ALGORITHMS.join(" or ")}`);
  return { key_id: doc.key_id, alg: doc.alg, sig: base64(doc.sig, "sig", reason) };
}

/** The bytes a signature covers: a fixed prefix, then the manifest file as it is. */
export function signedMessage(manifestBytes) {
  return Buffer.concat([Buffer.from(SIGNED_PREFIX, "utf8"), Buffer.from(manifestBytes)]);
}

/** The .sig document for `manifestBytes`, signed with an Ed25519 or P-256 private KeyObject. */
export function signManifest(manifestBytes, privateKey, keyId) {
  const alg = keyAlgorithm(privateKey);
  if (!alg) throw new Error("the signing key is not an Ed25519 or ECDSA P-256 key");
  if (!KEY_ID.test(String(keyId))) throw new Error(`key id ${keyId} is not [A-Za-z0-9._-], 1 to 64 characters`);
  const message = signedMessage(manifestBytes);
  const sig =
    alg === "ed25519"
      ? cryptoSign(null, message, privateKey)
      : cryptoSign("sha256", message, { key: privateKey, dsaEncoding: "der" });
  return { key_id: String(keyId), alg, sig: sig.toString("base64") };
}

export function manifestDigest(manifestBytes) {
  return `sha256:${createHash("sha256").update(Buffer.from(manifestBytes)).digest("hex")}`;
}

/**
 * The manifest, if its signature verifies with an anchor key that is not
 * revoked and its version is at or above the floor. Throws an AuthorityRefusal.
 * floor: { version, digests: Map(version -> manifest digest) }, what the
 * broker's ledger accepted before.
 */
export function verifyAuthority({ manifestBytes, signatureBytes, anchors, floor = null }) {
  const signature = parseSignature(signatureBytes);
  const anchor = anchors.keys.get(signature.key_id);
  if (!anchor) refuse("key_unknown", `key ${signature.key_id} is not a trust anchor`);
  if (anchors.revoked.has(signature.key_id)) refuse("key_revoked", `key ${signature.key_id} is revoked`);
  if (anchor.alg !== signature.alg) refuse("signature_invalid", `key ${signature.key_id} is ${anchor.alg}, not ${signature.alg}`);
  const message = signedMessage(manifestBytes);
  const good =
    signature.alg === "ed25519"
      ? cryptoVerify(null, message, anchor.key, signature.sig)
      : cryptoVerify("sha256", message, { key: anchor.key, dsaEncoding: "der" }, signature.sig);
  if (!good) refuse("signature_invalid", `the signature does not verify with key ${signature.key_id}`);
  const manifest = parseManifest(manifestBytes);
  const digest = manifestDigest(manifestBytes);
  const min = Math.max(anchors.min_version, floor?.version ?? 0);
  if (manifest.version < min) refuse("rollback", `version ${manifest.version} is below the floor ${min}`);
  const seen = floor?.digests?.get(manifest.version);
  if (seen && seen !== digest) {
    refuse("version_reused", `version ${manifest.version} was accepted before as ${seen}, this is ${digest}`);
  }
  return { ...manifest, digest, key_id: signature.key_id, floor: min };
}

/**
 * Why root alone cannot be trusted to have written the anchors at `path`, or
 * null. `file` is the stat of the descriptor they are read through (`path`'s
 * own lstat without one): a regular file, not a link, that root alone can
 * write, still the file at `path`, under folders that, as the path resolves,
 * let root alone replace what is in them. A sticky folder lets only an
 * entry's owner, and the entry below it is checked in turn.
 */
export function anchorsInsecure(path, { trustedUids = [0], platform = process.platform, file = null } = {}) {
  if (platform === "win32") return "who can write a file cannot be checked on Windows";
  const trusted = new Set([0, ...trustedUids]);
  const st = file ?? lstatSync(path);
  if (st.isSymbolicLink()) return `${path} is a link`;
  if (!st.isFile()) return `${path} is not a regular file`;
  if (!trusted.has(st.uid)) return `${path} is owned by uid ${st.uid}, not root`;
  if ((st.mode & 0o022) !== 0) return `${path} is writable by its group or others`;
  const folder = realpathSync(dirname(path));
  const named = lstatSync(join(folder, basename(path)));
  if (named.dev !== st.dev || named.ino !== st.ino) return `${path} was replaced after it was opened`;
  for (let d = folder; ; d = dirname(d)) {
    const ds = lstatSync(d);
    if (!trusted.has(ds.uid)) return `${d} is owned by uid ${ds.uid}, not root`;
    if ((ds.mode & 0o022) !== 0 && (ds.mode & 0o1000) === 0) return `${d} is writable by its group or others`;
    if (dirname(d) === d) return null;
  }
}

// The anchors, read once through one descriptor that follows no link. In
// production that descriptor, and every folder above it, is checked before a
// byte of it is used.
function readAnchors(path, production) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (e) {
    if (e.code === "ELOOP" || e.code === "EMLINK") refuse("anchors_insecure", `${path} is a link`);
    refuse("anchors_unreadable", `cannot read ${path}`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) refuse("anchors_unreadable", `${path} is not a regular file`);
    if (production) {
      const why = anchorsInsecure(path, { file: st });
      if (why) refuse("anchors_insecure", why);
    }
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

function configuredPaths(env) {
  const manifest = String(env?.GAS_AUTHORITY_MANIFEST || "").trim();
  const anchors = String(env?.GAS_AUTHORITY_ANCHORS || "").trim();
  return { manifest: manifest ? resolve(manifest) : "", anchors: anchors ? resolve(anchors) : "" };
}

export function authorityConfigured(env = process.env) {
  return Boolean(configuredPaths(env).manifest);
}

function readAuthority(paths, env, floor) {
  const read = (path, reason) => {
    try {
      return readFileSync(path);
    } catch {
      return refuse(reason, `cannot read ${path}`);
    }
  };
  if (!paths.anchors) refuse("anchors_unset", "GAS_AUTHORITY_ANCHORS is not set");
  const anchors = parseAnchors(readAnchors(paths.anchors, gasProfile(env) === "production"));
  const manifestBytes = read(paths.manifest, "manifest_unreadable");
  const signatureBytes = read(`${paths.manifest}.sig`, "signature_unreadable");
  return verifyAuthority({ manifestBytes, signatureBytes, anchors, floor });
}

const kept = new Map();

/**
 * This process's authority manifest: { ok, configured, reason, error?, version,
 * digest, key_id, floor, files, ... }. Checked on first use and kept. A floor
 * (the broker at start) checks it again against that floor.
 */
export function loadAuthority(env = process.env, { floor = null } = {}) {
  const paths = configuredPaths(env);
  if (!paths.manifest) return { ok: false, configured: false, reason: "manifest_unset" };
  let profile;
  try {
    profile = gasProfile(env);
  } catch (e) {
    return { ok: false, configured: true, reason: "profile_invalid", error: e.message };
  }
  const key = `${paths.manifest}\n${paths.anchors}\n${profile}`;
  if (!floor && kept.has(key)) return kept.get(key);
  let result;
  try {
    result = { ok: true, configured: true, reason: "ok", ...readAuthority(paths, env, floor) };
  } catch (e) {
    const reason = e instanceof AuthorityRefusal ? e.reason : "authority_error";
    result = { ok: false, configured: true, reason, error: e.message || String(e) };
  }
  kept.set(key, result);
  return result;
}

/**
 * The digest the manifest names for one authority file: undefined when no
 * manifest is configured (its .digest pin decides), null when the manifest is
 * refused or does not list the file.
 */
export function authorityDigest(name, env = process.env) {
  if (!authorityConfigured(env)) return undefined;
  const authority = loadAuthority(env);
  return authority.ok ? authority.files.get(name) ?? null : null;
}

/** For tests: forget every manifest this process kept. */
export function forgetAuthority() {
  kept.clear();
}
