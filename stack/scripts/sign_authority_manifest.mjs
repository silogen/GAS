#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Build and sign the authority manifest for the catalog and policies this
// environment names (AXIS_CATALOG and AXIS_POLICY_DIR; the stack's by default).
//
//   node scripts/sign_authority_manifest.mjs --key <private.pem> --key-id <id> \
//        --version <n> --out <manifest.json> [--created-by <name>]
//   node scripts/sign_authority_manifest.mjs --new-key <dir> [--key-id <id>]
//
// --new-key writes an Ed25519 key pair for a test box: <dir>/authority-signing-key.pem
// (0600) and <dir>/authority-anchors.json naming its public key. AMD's own key
// stays in its signing service, which signs the same bytes (signedMessage in
// shared/authority_manifest.js). The version must be higher than the one
// already at --out: a box refuses any version below one it accepted before.

import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { ANCHORS_KIND, manifestDigest, parseManifest, signManifest } from "../shared/authority_manifest.js";
import { authorityFilePaths, buildManifest } from "../shared/authority_files.js";

function args(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!a.startsWith("--")) throw new Error(`unexpected argument ${a}`);
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`${a} needs a value`);
    out[a.slice(2)] = value;
    i += 1;
  }
  return out;
}

export function newKey(dir, keyId) {
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const keyPath = join(dir, "authority-signing-key.pem");
  const anchorsPath = join(dir, "authority-anchors.json");
  writeFileSync(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  const anchors = {
    schema_version: 1,
    kind: ANCHORS_KIND,
    min_version: 0,
    keys: [{ key_id: keyId, alg: "ed25519", public_key: publicKey.export({ type: "spki", format: "der" }).toString("base64") }],
    revoked: [],
  };
  writeFileSync(anchorsPath, `${JSON.stringify(anchors, null, 2)}\n`, { mode: 0o644 });
  return { keyPath, anchorsPath };
}

export function signFiles(env, { keyPath, keyId, version, out, createdBy }) {
  if (!Number.isSafeInteger(version) || version < 1) throw new Error("--version must be a positive whole number");
  if (existsSync(out)) {
    const before = parseManifest(readFileSync(out)).version;
    if (version <= before) throw new Error(`--version ${version} is not above ${before}, the version already at ${out}`);
  }
  const privateKey = createPrivateKey(readFileSync(keyPath));
  const text = buildManifest(env, { version, created_by: createdBy });
  const signature = signManifest(Buffer.from(text, "utf8"), privateKey, keyId);
  writeFileSync(out, text, { mode: 0o644 });
  writeFileSync(`${out}.sig`, `${JSON.stringify(signature, null, 2)}\n`, { mode: 0o644 });
  return { digest: manifestDigest(Buffer.from(text, "utf8")), files: parseManifest(Buffer.from(text, "utf8")).files };
}

function main() {
  const a = args(process.argv.slice(2));
  const keyId = a["key-id"] || "gas-authority-test";
  if (a["new-key"]) {
    const { keyPath, anchorsPath } = newKey(resolve(a["new-key"]), keyId);
    console.log(`signing key  ${keyPath}`);
    console.log(`anchors      ${anchorsPath}  (install it root-owned; it trusts key ${keyId})`);
    return;
  }
  if (!a.key || !a.out || !a.version) throw new Error("usage: --key <private.pem> --key-id <id> --version <n> --out <manifest.json>");
  const out = resolve(a.out);
  const version = Number(a.version);
  const { digest, files } = signFiles(process.env, {
    keyPath: resolve(a.key),
    keyId,
    version,
    out,
    createdBy: a["created-by"] || userInfo().username,
  });
  const paths = authorityFilePaths(process.env);
  console.log(`signed ${out} v${version} ${digest} with key ${keyId}`);
  for (const [name, d] of files) console.log(`  ${name.padEnd(22)} ${d}  ${paths.get(name)}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (e) {
    console.error(`[sign-authority] ${e.message || e}`);
    process.exit(1);
  }
}
