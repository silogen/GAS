// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Signs ledger checkpoints. Two backends, one shape:
//   tpm       a persistent, non-exportable ECC P-256 key in the TPM
//             (platforms/halo/install_ledger_key.sh), used through tpm2_sign
//   software  an ECC P-256 PEM key file, for dev and tests
// Both produce ECDSA P-256 / SHA-256 signatures, DER, base64. key_id is the
// SHA-256 of the public key's SubjectPublicKeyInfo (DER), hex.
//
// A signature says which key signed, not that the content is honest: anyone
// who can use the key can sign a forged head. What catches a rewrite is the
// witness, which already holds an earlier head (ledger_checkpoint.js).

import { execFile } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export const CHECKPOINT_ALG = "ecdsa-p256-sha256";
export const DEFAULT_TPM_HANDLE = "0x81010021";

function assertP256(key, what) {
  const curve = key.asymmetricKeyDetails?.namedCurve;
  if (key.asymmetricKeyType !== "ec" || curve !== "prime256v1") {
    throw new Error(`${what} must be an ECC P-256 key, got ${key.asymmetricKeyType}${curve ? `/${curve}` : ""}`);
  }
}

export function keyIdOf(publicKey) {
  const key = typeof publicKey === "string" || Buffer.isBuffer(publicKey) ? createPublicKey(publicKey) : publicKey;
  return createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex");
}

export function verifySignature(publicKeyPem, bytes, signatureB64) {
  try {
    return verify("sha256", bytes, createPublicKey(publicKeyPem), Buffer.from(String(signatureB64 || ""), "base64"));
  } catch {
    return false;
  }
}

function derInteger(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i += 1;
  let v = bytes.subarray(i);
  if (v[0] & 0x80) v = Buffer.concat([Buffer.from([0]), v]);
  return Buffer.concat([Buffer.from([0x02, v.length]), v]);
}

/** r ‖ s (IEEE P1363, 64 bytes) → DER SEQUENCE { INTEGER r, INTEGER s }. */
export function p1363ToDer(sig) {
  const body = Buffer.concat([derInteger(sig.subarray(0, 32)), derInteger(sig.subarray(32, 64))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

export class SoftwareSigner {
  #key;

  constructor({ keyFile }) {
    if (!keyFile) throw new Error("LEDGER_SIGNING_KEY_FILE is required for LEDGER_SIGNER=software");
    this.#key = createPrivateKey(readFileSync(keyFile));
    assertP256(this.#key, "LEDGER_SIGNING_KEY_FILE");
    const pub = createPublicKey(this.#key);
    this.kind = "software";
    this.alg = CHECKPOINT_ALG;
    this.publicKeyPem = pub.export({ type: "spki", format: "pem" });
    this.keyId = keyIdOf(pub);
  }

  async sign(bytes) {
    return sign("sha256", bytes, this.#key).toString("base64");
  }
}

export class TpmSigner {
  #pub;
  #handle;
  #authFile;
  #bin;
  #timeoutMs;

  constructor({ handle = DEFAULT_TPM_HANDLE, authFile, publicKeyFile, bin = "tpm2_sign", timeoutMs = 15_000 }) {
    if (!authFile) throw new Error("LEDGER_TPM_AUTH_FILE is required for LEDGER_SIGNER=tpm");
    if (!publicKeyFile) throw new Error("LEDGER_TPM_PUBKEY_FILE is required for LEDGER_SIGNER=tpm");
    this.#pub = createPublicKey(readFileSync(publicKeyFile));
    assertP256(this.#pub, "LEDGER_TPM_PUBKEY_FILE");
    this.#handle = String(handle);
    this.#authFile = authFile;
    this.#bin = bin;
    this.#timeoutMs = timeoutMs;
    this.kind = "tpm";
    this.alg = CHECKPOINT_ALG;
    this.publicKeyPem = this.#pub.export({ type: "spki", format: "pem" });
    this.keyId = keyIdOf(this.#pub);
  }

  /** The TPM signs the SHA-256 digest; the result must verify against the pinned public key. */
  async sign(bytes) {
    const dir = mkdtempSync(join(tmpdir(), "gas-ledger-sign-"));
    try {
      const digestFile = join(dir, "digest.bin");
      const sigFile = join(dir, "sig.bin");
      writeFileSync(digestFile, createHash("sha256").update(bytes).digest(), { mode: 0o600 });
      await new Promise((resolve, reject) => {
        execFile(
          this.#bin,
          ["-c", this.#handle, "-p", `file:${this.#authFile}`, "-g", "sha256", "-s", "ecdsa", "-d", "-f", "plain", "-o", sigFile, digestFile],
          { timeout: this.#timeoutMs },
          (err, _stdout, stderr) => (err ? reject(new Error(`tpm2_sign failed: ${String(stderr || err.message).trim()}`)) : resolve()),
        );
      });
      let sig = readFileSync(sigFile);
      if (sig.length === 64) sig = p1363ToDer(sig);
      if (!verify("sha256", bytes, this.#pub, sig)) {
        throw new Error(`tpm2_sign at ${this.#handle} does not match LEDGER_TPM_PUBKEY_FILE`);
      }
      return sig.toString("base64");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

/** LEDGER_SIGNER=tpm | software | none (unset = none). */
export function signerFromEnv(env = process.env) {
  const kind = String(env.LEDGER_SIGNER || "").trim();
  if (!kind || kind === "none") return null;
  if (kind === "software") return new SoftwareSigner({ keyFile: env.LEDGER_SIGNING_KEY_FILE });
  if (kind === "tpm") {
    return new TpmSigner({
      handle: env.LEDGER_TPM_HANDLE || DEFAULT_TPM_HANDLE,
      authFile: env.LEDGER_TPM_AUTH_FILE,
      publicKeyFile: env.LEDGER_TPM_PUBKEY_FILE,
    });
  }
  throw new Error(`LEDGER_SIGNER must be tpm, software or none; got ${kind}`);
}

/** New software key (PKCS#8 PEM, mode 0600). Returns { keyId, publicKeyPem }. */
export function writeSoftwareKey(path) {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  return { keyId: keyIdOf(publicKey), publicKeyPem: publicKey.export({ type: "spki", format: "pem" }) };
}
