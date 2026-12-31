// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Test fixture: brokerd.mjs as a child process on temp sockets and ledger. A
// separate process, as in production: the gateway side blocks its thread on
// each call, so a broker in the same process could never answer.

import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { RemoteLedger } from "./client.js";
import { requestOnce } from "./protocol.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { encodeEccPublic, encodeEcdsaSignature, encodeQuote } from "../shared/tpm_attest.js";

/**
 * The TPM tools broker/attestation.js drives, for tests: one SHA-256 PCR
 * bank and an ECDSA AK whose quotes are the bytes tpm2_quote writes.
 */
export function fakeTpm(ak = generateKeyPairSync("ec", { namedCurve: "P-256" })) {
  const sha = (b) => createHash("sha256").update(b).digest();
  const pcrs = new Map();
  const value = (p) => pcrs.get(p) ?? Buffer.alloc(32);
  return {
    ak,
    akPublic: encodeEccPublic(ak.publicKey),
    pcrs,
    missing: false,
    async pcrRead(p) {
      return value(p).toString("hex");
    },
    async pcrExtend(p, hex) {
      pcrs.set(p, sha(Buffer.concat([value(p), Buffer.from(hex, "hex")])));
    },
    async readPublic() {
      if (this.missing) throw new Error("tpm2_readpublic: the handle is not loaded");
      return this.akPublic;
    },
    async quote(_handle, p, qualifyingHex) {
      const quote = encodeQuote({ signerName: Buffer.alloc(34), extraData: Buffer.from(qualifyingHex, "hex"), pcrs: [p], pcrDigest: sha(value(p)) });
      return { quote, signature: encodeEcdsaSignature(sign("sha256", quote, { key: ak.privateKey, dsaEncoding: "ieee-p1363" })) };
    },
  };
}

const BROKERD = fileURLToPath(new URL("./brokerd.mjs", import.meta.url));

/** `approver: true` opens the approver socket, so approvals count only as the broker recorded them. */
export async function startBrokerProcess(t, extraEnv = {}, { approver = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "gas-broker-"));
  // Windows has no socket files: a named pipe per socket instead.
  const sock = (name) =>
    process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`);
  const env = {
    PATH: process.env.PATH,
    GAS_LAYOUT: "user",
    BROKER_AUDIT_DB: join(dir, "audit.db"),
    BROKER_GATEWAY_SOCKET: sock("gateway"),
    BROKER_HELPER_SOCKET: sock("helper"),
    BROKER_PROXY_SOCKET: sock("proxy"),
    ...(approver ? { BROKER_APPROVER_SOCKET: sock("approver") } : {}),
    AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
    ...extraEnv,
  };
  const child = spawn(process.execPath, [BROKERD], { env, stdio: ["ignore", "ignore", "pipe"] });
  await new Promise((resolve, reject) => {
    let err = "";
    child.stderr.on("data", (c) => {
      err += c;
      if (err.includes("broker listening")) resolve();
    });
    child.on("exit", (code) => reject(new Error(`brokerd exited ${code}: ${err}`)));
  });
  const ledgers = [];
  t.after(async () => {
    for (const l of ledgers) await l.close();
    child.kill("SIGTERM");
    await new Promise((done) => child.once("exit", done));
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir,
    env,
    ledger: () => {
      const l = new RemoteLedger({ socketPath: env.BROKER_GATEWAY_SOCKET, timeoutMs: 3000 });
      ledgers.push(l);
      return l;
    },
    helper: (msg) => requestOnce(env.BROKER_HELPER_SOCKET, msg),
    proxy: (msg) => requestOnce(env.BROKER_PROXY_SOCKET, msg),
    approver: (msg) => requestOnce(env.BROKER_APPROVER_SOCKET, msg),
    gateway: (msg) => requestOnce(env.BROKER_GATEWAY_SOCKET, msg),
    db: () => new Database(env.BROKER_AUDIT_DB, { readonly: true }),
  };
}
