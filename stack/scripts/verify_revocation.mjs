#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proof for one revocation (shared/revocation_proof.js), offline, from a
// read-only ledger or snapshot and the witness's public key.
//
//   verify_revocation.mjs --lease <id> [--db <ledger>] [--witness-key <pem>]
//                         [--witness-url <url> | --witness-latest <json>]
//
// --db, BROKER_AUDIT_DB or AUDIT_DB is the ledger; --witness-key or
// LEDGER_WITNESS_PUBKEY_FILE the witness key to pin (without it, cosignatures
// are not checked). --witness-url (or LEDGER_WITNESS_URL) fetches the witness's
// latest checkpoint for this ledger; --witness-latest reads one saved earlier.
// Without one, a ledger cut back to an older cosigned checkpoint cannot be told
// from a complete one. Missing either input, the verdict is at most
// not_witnessed, and `not_shown` says which.
// JSON on stdout, one line on stderr.
// Exit 0 holds, 1 violated or broken, 2 not yet witnessed or no revoke.

import { existsSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import Database from "better-sqlite3";

import { WitnessClient } from "../shared/ledger_checkpoint.js";
import { VERDICT, proveRevocation } from "../shared/revocation_proof.js";

const { values: opts } = parseArgs({
  options: {
    db: { type: "string" },
    lease: { type: "string" },
    "witness-key": { type: "string" },
    "witness-url": { type: "string" },
    "witness-latest": { type: "string" },
  },
});
const dbPath = opts.db || process.env.BROKER_AUDIT_DB || process.env.AUDIT_DB || "./audit.db";
const keyFile = opts["witness-key"] || process.env.LEDGER_WITNESS_PUBKEY_FILE || "";
const latestFile = opts["witness-latest"] || "";
const witnessUrl = latestFile ? "" : opts["witness-url"] || process.env.LEDGER_WITNESS_URL || "";
if (!opts.lease) {
  process.stderr.write(
    "usage: verify_revocation.mjs --lease <id> [--db <ledger>] [--witness-key <pem>] [--witness-url <url> | --witness-latest <json>]\n",
  );
  process.exit(2);
}
if (!existsSync(dbPath)) {
  process.stderr.write(`no ledger at ${dbPath}\n`);
  process.exit(2);
}

const db = new Database(dbPath, { readonly: true, fileMustExist: true });
let proof;
const notShown = [];
try {
  let witnessLatest = null;
  if (latestFile) {
    witnessLatest = JSON.parse(readFileSync(latestFile, "utf8"));
  } else if (witnessUrl) {
    const id = db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get()?.value;
    try {
      witnessLatest = id ? await new WitnessClient({ url: witnessUrl }).latest(id) : null;
    } catch (e) {
      notShown.push(`the witness did not answer (${e.message})`);
    }
  }
  proof = proveRevocation(db, {
    lease_id: opts.lease,
    witnessKeyPem: keyFile ? readFileSync(keyFile, "utf8") : null,
    witnessLatest,
  });
} finally {
  db.close();
}
if (!keyFile) notShown.push("the witness key was not pinned, so cosignatures were not checked");
if (!proof.witness_latest) notShown.push("the witness's latest checkpoint was not consulted, so a ledger cut back to an older one is not detected");
if (notShown.length) {
  proof.not_shown = notShown;
  if (proof.verdict === VERDICT.holds) proof.verdict = VERDICT.notWitnessed;
}
process.stdout.write(`${JSON.stringify(proof, null, 2)}\n`);
const e = proof.effects;
process.stderr.write(
  `${proof.verdict}: lease ${proof.lease_id}` +
    (proof.revoke ? `, revoke at authority seq ${proof.revoke.seq}` : "") +
    (proof.witness ? `, witnessed in checkpoint ${proof.witness.checkpoint}${proof.witness.key_pinned ? "" : " (witness key not pinned)"}` : "") +
    (e ? `; ${e.checked} checks on ${proof.cone.length} lease(s), ${e.violations.length} after the revoke, ${e.in_flight.length} in flight, ${e.unstamped} unstamped` : "") +
    (proof.problems.length ? `; ${proof.problems.join("; ")}` : "") +
    (notShown.length ? `; ${notShown.join("; ")}` : "") +
    "\n",
);
process.exit(proof.verdict === VERDICT.holds ? 0 : proof.verdict === VERDICT.violated || proof.verdict === VERDICT.broken ? 1 : 2);
