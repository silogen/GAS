#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proof for one revocation (shared/revocation_proof.js), from a read-only
// ledger or snapshot, the witness's public key and the witness's latest
// checkpoint.
//
//   verify_revocation.mjs --lease <id> [--db <ledger>] [--witness-key <pem>]
//                         [--witness-url <url> | --witness-latest <json> [--max-age-s <n>]]
//
// --db, BROKER_AUDIT_DB or AUDIT_DB is the ledger. --witness-key or
// LEDGER_WITNESS_PUBKEY_FILE is the witness key to pin: take it from IT, never
// from beside the ledger. `witness_key_id` in the output is its fingerprint.
// --witness-url (or LEDGER_WITNESS_URL) asks the witness for its latest
// checkpoint of this ledger. --witness-latest reads one saved earlier, which
// counts only while its cosignature is at most --max-age-s old (default 900,
// the silence the witness itself allows a running desk).
// Missing any of these the verdict is at most not_proven; `gaps` says why.
// JSON on stdout, one line on stderr.
// Exit 0 holds, 1 violated or broken, 2 not_proven or no_revoke, 3 the
// question could not be asked (arguments, key, ledger or checkpoint file).

import { existsSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import Database from "better-sqlite3";

import { WitnessClient } from "../shared/ledger_checkpoint.js";
import { VERDICT, proveRevocation, witnessKeyId } from "../shared/revocation_proof.js";

const USAGE =
  "usage: verify_revocation.mjs --lease <id> [--db <ledger>] [--witness-key <pem>] [--witness-url <url> | --witness-latest <json> [--max-age-s <n>]]";
const EXIT = { [VERDICT.holds]: 0, [VERDICT.violated]: 1, [VERDICT.broken]: 1, [VERDICT.notProven]: 2, [VERDICT.noRevoke]: 2 };
const EXIT_INPUT = 3;

function readInput(what, path) {
  try {
    return readFileSync(path, "utf8");
  } catch (e) {
    throw new Error(`${what} ${path}: ${e.message}`);
  }
}

function options() {
  try {
    return parseArgs({
      options: {
        db: { type: "string" },
        lease: { type: "string" },
        "witness-key": { type: "string" },
        "witness-url": { type: "string" },
        "witness-latest": { type: "string" },
        "max-age-s": { type: "string", default: "900" },
      },
    }).values;
  } catch (e) {
    throw new Error(`${e.message}\n${USAGE}`);
  }
}

async function main() {
  const opts = options();
  if (!opts.lease) throw new Error(USAGE);
  const maxAge = Number(opts["max-age-s"]);
  if (!(maxAge >= 0)) throw new Error(`--max-age-s must be a number of seconds, got ${opts["max-age-s"]}`);
  const dbPath = opts.db || process.env.BROKER_AUDIT_DB || process.env.AUDIT_DB || "./audit.db";
  if (!existsSync(dbPath)) throw new Error(`no ledger at ${dbPath}`);

  const keyFile = opts["witness-key"] ?? (process.env.LEDGER_WITNESS_PUBKEY_FILE || null);
  let witnessKeyPem = null;
  if (keyFile !== null) {
    witnessKeyPem = readInput("witness key", keyFile);
    try {
      witnessKeyId(witnessKeyPem);
    } catch (e) {
      throw new Error(`witness key ${keyFile}: ${e.message}`);
    }
  }
  const latestFile = opts["witness-latest"] ?? null;
  let witnessLatest = null;
  if (latestFile !== null) {
    try {
      witnessLatest = JSON.parse(readInput("witness checkpoint", latestFile));
    } catch (e) {
      throw new Error(`witness checkpoint ${latestFile}: ${e.message}`);
    }
    if (!witnessLatest?.body) throw new Error(`witness checkpoint ${latestFile}: no checkpoint in it`);
  }
  const witnessUrl = latestFile === null ? opts["witness-url"] || process.env.LEDGER_WITNESS_URL || "" : "";

  let db;
  let proof;
  let unanswered = null;
  try {
    db = new Database(dbPath, { readonly: true, fileMustExist: true });
    // Asked before the ledger is read: the ledger can only be further on than the answer.
    if (witnessUrl) {
      const client = new WitnessClient({ url: witnessUrl });
      const id = db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get()?.value;
      try {
        witnessLatest = id ? await client.latest(id) : null;
        if (!witnessLatest) unanswered = "the witness holds no checkpoint for this ledger";
      } catch (e) {
        unanswered = `the witness did not answer (${e.message})`;
      }
    }
    proof = proveRevocation(db, {
      lease_id: opts.lease,
      witnessKeyPem,
      witnessLatest,
      latestMaxAgeS: latestFile === null ? null : maxAge,
    });
  } finally {
    db?.close();
  }
  if (unanswered) proof.gaps.push({ condition: "witness_latest", detail: unanswered });

  process.stdout.write(`${JSON.stringify(proof, null, 2)}\n`);
  const e = proof.effects;
  const iso = (t) => new Date(t * 1000).toISOString();
  const parts = [
    `${proof.verdict}: lease ${proof.lease_id}` +
      (proof.witness?.witnessed_at != null
        ? `, revoke witnessed at ${iso(proof.witness.witnessed_at)} in checkpoint ${proof.witness.checkpoint}`
        : "") +
      (proof.revoke ? `, authority seq ${proof.revoke.seq} (the desk says ${iso(proof.revoke.desk_time)})` : ""),
    e && `${e.checked} checks on ${proof.cone.length} lease(s), ${e.violations.length} violation(s), ${e.in_flight.length} in flight`,
    proof.witness_latest && `witness's latest: checkpoint ${proof.witness_latest.seq}, ${Math.round(proof.witness_latest.age_s ?? 0)} s old`,
    ...proof.problems,
    ...proof.gaps.map((g) => g.detail),
  ];
  process.stderr.write(`${parts.filter(Boolean).join("; ")}\n`);
  return EXIT[proof.verdict] ?? EXIT_INPUT;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    process.stderr.write(`verify_revocation: ${e.message || e}\n`);
    process.exit(EXIT_INPUT);
  },
);
