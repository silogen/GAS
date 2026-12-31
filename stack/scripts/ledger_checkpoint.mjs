#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Desk-side ledger tool. Everything but `id` opens the ledger read-only.
//
//   ledger_checkpoint.mjs id          print the ledger id IT enrolls (creates it on a new ledger)
//   ledger_checkpoint.mjs pubkey      key id and public key of the configured signer (LEDGER_SIGNER=…)
//   ledger_checkpoint.mjs selftest    sign and verify once with the configured signer
//   ledger_checkpoint.mjs status      local checkpoints, what the witness acknowledged, STATE vs log
//   ledger_checkpoint.mjs verify      recompute every log from its rows and compare with the last
//                                     local checkpoint and the witness's latest; exit 1 on any difference
//                                     [--require-attested]: and unless every checkpoint is attested, by
//                                     cosignatures checked under LEDGER_WITNESS_PUBKEY_FILE
//
// verify also reports, for every local checkpoint, what the witness's
// cosignature says: attested (to which AK, start and measurements),
// witnessed but not attested (and why), or not witnessed. A cosignature that
// does not verify under LEDGER_WITNESS_PUBKEY_FILE is a difference.
//
// --db, BROKER_AUDIT_DB or AUDIT_DB is the ledger; LEDGER_WITNESS_URL (or --witness) the witness.
//
// A snapshot (LEDGER_SNAPSHOT_DIR: marked snapshot_at, or any copy in rollback-
// journal mode, which a live ledger never is) lags the witness by design. For
// one the witness is ahead of, verify checks that its last checkpoint carries
// the witness's cosignature (against LEDGER_WITNESS_PUBKEY_FILE when set) and
// reports how far behind it is.

import { existsSync, readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import Database from "better-sqlite3";

import { AuthorityFold } from "../shared/authority_log.js";
import { WitnessClient, attestationReport, auditLedger, checkpointHash, cosignatureOk, ensureLedgerId } from "../shared/ledger_checkpoint.js";
import { signerFromEnv, verifySignature } from "../shared/ledger_signer.js";

const { values: opts, positionals } = parseArgs({
  allowPositionals: true,
  options: { db: { type: "string" }, witness: { type: "string" }, "require-attested": { type: "boolean" } },
});
const dbPath = opts.db || process.env.BROKER_AUDIT_DB || process.env.AUDIT_DB || "./audit.db";
const witnessUrl = opts.witness || process.env.LEDGER_WITNESS_URL || "";
const say = (o) => process.stdout.write(`${typeof o === "string" ? o : JSON.stringify(o, null, 2)}\n`);

function readonly() {
  if (!existsSync(dbPath)) throw new Error(`no ledger at ${dbPath}`);
  return new Database(dbPath, { readonly: true, fileMustExist: true });
}

function has(db, table) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table));
}

function stateVsLog(db) {
  if (!has(db, "authority_log")) return { ok: false, broken: "no authority_log yet (open the ledger with this gateway once)" };
  const fold = new AuthorityFold().sync(db);
  if (fold.broken) return { ok: false, broken: fold.broken };
  const mismatches = [];
  for (const raw of db.prepare("SELECT * FROM leases").all()) {
    const m = fold.compareLease(raw);
    if (m) mismatches.push({ lease_id: raw.lease_id, ...m });
  }
  if (has(db, "publish_grants")) {
    for (const raw of db.prepare("SELECT * FROM publish_grants").all()) {
      const m = fold.compareGrant(raw);
      if (m) mismatches.push({ command_id: raw.command_id, ...m });
    }
  }
  return { ok: mismatches.length === 0, seq: fold.seq, head: fold.head, mismatches };
}

async function witnessLatest(ledgerId) {
  if (!witnessUrl) return { skipped: "no LEDGER_WITNESS_URL" };
  try {
    return { latest: await new WitnessClient({ url: witnessUrl }).latest(ledgerId) };
  } catch (e) {
    return { error: e.message || String(e) };
  }
}

async function main() {
  switch (positionals[0]) {
    case "id": {
      const db = new Database(dbPath);
      try {
        say(ensureLedgerId(db));
      } finally {
        db.close();
      }
      return 0;
    }
    case "pubkey": {
      const signer = signerFromEnv(process.env);
      if (!signer) throw new Error("set LEDGER_SIGNER (tpm or software) and its key settings");
      say({ kind: signer.kind, key_id: signer.keyId, alg: signer.alg });
      process.stdout.write(signer.publicKeyPem);
      return 0;
    }
    case "selftest": {
      const signer = signerFromEnv(process.env);
      if (!signer) throw new Error("set LEDGER_SIGNER (tpm or software) and its key settings");
      const msg = Buffer.from(`gas ledger self-test ${Date.now()}`);
      const sig = await signer.sign(msg);
      const ok = verifySignature(signer.publicKeyPem, msg, sig);
      say({ kind: signer.kind, key_id: signer.keyId, verified: ok });
      return ok ? 0 : 1;
    }
    case "status": {
      const db = readonly();
      try {
        const ledgerId = has(db, "ledger_meta") ? db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get()?.value : null;
        const cps = has(db, "ledger_checkpoints")
          ? db.prepare("SELECT seq, body, witnessed_at FROM ledger_checkpoints ORDER BY seq DESC LIMIT 1").get()
          : null;
        const lastWitnessed = has(db, "ledger_checkpoints")
          ? db.prepare("SELECT MAX(seq) AS s FROM ledger_checkpoints WHERE witnessed_at IS NOT NULL").get()?.s ?? 0
          : 0;
        const last = cps ? JSON.parse(cps.body) : null;
        say({
          ledger_id: ledgerId,
          last_checkpoint: last ? { seq: last.seq, reason: last.reason, time: last.time, logs: last.logs, key_id: last.key_id } : null,
          witnessed_seq: lastWitnessed,
          state_vs_log: stateVsLog(db),
          witness: ledgerId ? await witnessLatest(ledgerId).then((w) => (w.latest ? { seq: w.latest.seq, reason: w.latest.body.reason } : w)) : null,
        });
      } finally {
        db.close();
      }
      return 0;
    }
    case "verify": {
      const db = readonly();
      const problems = [];
      try {
        const ledgerId = db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get()?.value;
        const fold = stateVsLog(db);
        if (!fold.ok) problems.push(`STATE vs authority log: ${fold.broken || fold.mismatches.map((m) => `${m.lease_id || m.command_id} ${m.field}`).join(", ")}`);
        const last = db.prepare("SELECT seq, body, body_hash, witness FROM ledger_checkpoints ORDER BY seq DESC LIMIT 1").get();
        const snapshotAt = db.prepare("SELECT value FROM ledger_meta WHERE key = 'snapshot_at'").get()?.value;
        const snapshot = Boolean(snapshotAt) || db.pragma("journal_mode", { simple: true }) !== "wal";
        const out = { ledger_id: ledgerId, snapshot };
        if (last) {
          const body = JSON.parse(last.body);
          if (checkpointHash(body) !== last.body_hash) problems.push(`last local checkpoint ${body.seq}: body changed`);
          out.local = { seq: body.seq, ...auditLedger(db, body.logs) };
          problems.push(...out.local.problems.map((p) => `local checkpoint ${body.seq}: ${p}`));
        }
        const w = ledgerId ? await witnessLatest(ledgerId) : { skipped: "no ledger id" };
        if (w.latest && snapshot && last && w.latest.seq > last.seq) {
          const pinned = process.env.LEDGER_WITNESS_PUBKEY_FILE;
          let cosigned = false;
          try {
            const witnessed = JSON.parse(last.witness ?? "null");
            cosigned = Boolean(witnessed) && (!pinned || cosignatureOk(readFileSync(pinned, "utf8"), witnessed, { ledger_id: ledgerId, seq: last.seq, body_hash: last.body_hash }));
          } catch {
            cosigned = false;
          }
          out.witness = { seq: w.latest.seq, ahead_by: w.latest.seq - last.seq, last_checkpoint_cosigned: cosigned };
          if (snapshotAt) out.witness.snapshot_at = Number(snapshotAt);
          if (!cosigned) problems.push(`checkpoint ${last.seq}, the snapshot's last, has no ${pinned ? "valid " : ""}witness cosignature`);
        } else if (w.latest) {
          out.witness = { seq: w.latest.seq, ...auditLedger(db, w.latest.body.logs) };
          problems.push(...out.witness.problems.map((p) => `witnessed checkpoint ${w.latest.seq}: ${p}`));
        } else {
          out.witness = w;
          if (w.error) problems.push(`witness: ${w.error}`);
        }
        const pinnedKey = process.env.LEDGER_WITNESS_PUBKEY_FILE ? readFileSync(process.env.LEDGER_WITNESS_PUBKEY_FILE, "utf8") : null;
        out.attestation = attestationReport(db.prepare("SELECT seq, body_hash, witness FROM ledger_checkpoints ORDER BY seq").all(), {
          ledgerId,
          witnessPublicKeyPem: pinnedKey,
        });
        if (opts["require-attested"]) {
          if (!pinnedKey) problems.push("--require-attested needs LEDGER_WITNESS_PUBKEY_FILE: without the witness's key its cosignatures are not checked");
          if (out.attestation.runs.length === 0) problems.push("--require-attested: the ledger has no checkpoint");
        }
        for (const run of out.attestation.runs) {
          const span = run.from === run.to ? `checkpoint ${run.from}` : `checkpoints ${run.from}-${run.to}`;
          if (run.verdict === "cosignature_invalid") problems.push(`${span}: the kept cosignature does not verify under the pinned witness key`);
          if (run.verdict === "witnessed_not_attested" && opts["require-attested"]) problems.push(`${span}: witnessed but not attested (${run.reason})`);
          if (run.verdict === "not_witnessed" && opts["require-attested"]) problems.push(`${span}: not witnessed, so not attested`);
        }
        out.ok = problems.length === 0;
        out.problems = problems;
        say(out);
      } finally {
        db.close();
      }
      return problems.length ? 1 : 0;
    }
    default:
      process.stderr.write("usage: ledger_checkpoint.mjs id|pubkey|selftest|status|verify [--db AUDIT_DB] [--witness URL] [--require-attested]\n");
      return 64;
  }
}

main().then(
  (code) => process.exit(code),
  (e) => {
    process.stderr.write(`ledger_checkpoint: ${e.message || e}\n`);
    process.exit(2);
  },
);
