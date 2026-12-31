#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ledger tamper probe: each attack on a fresh ledger, against a witness on
// 127.0.0.1, with the honest case beside it. Prints PASS/FAIL per probe and
// exits 1 if any fails.
//
//   node scripts/ledger_tamper_probe.mjs                 software desk key
//   node scripts/ledger_tamper_probe.mjs --signer tpm    the TPM key (LEDGER_TPM_* as for the gateway)
//   node scripts/ledger_tamper_probe.mjs --keep          keep the temp directory
//
// The in-process witness shows the mechanism. The deployment check is the real
// gateway against a witness on another host (stack/witness/README.md).

import { createServer } from "node:http";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import Database from "better-sqlite3";

import { SqliteSink } from "../shared/sqlite_sink.js";
import { LEASE_CODE, LEASE_OP } from "../shared/lease_authority.js";
import { SoftwareSigner, signerFromEnv, writeSoftwareKey } from "../shared/ledger_signer.js";
import { WitnessClient, auditLedger, checkpointBytes } from "../shared/ledger_checkpoint.js";
import { WitnessStore } from "../witness/store.js";
import { checkSilence, enroll, recover } from "../witness/core.js";
import { createWitness } from "../witness/witnessd.mjs";

const { values: opts } = parseArgs({ options: { signer: { type: "string", default: "software" }, keep: { type: "boolean" } } });

const root = mkdtempSync(join(tmpdir(), "ledger-probe-"));
const store = new WitnessStore(join(root, "witness"));
store.initKey();
const witness = createWitness({ store, maxSilenceS: 900 });
const server = createServer(witness.handle);
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${server.address().port}`;

let signer;
if (opts.signer === "tpm") {
  signer = signerFromEnv({ ...process.env, LEDGER_SIGNER: "tpm" });
} else {
  writeSoftwareKey(join(root, "desk.key"));
  signer = new SoftwareSigner({ keyFile: join(root, "desk.key") });
}

const results = [];
const open = [];
let n = 0;

function desk(dbPath) {
  const sink = new SqliteSink({ dbPath });
  open.push(sink);
  const events = [];
  const cp = sink.createCheckpointer({
    signer,
    witness: new WitnessClient({ url }),
    intervalMs: 0,
    emit: (name, fields) => {
      events.push({ name, ...fields });
      sink.emit({ event: name, time: Date.now() / 1000, ...fields });
    },
  });
  return { sink, cp, events, dbPath };
}

function freshDesk() {
  n += 1;
  const d = desk(join(root, `desk-${n}.db`));
  enroll(store, { ledgerId: d.cp.ledgerId, publicKeyPem: signer.publicKeyPem, desk: `probe-${n}`, by: "probe" });
  return d;
}

function closeAll() {
  for (const s of open.splice(0)) s.close();
}

function work(sink, count = 3, tag = "w") {
  for (let i = 0; i < count; i += 1) sink.emit({ event: "axis.toolcall", time: Date.now() / 1000, note: `${tag}-${i}` });
}

function edit(dbPath, sql, ...args) {
  const db = new Database(dbPath);
  try {
    db.prepare(sql).run(...args);
  } finally {
    db.close();
  }
}

const alarmsFor = (ledgerId) => store.alarms({ ledgerId }).map((a) => a.alarm);

async function probe(id, what, fn) {
  try {
    const detail = await fn();
    results.push({ id, what, ok: true, detail });
  } catch (e) {
    results.push({ id, what, ok: false, detail: e.message || String(e) });
  } finally {
    closeAll();
  }
}

function expect(cond, msg) {
  if (!cond) throw new Error(msg);
}

await probe("N1", "honest ledger is witnessed and verifies from its rows", async () => {
  const d = freshDesk();
  d.sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
  work(d.sink, 5);
  await d.cp.start({ enforce: true });
  const h = d.cp.health();
  expect(h.witnessed_seq === h.last_seq && h.last_seq >= 1, `witnessed ${h.witnessed_seq} of ${h.last_seq}`);
  const db = new Database(d.dbPath, { readonly: true });
  const audit = auditLedger(db, store.latest(d.cp.ledgerId).body.logs);
  db.close();
  expect(audit.ok, audit.problems.join("; "));
  return `checkpoint ${h.last_seq} witnessed, key ${signer.keyId.slice(0, 16)}… (${signer.kind})`;
});

await probe("P1", "un-revoking a lease in SQLite is refused (ledger_state_mismatch)", async () => {
  const d = freshDesk();
  d.sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
  d.sink.applyLeaseCommand({ command_id: "mint:C", op: LEASE_OP.mint, lease_id: "C", parent_lease_id: "R" });
  d.sink.applyLeaseCommand({ command_id: "revoke:C", op: LEASE_OP.revoke, lease_id: "C" });
  edit(d.dbPath, "UPDATE leases SET state = 'ACTIVE' WHERE lease_id = 'C'");
  const r = d.sink.applyLeaseCommand({ command_id: "renew:C", op: LEASE_OP.renew, lease_id: "C", expected_epoch: 1 });
  expect(r.code === LEASE_CODE.state_mismatch, `renew returned ${r.code}`);
  return "renew on the un-revoked lease: state_mismatch";
});

await probe("P2", "widening a lease's envelope in SQLite is refused", async () => {
  const d = freshDesk();
  d.sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R", envelope: "ReadOnly" });
  edit(d.dbPath, "UPDATE leases SET envelope = 'WriteCapable' WHERE lease_id = 'R'");
  const r = d.sink.applyLeaseCommand({ command_id: "renew:R", op: LEASE_OP.renew, lease_id: "R", expected_epoch: 1 });
  expect(r.code === LEASE_CODE.state_mismatch, `renew returned ${r.code}`);
  return "ReadOnly → WriteCapable edit: state_mismatch";
});

await probe("P2b", "extending a lease's expiry in SQLite is refused", async () => {
  const d = freshDesk();
  d.sink.applyLeaseCommand({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R" });
  edit(d.dbPath, "UPDATE leases SET expiry = ? WHERE lease_id = 'R'", Date.now() / 1000 + 365 * 86400);
  const r = d.sink.applyLeaseCommand({ command_id: "renew:R", op: LEASE_OP.renew, lease_id: "R", expected_epoch: 1 });
  expect(r.code === LEASE_CODE.state_mismatch, `renew returned ${r.code}`);
  return "expiry pushed a year out: state_mismatch";
});

await probe("P3", "rewriting a witnessed row (tiles rebuilt to match) is refused by the witness", async () => {
  const d = freshDesk();
  work(d.sink, 8);
  await d.cp.start();
  edit(d.dbPath, "UPDATE events SET data = replace(data, 'w-3', 'w-X') WHERE id = (SELECT MIN(id) + 3 FROM events)");
  edit(d.dbPath, "DELETE FROM merkle_tiles WHERE log = 'events'");
  edit(d.dbPath, "DELETE FROM merkle_state WHERE log = 'events'");
  work(d.sink, 1, "next");
  await d.cp.tick("manual");
  expect(d.cp.health().refused?.alarm === "inconsistent", `desk refused=${JSON.stringify(d.cp.health().refused)}`);
  expect(alarmsFor(d.cp.ledgerId).includes("inconsistent"), "no inconsistent alarm at the witness");
  return "witness alarm: inconsistent";
});

await probe("P4", "editing a row in place (tiles untouched) is found by the audit and self-reported", async () => {
  const d = freshDesk();
  work(d.sink, 6);
  await d.cp.start();
  edit(d.dbPath, "UPDATE events SET data = replace(data, 'w-2', 'w-Y') WHERE id = (SELECT MIN(id) + 2 FROM events)");
  await d.cp.tick("manual");
  await new Promise((r) => setTimeout(r, 100));
  expect(d.events.some((e) => e.name === "axis.ledger.audit_failed"), "no audit_failed event");
  expect(alarmsFor(d.cp.ledgerId).includes("self_reported"), "no self_reported alarm at the witness");
  return "audit_failed on the desk, self_reported at the witness";
});

await probe("P5", "deleting witnessed rows stops a production start", async () => {
  let d = freshDesk();
  work(d.sink, 5);
  await d.cp.start();
  closeAll();
  edit(d.dbPath, "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id DESC LIMIT 2)");
  d = desk(d.dbPath);
  let refused = null;
  try {
    await d.cp.start({ enforce: true });
  } catch (e) {
    refused = e.message;
  }
  expect(refused && /rows up to id/.test(refused), `start did not refuse: ${refused}`);
  return refused.slice(0, 120);
});

await probe("P6", "restoring an older copy of the ledger is a rollback; only IT's recovery on the witness lets it start", async () => {
  let d = freshDesk();
  work(d.sink, 3);
  await d.cp.start();
  closeAll();
  copyFileSync(d.dbPath, `${d.dbPath}.old`);
  d = desk(d.dbPath);
  work(d.sink, 3, "later");
  await d.cp.start();
  closeAll();
  copyFileSync(`${d.dbPath}.old`, d.dbPath);
  let refused = null;
  d = desk(d.dbPath);
  try {
    await d.cp.start({ enforce: true });
  } catch (e) {
    refused = e.message;
  }
  expect(refused && /rollback/.test(refused), `start did not refuse: ${refused}`);
  closeAll();
  d = desk(d.dbPath);
  let overridden = null;
  try {
    await d.cp.start({ enforce: true, rollbackOverride: "probe: restored from backup" });
  } catch (e) {
    overridden = e.message;
  }
  expect(overridden && /LEDGER_ROLLBACK_OVERRIDE is refused/.test(overridden), `override was not refused: ${overridden}`);
  const named = /--seq (\d+)(?: --body-hash ([0-9a-f]{64}))?/.exec(refused);
  expect(named, `the refusal names no recovery: ${refused}`);
  const seq = Number(named[1]);
  recover(store, { ledgerId: d.cp.ledgerId, seq, bodyHash: named[2] ?? null, by: "probe", reason: "restored from backup" });
  await d.cp.start({ enforce: true });
  expect(d.cp.health().witnessed_seq > seq && !d.cp.health().refused, `after recovery ${JSON.stringify(d.cp.health())}`);
  return "start refused (rollback), override refused; after IT's recovery it starts and is witnessed again";
});

await probe("P7", "a key IT did not enroll is refused", async () => {
  const d = freshDesk();
  work(d.sink, 2);
  await d.cp.start();
  writeSoftwareKey(join(root, "stranger.key"));
  const stranger = new SoftwareSigner({ keyFile: join(root, "stranger.key") });
  const latest = store.latest(d.cp.ledgerId);
  const forged = { ...latest.body, seq: latest.seq + 1, prev: latest.body_hash, key_id: stranger.keyId };
  const r = await new WitnessClient({ url }).submit({
    checkpoint: forged,
    signature: await stranger.sign(checkpointBytes(forged)),
    proofs: { from_seq: latest.seq, logs: {} },
  });
  expect(r.json?.alarm === "unknown_key", `witness answered ${JSON.stringify(r.json)}`);
  return "witness alarm: unknown_key";
});

await probe("P8", "silence is an alarm; silence after a stop checkpoint is not (N2)", async () => {
  const d = freshDesk();
  work(d.sink, 2);
  await d.cp.start();
  const last = store.latest(d.cp.ledgerId);
  const loud = checkSilence(store, { now: last.received_at + 1000, maxSilenceS: 900 }).filter((a) => a.ledger_id === d.cp.ledgerId);
  expect(loud.length === 1, `silence alarms: ${loud.length}`);
  await d.cp.stop("stop");
  const stopped = store.latest(d.cp.ledgerId);
  const quiet = checkSilence(store, { now: stopped.received_at + 10_000, maxSilenceS: 900 }).filter((a) => a.ledger_id === d.cp.ledgerId);
  expect(quiet.length === 0, "silence after stop raised an alarm");
  return "silence alarm raised; none after stop";
});

await probe("N3", "a clean restart verifies and keeps being witnessed", async () => {
  let d = freshDesk();
  work(d.sink, 3);
  await d.cp.start({ enforce: true });
  await d.cp.stop("stop");
  closeAll();
  d = desk(d.dbPath);
  work(d.sink, 2, "after");
  const res = await d.cp.start({ enforce: true });
  const h = d.cp.health();
  expect(res.ok && h.witnessed_seq === h.last_seq, `restart ok=${res.ok} witnessed ${h.witnessed_seq}/${h.last_seq}`);
  return `restart clean, checkpoint ${h.last_seq} witnessed`;
});

await new Promise((r) => server.close(r));
for (const r of results) console.log(`${r.ok ? "PASS" : "FAIL"} ${r.id} ${r.what}${r.detail ? ` — ${r.detail}` : ""}`);
const failed = results.filter((r) => !r.ok).length;
console.log(`ledger tamper probe: ${results.length - failed}/${results.length} PASS (signer ${signer.kind}${opts.keep ? `, kept ${root}` : ""})`);
if (!opts.keep) rmSync(root, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
