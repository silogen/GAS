// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { WitnessStore } from "./store.js";
import { acceptCheckpoint, enroll, recover, revokeKey } from "./core.js";
import { CHECKPOINT_KIND, checkpointBytes, checkpointHash, recoveryProblem } from "../shared/ledger_checkpoint.js";
import { SoftwareSigner, writeSoftwareKey } from "../shared/ledger_signer.js";
import { consistencyProof, leafHash, memoryTiles, treeRoot } from "../shared/merkle.js";

const hex = (b) => Buffer.from(b).toString("hex");

function tree(n) {
  const tile = memoryTiles(Array.from({ length: n }, (_, i) => leafHash(`r${i}`)));
  return { tile, root: hex(treeRoot(tile, n)) };
}

async function withStore(fn) {
  const dir = mkdtempSync(join(tmpdir(), "witness-"));
  try {
    const store = new WitnessStore(dir);
    store.initKey();
    const keyFile = join(dir, "desk.key");
    const { publicKeyPem } = writeSoftwareKey(keyFile);
    const signer = new SoftwareSigner({ keyFile });
    await fn({ store, signer, publicKeyPem, dir });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function body(signer, { seq, prev = null, sizes = [0, 0, 0], ledger = "LEDGER-1", reason = "interval" }) {
  const [a, e, d] = sizes.map((n) => (n === 0 ? { size: 0, root: hex(treeRoot(() => null, 0)) } : { size: n, root: tree(n).root }));
  return { v: 1, kind: CHECKPOINT_KIND, ledger_id: ledger, seq, time: 1000 + seq, reason, prev, logs: { authority: { ...a, head: null }, events: e, device_samples: d }, key_id: signer.keyId, alg: signer.alg };
}

async function submit(store, signer, b, proofs) {
  return acceptCheckpoint(store, { checkpoint: b, signature: await signer.sign(checkpointBytes(b)), proofs }, { now: 2000 });
}

test("malformed, unenrolled, revoked and badly signed checkpoints are refused as alarms", async () => {
  await withStore(async ({ store, signer, publicKeyPem }) => {
    assert.equal(acceptCheckpoint(store, { checkpoint: { v: 2 } }).alarm.alarm, "malformed");
    const b = body(signer, { seq: 1 });
    assert.equal((await submit(store, signer, b, {})).alarm.alarm, "not_enrolled");
    enroll(store, { ledgerId: "LEDGER-1", publicKeyPem, by: "it" });
    const forged = acceptCheckpoint(store, { checkpoint: b, signature: await signer.sign(Buffer.from("other")), proofs: {} });
    assert.equal(forged.alarm.alarm, "bad_signature");
    revokeKey(store, { ledgerId: "LEDGER-1", keyId: signer.keyId, by: "it", reason: "desk reimaged" });
    assert.equal((await submit(store, signer, b, {})).alarm.alarm, "revoked_key");
  });
});

test("enrollment is IT's: P-256 only, no duplicates, the enroller is named", async () => {
  await withStore(async ({ store, publicKeyPem }) => {
    assert.throws(() => enroll(store, { ledgerId: "L", publicKeyPem }), /--by/);
    const { publicKey } = generateKeyPairSync("ed25519");
    assert.throws(() => enroll(store, { ledgerId: "L", publicKeyPem: publicKey.export({ type: "spki", format: "pem" }), by: "it" }), /P-256/);
    enroll(store, { ledgerId: "L", publicKeyPem, by: "it" });
    assert.throws(() => enroll(store, { ledgerId: "L", publicKeyPem, by: "it" }), /already enrolled/);
    assert.throws(() => enroll(store, { ledgerId: "../escape", publicKeyPem, by: "it" }), /bad ledger id/);
  });
});

test("growth needs a proof from the witnessed head; shrink, stale base and broken prev are refused", async () => {
  await withStore(async ({ store, signer, publicKeyPem }) => {
    enroll(store, { ledgerId: "LEDGER-1", publicKeyPem, by: "it" });
    const b1 = body(signer, { seq: 1, sizes: [2, 5, 0] });
    assert.equal((await submit(store, signer, b1, {})).status, 200);
    const h1 = checkpointHash(b1);

    const grow = (seq, prev, sizes) => body(signer, { seq, prev, sizes });
    const proofs = (from, sizes) => ({
      from_seq: from,
      logs: {
        authority: consistencyProof(tree(sizes[0]).tile, 2, sizes[0]).map(hex),
        events: consistencyProof(tree(sizes[1]).tile, 5, sizes[1]).map(hex),
        device_samples: [],
      },
    });

    const stale = await submit(store, signer, grow(2, h1, [3, 9, 0]), proofs(0, [3, 9, 0]));
    assert.equal(stale.json.error, "stale_base");
    const badPrev = await submit(store, signer, grow(2, "f".repeat(64), [3, 9, 0]), proofs(1, [3, 9, 0]));
    assert.equal(badPrev.alarm.alarm, "prev_mismatch");
    const shrink = await submit(store, signer, grow(2, h1, [3, 4, 0]), { from_seq: 1, logs: { authority: [], events: [], device_samples: [] } });
    assert.equal(shrink.alarm.alarm, "rollback");
    const noProof = await submit(store, signer, grow(2, h1, [3, 9, 0]), { from_seq: 1, logs: { authority: [], events: [], device_samples: [] } });
    assert.equal(noProof.alarm.alarm, "inconsistent");

    const good = await submit(store, signer, grow(2, h1, [3, 9, 0]), proofs(1, [3, 9, 0]));
    assert.equal(good.status, 200);
    assert.equal(store.latest("LEDGER-1").seq, 2);
    const replay = await submit(store, signer, grow(2, h1, [3, 9, 0]), proofs(1, [3, 9, 0]));
    assert.equal(replay.json.replay, true);
  });
});

test("a recovery is IT's: named and bounded, a fork refused; it rewinds to a checkpoint held, and the next one follows it", async () => {
  await withStore(async ({ store, signer, publicKeyPem, dir }) => {
    const base = { ledgerId: "LEDGER-1", by: "it", reason: "restored from backup" };
    assert.throws(() => recover(store, { ...base, seq: 0 }), /not enrolled/);
    enroll(store, { ledgerId: "LEDGER-1", publicKeyPem, by: "it" });
    const b1 = body(signer, { seq: 1, sizes: [2, 0, 0] });
    assert.equal((await submit(store, signer, b1, {})).status, 200);
    const h1 = checkpointHash(b1);
    const b2 = body(signer, { seq: 2, prev: h1, sizes: [3, 0, 0] });
    const p2 = { from_seq: 1, logs: { authority: consistencyProof(tree(3).tile, 2, 3).map(hex), events: [], device_samples: [] } };
    assert.equal((await submit(store, signer, b2, p2)).status, 200);

    assert.throws(() => recover(store, { ...base, seq: 1, bodyHash: h1, by: "" }), /--by and --reason/);
    assert.throws(() => recover(store, { ...base, seq: 1 }), /--body-hash must be/);
    assert.throws(() => recover(store, { ...base, seq: 0, bodyHash: h1 }), /checkpoint 0 has no --body-hash/);
    assert.throws(() => recover(store, { ...base, seq: 1, bodyHash: h1, validForS: 86_401 }), /--valid-for/);
    assert.throws(() => recover(store, { ...base, seq: 1, bodyHash: "e".repeat(64) }), /a fork, not a restore/);
    assert.equal(store.latest("LEDGER-1").seq, 2, "a refused recovery rewinds nothing");

    const out = recover(store, { ...base, seq: 1, bodyHash: h1, now: 5000 });
    assert.deepEqual(out.rewound, { from: 2, to: 1 });
    assert.equal(out.statement.expires_at, 8600);
    const pem = store.witnessKey().publicKeyPem;
    assert.equal(recoveryProblem(pem, out, { ledger_id: "LEDGER-1", seq: 1, body_hash: h1, now: 6000 }), null);
    assert.equal(store.latest("LEDGER-1").seq, 1);

    // The restored desk's own checkpoint 2 follows 1: accepted, where before it was a fork.
    const other = body(signer, { seq: 2, prev: h1, sizes: [4, 0, 0] });
    const p4 = { from_seq: 1, logs: { authority: consistencyProof(tree(4).tile, 2, 4).map(hex), events: [], device_samples: [] } };
    assert.equal((await submit(store, signer, other, p4)).status, 200);
    const reread = new WitnessStore(dir);
    assert.equal(reread.latest("LEDGER-1").body_hash, checkpointHash(other));
    assert.equal(reread.at("LEDGER-1", 2).body_hash, checkpointHash(other));
    assert.deepEqual(
      store.alarms({ ledgerId: "LEDGER-1" }).filter((a) => a.alarm === "recovery").map((a) => [a.by, a.rewound_from, a.rewound_to]),
      [["it", 2, 1]],
    );
  });
});
