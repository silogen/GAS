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
import { acceptCheckpoint, enroll, revokeKey } from "./core.js";
import { CHECKPOINT_KIND, checkpointBytes, checkpointHash } from "../shared/ledger_checkpoint.js";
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
