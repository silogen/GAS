// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import Database from "better-sqlite3";

import {
  EMPTY_ROOT,
  TileStore,
  consistencyProof,
  leafHash,
  memoryTiles,
  nodeHash,
  splitPoint,
  streamingRoot,
  treeRoot,
  verifyConsistency,
} from "./merkle.js";

// RFC 6962 / Trillian test leaves and the roots of their prefixes.
const CT_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"].map(
  (h) => Buffer.from(h, "hex"),
);
const CT_ROOTS = [
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
  "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
  "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
  "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];
const CT_PROOFS = [
  {
    m: 1,
    n: 8,
    proof: [
      "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
      "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
      "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
    ],
  },
  {
    m: 6,
    n: 8,
    proof: [
      "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
      "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
      "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    ],
  },
  {
    m: 2,
    n: 5,
    proof: [
      "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
      "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    ],
  },
];

/** RFC 9162 MTH, straight from the definition. */
function naiveRoot(leafHashes) {
  if (leafHashes.length === 0) return EMPTY_ROOT;
  if (leafHashes.length === 1) return leafHashes[0];
  const k = splitPoint(leafHashes.length);
  return nodeHash(naiveRoot(leafHashes.slice(0, k)), naiveRoot(leafHashes.slice(k)));
}

const hex = (b) => Buffer.from(b).toString("hex");
const leaves = (n) => Array.from({ length: n }, (_, i) => leafHash(`row-${i}`));

test("roots match the RFC 6962 test vectors", () => {
  const hashes = CT_LEAVES.map(leafHash);
  for (let n = 1; n <= 8; n += 1) {
    const tile = memoryTiles(hashes.slice(0, n));
    assert.equal(hex(treeRoot(tile, n)), CT_ROOTS[n - 1], `size ${n}`);
    assert.equal(hex(streamingRoot(hashes.slice(0, n)).root), CT_ROOTS[n - 1], `streaming size ${n}`);
  }
  assert.equal(hex(treeRoot(memoryTiles([]), 0)), hex(EMPTY_ROOT));
});

test("consistency proofs match the RFC 6962 test vectors and verify", () => {
  const hashes = CT_LEAVES.map(leafHash);
  const tile = memoryTiles(hashes);
  for (const v of CT_PROOFS) {
    const proof = consistencyProof(tile, v.m, v.n);
    assert.deepEqual(proof.map(hex), v.proof, `${v.m}→${v.n}`);
    const rootM = Buffer.from(CT_ROOTS[v.m - 1], "hex");
    const rootN = Buffer.from(CT_ROOTS[v.n - 1], "hex");
    assert.equal(verifyConsistency(v.m, rootM, v.n, rootN, proof), true);
  }
});

test("every prefix is provably consistent with every larger tree, and tampering fails", () => {
  const all = leaves(48);
  const tile = memoryTiles(all);
  for (let n = 1; n <= all.length; n += 1) {
    const rootN = naiveRoot(all.slice(0, n));
    assert.deepEqual(treeRoot(tile, n), rootN, `root ${n}`);
    for (let m = 0; m <= n; m += 1) {
      const rootM = naiveRoot(all.slice(0, m));
      const proof = consistencyProof(tile, m, n);
      assert.equal(verifyConsistency(m, rootM, n, rootN, proof), true, `${m}→${n}`);
      if (m > 0 && m < n) {
        const bent = proof.map((p, i) => (i === 0 ? leafHash("x") : p));
        assert.equal(verifyConsistency(m, rootM, n, rootN, bent), false, `bent ${m}→${n}`);
        assert.equal(verifyConsistency(m, leafHash("y"), n, rootN, proof), false, `wrong old root ${m}→${n}`);
        assert.equal(verifyConsistency(m, rootM, n, leafHash("z"), proof), false, `wrong new root ${m}→${n}`);
        assert.equal(verifyConsistency(m, rootM, n, rootN, proof.slice(0, -1)), false, `short ${m}→${n}`);
      }
    }
  }
});

test("a rewritten early leaf cannot be proven consistent with the old root", () => {
  const before = leaves(20);
  const after = [...before.slice(0, 5), leafHash("rewritten"), ...before.slice(6), ...leaves(30).slice(20)];
  const oldRoot = naiveRoot(before);
  const tile = memoryTiles(after);
  const proof = consistencyProof(tile, before.length, after.length);
  assert.equal(verifyConsistency(before.length, oldRoot, after.length, treeRoot(tile, after.length), proof), false);
});

test("a smaller tree is never consistent with a larger old one", () => {
  const all = leaves(10);
  assert.equal(verifyConsistency(10, naiveRoot(all), 7, naiveRoot(all.slice(0, 7)), []), false);
});

test("TileStore appends incrementally and matches the in-memory tree", () => {
  const db = new Database(":memory:");
  const store = new TileStore(db);
  const all = Array.from({ length: 37 }, (_, i) => `leaf-${i}`);
  const append = db.transaction((items) => store.append("events", items));
  append(all.slice(0, 5).map((leaf, i) => ({ key: i + 1, leaf })));
  append(all.slice(5, 22).map((leaf, i) => ({ key: i + 6, leaf })));
  append(all.slice(22).map((leaf, i) => ({ key: i + 23, leaf })));
  assert.deepEqual(store.state("events"), { size: 37, last_key: 37 });
  const hashes = all.map(leafHash);
  for (let n = 0; n <= all.length; n += 1) {
    assert.deepEqual(store.root("events", n), naiveRoot(hashes.slice(0, n)), `root ${n}`);
  }
  const proof = store.proof("events", 13, 37);
  assert.equal(verifyConsistency(13, naiveRoot(hashes.slice(0, 13)), 37, naiveRoot(hashes), proof), true);
  store.reset("events");
  assert.deepEqual(store.state("events"), { size: 0, last_key: 0 });
  db.close();
});
