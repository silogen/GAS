// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Merkle trees over ledger rows, as RFC 9162 (Certificate Transparency 2.0)
// defines them: leaf = SHA-256(0x00 ‖ bytes), node = SHA-256(0x01 ‖ left ‖ right),
// and n leaves split at the largest power of two below n.
//
// A checkpoint carries (size, root) per log. A consistency proof between two
// sizes shows the first m leaves are unchanged in the larger tree, so a witness
// can hold hashes only and still refuse a rewritten or truncated history.
//
// TileStore keeps every complete, aligned subtree hash in SQLite. Those never
// change once written, so roots and proofs for any size up to the current one
// are a few lookups. Tiles are a cache, not evidence: startup verification
// recomputes roots from the rows (streamingRoot) and rebuilds tiles that
// disagree.

import { createHash } from "node:crypto";

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

export const EMPTY_ROOT = createHash("sha256").update(Buffer.alloc(0)).digest();

function toBuffer(bytes) {
  if (Buffer.isBuffer(bytes)) return bytes;
  if (bytes instanceof Uint8Array) return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return Buffer.from(String(bytes), "utf8");
}

export function leafHash(bytes) {
  return createHash("sha256").update(LEAF_PREFIX).update(toBuffer(bytes)).digest();
}

export function nodeHash(left, right) {
  return createHash("sha256").update(NODE_PREFIX).update(left).update(right).digest();
}

/** Largest power of two strictly below n (n ≥ 2). */
export function splitPoint(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function isPowerOfTwo(n) {
  if (!(n >= 1)) return false;
  let k = 1;
  while (k < n) k *= 2;
  return k === n;
}

const half = (n) => Math.floor(n / 2);
const odd = (n) => n % 2 === 1;

/**
 * MTH over leaves [start, end). `tile(level, idx)` returns the hash of the
 * complete subtree of 2^level leaves starting at idx·2^level.
 */
export function subtreeHash(tile, start, end) {
  const len = end - start;
  if (!(len >= 1)) throw new Error(`merkle: empty range [${start}, ${end})`);
  if (len === 1) return tile(0, start);
  if (isPowerOfTwo(len) && start % len === 0) return tile(Math.log2(len), start / len);
  const k = splitPoint(len);
  return nodeHash(subtreeHash(tile, start, start + k), subtreeHash(tile, start + k, end));
}

export function treeRoot(tile, n) {
  return n === 0 ? EMPTY_ROOT : subtreeHash(tile, 0, n);
}

/** RFC 9162 §2.1.4.1 PROOF(m, D[n]). Empty for m = 0 or m = n. */
export function consistencyProof(tile, m, n) {
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 0 || m > n) {
    throw new Error(`merkle: consistency proof needs 0 ≤ m ≤ n, got m=${m} n=${n}`);
  }
  const out = [];
  if (m === 0 || m === n) return out;
  subproof(tile, m, 0, n, true, out);
  return out;
}

function subproof(tile, m, start, end, complete, out) {
  const n = end - start;
  if (m === n) {
    if (!complete) out.push(subtreeHash(tile, start, end));
    return;
  }
  const k = splitPoint(n);
  if (m <= k) {
    subproof(tile, m, start, start + k, complete, out);
    out.push(subtreeHash(tile, start + k, end));
  } else {
    subproof(tile, m - k, start + k, end, false, out);
    out.push(subtreeHash(tile, start, start + k));
  }
}

/**
 * RFC 9162 §2.1.4.2. True when `proof` shows the tree of size m with root
 * rootM is a prefix of the tree of size n with root rootN. A tree is always
 * consistent with the empty tree; equal sizes need equal roots.
 */
export function verifyConsistency(m, rootM, n, rootN, proof) {
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 0 || n < m) return false;
  if (!Array.isArray(proof)) return false;
  if (m === 0) return proof.length === 0;
  if (m === n) return proof.length === 0 && Buffer.compare(rootM, rootN) === 0;
  if (proof.length === 0) return false;
  const path = isPowerOfTwo(m) ? [rootM, ...proof] : proof;
  let fn = m - 1;
  let sn = n - 1;
  while (odd(fn)) {
    fn = half(fn);
    sn = half(sn);
  }
  let fr = path[0];
  let sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (odd(fn) || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (!odd(fn) && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return Buffer.compare(fr, rootM) === 0 && Buffer.compare(sr, rootN) === 0 && sn === 0;
}

/** Root of an iterable of leaf hashes in O(log n) memory, independent of tiles. */
export function streamingRoot(leafHashes) {
  const stack = [];
  let size = 0;
  for (const h of leafHashes) {
    let node = { hash: h, width: 1 };
    while (stack.length && stack[stack.length - 1].width === node.width) {
      const left = stack.pop();
      node = { hash: nodeHash(left.hash, node.hash), width: left.width * 2 };
    }
    stack.push(node);
    size += 1;
  }
  if (size === 0) return { size: 0, root: EMPTY_ROOT };
  let root = stack[stack.length - 1].hash;
  for (let i = stack.length - 2; i >= 0; i -= 1) root = nodeHash(stack[i].hash, root);
  return { size, root };
}

/** In-memory tiles over a leaf-hash array (tests, small trees). */
export function memoryTiles(leafHashes) {
  const cache = new Map();
  const tile = (level, idx) => {
    const key = `${level}:${idx}`;
    const hit = cache.get(key);
    if (hit) return hit;
    const h = level === 0 ? leafHashes[idx] : nodeHash(tile(level - 1, 2 * idx), tile(level - 1, 2 * idx + 1));
    if (!h) throw new Error(`merkle: no tile ${key}`);
    cache.set(key, h);
    return h;
  };
  return tile;
}

export function migrateTiles(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS merkle_tiles (
      log    TEXT NOT NULL,
      level  INTEGER NOT NULL,
      idx    INTEGER NOT NULL,
      hash   BLOB NOT NULL,
      PRIMARY KEY (log, level, idx)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS merkle_state (
      log       TEXT PRIMARY KEY,
      size      INTEGER NOT NULL,
      last_key  INTEGER NOT NULL
    );
  `);
}

/** Complete subtree hashes per log, persisted beside the rows they cover. */
export class TileStore {
  #getTile;
  #putTile;
  #getState;
  #putState;
  #clearTiles;
  #clearState;

  constructor(db) {
    migrateTiles(db);
    this.#getTile = db.prepare("SELECT hash FROM merkle_tiles WHERE log = ? AND level = ? AND idx = ?");
    this.#putTile = db.prepare(
      "INSERT OR REPLACE INTO merkle_tiles (log, level, idx, hash) VALUES (?, ?, ?, ?)",
    );
    this.#getState = db.prepare("SELECT size, last_key FROM merkle_state WHERE log = ?");
    this.#putState = db.prepare(
      "INSERT OR REPLACE INTO merkle_state (log, size, last_key) VALUES (?, ?, ?)",
    );
    this.#clearTiles = db.prepare("DELETE FROM merkle_tiles WHERE log = ?");
    this.#clearState = db.prepare("DELETE FROM merkle_state WHERE log = ?");
  }

  state(log) {
    const row = this.#getState.get(log);
    return { size: row?.size ?? 0, last_key: row?.last_key ?? 0 };
  }

  /** Append leaves in order. Run inside a write transaction. */
  append(log, items) {
    let { size, last_key } = this.state(log);
    for (const { key, leaf } of items) {
      let level = 0;
      let idx = size;
      let hash = leafHash(leaf);
      this.#putTile.run(log, level, idx, hash);
      while (odd(idx)) {
        const left = this.tile(log, level, idx - 1);
        hash = nodeHash(left, hash);
        level += 1;
        idx = half(idx);
        this.#putTile.run(log, level, idx, hash);
      }
      size += 1;
      last_key = key;
    }
    this.#putState.run(log, size, last_key);
    return { size, last_key };
  }

  tile(log, level, idx) {
    const row = this.#getTile.get(log, level, idx);
    if (!row) throw new Error(`merkle: missing tile ${log}/${level}/${idx}`);
    return Buffer.from(row.hash);
  }

  tiles(log) {
    return (level, idx) => this.tile(log, level, idx);
  }

  root(log, n = this.state(log).size) {
    return treeRoot(this.tiles(log), n);
  }

  proof(log, m, n) {
    return consistencyProof(this.tiles(log), m, n);
  }

  reset(log) {
    this.#clearTiles.run(log);
    this.#clearState.run(log);
  }
}
