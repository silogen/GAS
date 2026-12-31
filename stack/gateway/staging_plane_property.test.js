// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Invariant I4 of turn staging: erasing every call on a local lease from a
// trace leaves the head as it was. Random traces over three host leases
// (ReadOnly local, ExecuteLocal local, ExecuteLocal publish), from fixed seeds.
// Along each trace, a lease brought up to another lease's work depends on it.

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { createStagingStore, sameFile, scanSelected } from "../shared/turn_staging.js";
import { createStagingPlane } from "./staging_plane.js";

const LEASES = {
  D: { project: "publish", envelope: "ExecuteLocal", label: "Development" },
  T: { project: "local", envelope: "ExecuteLocal", label: "Testing" },
  R: { project: "local", envelope: "ReadOnly", label: "Investigation" },
};
const FILES = ["a.txt", "b.txt", "src/c.js", "src/d.js"];
const SEEDS = 12;
const OPS = 24;

function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let x = Math.imul(s ^ (s >>> 15), 1 | s);
    x ^= x + Math.imul(x ^ (x >>> 7), 61 | x);
    return ((x ^ (x >>> 14)) >>> 0) / 4294967296;
  };
}

// Calls on D, T or R, each with up to two edits (a write, a removal, or a
// new file), and releases.
function trace(seed) {
  const r = rng(seed);
  const ops = [];
  for (let i = 0; i < OPS; i += 1) {
    const p = r();
    if (p < 0.1) {
      ops.push({ release: true });
      continue;
    }
    const lease = p < 0.5 ? "D" : p < 0.85 ? "T" : "R";
    const edits = [];
    for (let k = Math.floor(r() * 3); k > 0; k -= 1) {
      const q = r();
      const rel = q < 0.15 ? `new/n${i}-${k}.txt` : FILES[Math.floor(r() * FILES.length)];
      edits.push(q > 0.85 ? { rel, remove: true } : { rel, text: `${lease}${i}.${k}\n` });
    }
    ops.push({ lease, edits: lease === "R" ? [] : edits });
  }
  return ops;
}

// The head's manifest after `ops`; after each call on T, its copy holds the
// versions it was brought up to.
async function run(t, seed, ops) {
  const dir = mkdtempSync(join(tmpdir(), "gas-i4-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateRoot = join(dir, "state");
  const write = (lease, rel, text) => {
    const p = join(stateRoot, lease, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, text);
  };
  const depends = new Map();
  const plane = createStagingPlane({
    stateRoot,
    session: "s1",
    workRoot: () => "w1",
    currentTurn: () => 1,
    leaseInfo: (id) => LEASES[id] ?? null,
    publishRows: () => ["Development"],
    runApply: async () => assert.fail("host leases need no apply program"),
    authority: ({ fence }) => ({ ok: true, rule: null, digest: fence?.digest }),
    depend: ({ lease_id, sources }) => {
      const held = depends.get(lease_id) ?? new Set();
      for (const s of sources) held.add(s.lease_id);
      depends.set(lease_id, held);
      return { ok: true, recorded: sources.map((s) => s.lease_id) };
    },
  });
  const store = createStagingStore({ root: `${stateRoot}.staging`, work: "w1" });
  for (const l of Object.keys(LEASES)) for (const rel of FILES) write(l, rel, `${rel}\n`);
  for (const op of ops) {
    if (op.release) {
      await plane.release("D");
      continue;
    }
    assert.equal(await plane.beforeCall(op.lease), null);
    const open = plane.status().stagings.find((s) => !s.parked);
    for (const { lease_id } of store.stagedBy(store.get(open.id)).sources) {
      if (lease_id !== op.lease) assert.ok(depends.get(op.lease)?.has(lease_id), `seed ${seed}: ${op.lease} was brought up to ${lease_id}'s work without depending on it`);
    }
    for (const e of op.edits) {
      if (e.remove) rmSync(join(stateRoot, op.lease, e.rel), { force: true });
      else write(op.lease, e.rel, e.text);
    }
    await plane.afterCall(op.lease);
    if (op.lease === "T") {
      const tracked = store.tracked("T").files;
      const now = await scanSelected(join(stateRoot, "T"));
      for (const rel of Object.keys(tracked)) assert.ok(sameFile(tracked[rel], now[rel]), `seed ${seed}: T's ${rel} was not undone`);
    }
  }
  await plane.release("D");
  return Object.fromEntries(Object.entries(plane.head("w1").files).map(([rel, f]) => [rel, f.sha256]));
}

test("property: calls on local leases never change the head", async (t) => {
  for (let seed = 1; seed <= SEEDS; seed += 1) {
    const ops = trace(seed);
    const full = await run(t, seed, ops);
    const erased = await run(t, seed, ops.filter((op) => op.release || op.lease === "D"));
    assert.deepEqual(full, erased, `seed ${seed}`);
  }
});
