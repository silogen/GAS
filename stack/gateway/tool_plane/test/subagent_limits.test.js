// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker's limits on subagents (shared/subagent_limits.js): how many
// levels deep, how many running under one turn, and how many running in one
// work. They are enforced where the subagent's lease is minted, on the ledger.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { commitLineageStart, commitTurnChild, retireLeaseCone } from "../broker.js";
import { mintTurnChild } from "../turn_lease.js";

async function withWork(fn) {
  const dir = await mkdtemp(join(tmpdir(), "subagent-limits-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    await fn({ sink, work: () => startWork(sink) });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

let sessions = 0;
/** A new work-root, its session and that session's turn. */
function startWork(sink) {
  const env = { AXIS_SESSION: `parent-${++sessions}`, AXIS_USER: "alice", AXIS_NEW_WORK: "1" };
  const identity = new SessionIdentity(env);
  assert.equal(commitLineageStart(sink, { identity, env }).ok, true);
  return { root: identity.lineage.lease_id, turn: turnOf(sink, identity) };
}

/** A turn of a session presenting `lease` (or of `identity`). */
function turnOf(sink, identityOrLease) {
  const identity =
    typeof identityOrLease === "string"
      ? new SessionIdentity({ AXIS_SESSION: `sub-${++sessions}`, AXIS_USER: "alice", AXIS_LEASE_ID: identityOrLease })
      : identityOrLease;
  if (typeof identityOrLease === "string") assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  const r = mintTurnChild({
    sink, identity, turn: 1, env: {},
    envelopeSource: () => ({ envelope: "ExecuteLocal", category: null, approval: "allow", egress: [] }),
  });
  return r.lease.lease_id;
}

/** What delegate asks the broker for: a subagent's lease under `turn`. */
function subagent(sink, turn, env = {}) {
  return commitTurnChild(sink, {
    identity: { lineage: { lease_id: turn } }, envelope: "ExecuteLocal", approval: "allow",
    parent_lease_id: turn, subagent: true, env,
  });
}

test("a subagent's lease records its level, one below the nearest subagent above it, up to GAS_DELEGATE_DEPTH", async () => {
  await withWork(({ sink, work }) => {
    const { turn } = work();
    const one = subagent(sink, turn);
    assert.equal(one.minted, true);
    assert.equal(one.depth, 1);
    assert.equal(sink.leases().get(one.lease.lease_id).subagent_depth, 1);
    assert.equal(sink.leases().get(turn).subagent_depth, null, "a turn's lease is not a subagent's");

    const two = subagent(sink, turnOf(sink, one.lease.lease_id));
    assert.equal(two.depth, 2);
    const three = subagent(sink, turnOf(sink, two.lease.lease_id));
    assert.equal(three.depth, 3);

    const deeper = turnOf(sink, three.lease.lease_id);
    const refused = subagent(sink, deeper);
    assert.deepEqual([refused.minted, refused.reason, refused.depth, refused.lease], [false, "subagent_depth", 4, null]);
    assert.equal(sink.leases().cone(deeper).length, 1, "nothing was minted under the turn");
    assert.equal(subagent(sink, deeper, { GAS_DELEGATE_DEPTH: "4" }).depth, 4);
  });
});

test("a turn may have GAS_DELEGATE_MAX_CHILDREN subagents running; one that is revoked frees its place", async () => {
  await withWork(({ sink, work }) => {
    const { turn } = work();
    const env = { GAS_DELEGATE_MAX_CHILDREN: "2" };
    const first = subagent(sink, turn, env);
    assert.equal(subagent(sink, turn, env).minted, true);
    const third = subagent(sink, turn, env);
    assert.deepEqual([third.minted, third.reason], [false, "subagent_fanout"]);
    assert.equal(third.limits.children, 2);

    retireLeaseCone(sink, first.lease.lease_id);
    assert.equal(subagent(sink, turn, env).minted, true);
  });
});

test("a work may have GAS_DELEGATE_MAX_LIVE subagents running at any level; another work is not counted", async () => {
  await withWork(({ sink, work }) => {
    const { turn } = work();
    const env = { GAS_DELEGATE_MAX_LIVE: "2" };
    const one = subagent(sink, turn, env);
    assert.equal(subagent(sink, turnOf(sink, one.lease.lease_id), env).minted, true);
    const third = subagent(sink, turn, env);
    assert.deepEqual([third.minted, third.reason], [false, "subagent_limit"]);

    assert.equal(subagent(sink, work().turn, env).minted, true, "another work has its own count");
    retireLeaseCone(sink, one.lease.lease_id);
    assert.equal(subagent(sink, turn, env).minted, true, "revoking a subagent revokes its own and frees both places");
  });
});

test("a subagent's lease expires at its ttl_sec, and one past it no longer counts: its gateway died", async () => {
  await withWork(async ({ sink, work }) => {
    const { turn } = work();
    const env = { GAS_DELEGATE_MAX_CHILDREN: "1" };
    const orphan = commitTurnChild(sink, {
      identity: { lineage: { lease_id: turn } }, envelope: "ExecuteLocal", approval: "allow",
      parent_lease_id: turn, subagent: true, ttl_sec: 1, env,
    });
    assert.ok(sink.leases().get(orphan.lease.lease_id).expiry <= Date.now() / 1000 + 1.5);
    assert.equal(subagent(sink, turn, env).reason, "subagent_fanout");
    await new Promise((r) => setTimeout(r, 1200));
    assert.equal(subagent(sink, turn, env).minted, true);
    assert.equal(sink.leases().evaluateExpiry(orphan.lease.lease_id).state, "EXPIRED");
  });
});

test("a lease minted without the subagent flag is neither counted nor limited", async () => {
  await withWork(({ sink, work }) => {
    const { turn } = work();
    const env = { GAS_DELEGATE_MAX_CHILDREN: "1" };
    assert.equal(subagent(sink, turn, env).minted, true);
    const plain = commitTurnChild(sink, {
      identity: { lineage: { lease_id: turn } }, envelope: "ExecuteLocal", approval: "allow", parent_lease_id: turn, env,
    });
    assert.equal(plain.minted, true);
    assert.equal(plain.depth, null);
    assert.equal(sink.leases().get(plain.lease.lease_id).subagent_depth, null);
  });
});
