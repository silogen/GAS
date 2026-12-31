// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import {
  LeaseAuthority,
  LEASE_END,
  LEASE_OP,
  LEASE_STATE,
  authorityRevokeId,
  endCommandId,
} from "../../../shared/lease_authority.js";
import {
  killInFlight,
  registerInFlight,
  resetInFlight,
  startStopWatcher,
  unregisterInFlight,
  inFlightCount,
} from "../../../shared/in_flight.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { retireLeaseCone, retireTurnCone } from "../broker.js";

async function withSink(fn) {
  const dir = await mkdtemp(join(tmpdir(), "in-flight-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    await fn(sink);
  } finally {
    resetInFlight();
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function mint(sink, lease_id, parent_lease_id = null) {
  const r = sink.applyLeaseCommand({ command_id: `mint:${lease_id}`, op: LEASE_OP.mint, lease_id, parent_lease_id });
  assert.equal(r.ok, true, r.error || r.code);
}

function revoke(sink, lease_id, command_id) {
  const r = sink.applyLeaseCommand({ command_id, op: LEASE_OP.revoke, lease_id });
  assert.equal(r.ok, true, r.error || r.code);
}

const settle = () => new Promise((done) => setTimeout(done, 80));

test("killInFlight aborts only the named cone, not other leases", () => {
  resetInFlight();
  const killed = [];
  const a = registerInFlight({
    lease_id: "L1",
    campaign_id: "L1",
    kill: () => killed.push("L1"),
  });
  registerInFlight({
    lease_id: "L2",
    campaign_id: "L2",
    kill: () => killed.push("L2"),
  });
  assert.equal(killInFlight(["L1"]), 1);
  assert.deepEqual(killed, ["L1"]);
  assert.equal(inFlightCount(), 1);
  unregisterInFlight(a);
  resetInFlight();
  assert.equal(inFlightCount(), 0);
});

test("expireDueAll then killInFlight stops the expired cone", async () => {
  resetInFlight();
  const dir = await mkdtemp(join(tmpdir(), "in-flight-"));
  const db = new Database(join(dir, "audit.db"));
  let now = 1_000;
  try {
    const store = new LeaseAuthority(db, { clock: () => now, ttlSec: 10 });
    store.apply({
      command_id: "mint:L1",
      op: LEASE_OP.mint,
      lease_id: "L1",
    });
    let killed = 0;
    registerInFlight({
      lease_id: "L1",
      campaign_id: "L1",
      kill: () => {
        killed += 1;
      },
    });
    now = 1_020;
    const ids = store.expireDueAll();
    assert.ok(ids.includes("L1"));
    assert.equal(store.get("L1").state, LEASE_STATE.EXPIRED);
    assert.equal(killInFlight(ids), 1);
    assert.equal(killed, 1);
  } finally {
    resetInFlight();
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("stoppedAmong names a lease stopped, or under one, and never one that ended as work ends", async () => {
  await withSink(async (sink) => {
    mint(sink, "W");
    for (const id of ["TURN", "STOP", "AUTH", "GONE"]) mint(sink, id, "W");
    mint(sink, "UNDER", "STOP");
    mint(sink, "SUB", "TURN");
    const all = ["W", "TURN", "SUB", "STOP", "UNDER", "AUTH", "GONE", "NOPE"];
    assert.deepEqual(sink.leases().stoppedAmong(all), []);

    retireTurnCone(sink, "TURN", []);
    revoke(sink, "AUTH", authorityRevokeId("AUTH"));
    revoke(sink, "GONE", endCommandId(LEASE_END.withdrawn, "GONE"));
    assert.deepEqual(sink.leases().stoppedAmong(all), [], "a turn's end, an authority change and a lease no longer granted are not stops");

    // An operator's revoke (scripts/revoke_lease.mjs): its cone ends with it.
    retireLeaseCone(sink, "STOP");
    assert.equal(sink.leases().endedNormally("UNDER"), true, "UNDER's own end is a cascade");
    assert.deepEqual(sink.leases().stoppedAmong(all), ["STOP", "UNDER"]);

    retireLeaseCone(sink, "W");
    assert.deepEqual(sink.leases().stoppedAmong(all).sort(), all.filter((id) => id !== "NOPE").sort());
  });
});

test("stoppedAmong names a lease under one past its deadline before anything marks it EXPIRED", async () => {
  const dir = await mkdtemp(join(tmpdir(), "in-flight-"));
  const db = new Database(join(dir, "audit.db"));
  let now = 1_000;
  try {
    const store = new LeaseAuthority(db, { clock: () => now, ttlSec: 10 });
    store.apply({ command_id: "mint:W", op: LEASE_OP.mint, lease_id: "W" });
    store.apply({ command_id: "mint:T", op: LEASE_OP.mint, lease_id: "T", parent_lease_id: "W" });
    assert.deepEqual(store.stoppedAmong(["T"]), []);
    now = 1_020;
    assert.equal(store.get("W").state, LEASE_STATE.ACTIVE);
    assert.deepEqual(store.stoppedAmong(["T"]), ["T"]);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("the stop watcher kills a call whose lease was stopped and lets one whose turn ended finish", async () => {
  await withSink(async (sink) => {
    mint(sink, "W");
    mint(sink, "STOP", "W");
    mint(sink, "TURN", "W");
    const killed = [];
    for (const lease_id of ["STOP", "TURN"]) registerInFlight({ lease_id, campaign_id: "W", kill: () => killed.push(lease_id) });
    const stop = startStopWatcher(() => sink.leases(), { intervalMs: 10 });
    try {
      retireTurnCone(sink, "TURN", []);
      retireLeaseCone(sink, "STOP");
      await settle();
      assert.deepEqual(killed, ["STOP"]);
      assert.equal(inFlightCount(), 1, "the call whose turn ended runs on");
    } finally {
      stop();
    }
  });
});
