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
  LEASE_OP,
  LEASE_STATE,
} from "../../../shared/lease_authority.js";
import {
  killInFlight,
  registerInFlight,
  resetInFlight,
  unregisterInFlight,
  inFlightCount,
} from "../../../shared/in_flight.js";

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
