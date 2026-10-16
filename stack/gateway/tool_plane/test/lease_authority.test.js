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
  LEASE_CODE,
  LEASE_OP,
  LEASE_STATE,
  walkForPublish,
} from "../../../shared/lease_authority.js";

async function withStore(fn) {
  const dir = await mkdtemp(join(tmpdir(), "lease-auth-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    const store = new LeaseAuthority(db);
    await fn(store, db);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function mint(store, id, parent, command_id) {
  return store.apply({
    command_id: command_id || `mint:${id}`,
    op: LEASE_OP.mint,
    lease_id: id,
    parent_lease_id: parent ?? null,
  });
}

test("lease snapshot carries id/parent/epoch/state + envelope/policy_digest; new mint is ACTIVE epoch 1", async () => {
  await withStore((store) => {
    const r = mint(store, "L1");
    assert.equal(r.ok, true);
    assert.deepEqual(r.lease, {
      lease_id: "L1",
      parent_lease_id: null,
      campaign_id: "L1",
      lease_epoch: 1,
      state: LEASE_STATE.ACTIVE,
      envelope: null,
      policy_digest: null,
      egress: [],
      cred_ref: null,
    });
  });
});

test("mint persists egress claim + cred_ref; empty egress is []", async () => {
  await withStore((store) => {
    const r = store.apply({
      command_id: "mint:LP",
      op: LEASE_OP.mint,
      lease_id: "LP",
      envelope: "WriteCapable",
      egress: [{ audience: "github", scopes: ["repo.push"] }],
      cred_ref: "cred://github/pending",
    });
    assert.equal(r.ok, true);
    assert.deepEqual(r.lease.egress, [{ audience: "github", scopes: ["repo.push"] }]);
    assert.equal(r.lease.cred_ref, "cred://github/pending");
    assert.deepEqual(store.get("LP").egress, [{ audience: "github", scopes: ["repo.push"] }]);
  });
});

test("mint persists envelope + policy_digest on the lease row", async () => {
  await withStore((store) => {
    const r = store.apply({
      command_id: "mint:LE",
      op: LEASE_OP.mint,
      lease_id: "LE",
      parent_lease_id: null,
      envelope: "ReadOnly",
      policy_digest: "sha256:deadbeef",
    });
    assert.equal(r.ok, true);
    assert.equal(r.lease.envelope, "ReadOnly");
    assert.equal(r.lease.policy_digest, "sha256:deadbeef");
    assert.equal(store.get("LE").envelope, "ReadOnly");
  });
});

test("mint replay with a different envelope is a fail-closed conflict", async () => {
  await withStore((store) => {
    const first = store.apply({
      command_id: "mint:LC",
      op: LEASE_OP.mint,
      lease_id: "LC",
      envelope: "ReadOnly",
    });
    assert.equal(first.ok, true);
    const replay = store.apply({
      command_id: "mint:LC",
      op: LEASE_OP.mint,
      lease_id: "LC",
      envelope: "WriteCapable",
    });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, LEASE_CODE.conflict);
  });
});

test("campaign_id is the root, written at mint, inherited by children, never updated", async () => {
  await withStore((store, db) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    mint(store, "L3", "L2");
    assert.equal(store.get("L1").campaign_id, "L1");
    assert.equal(store.get("L2").campaign_id, "L1");
    assert.equal(store.get("L3").campaign_id, "L1");
    store.apply({ command_id: "rev", op: LEASE_OP.revoke, lease_id: "L2" });
    assert.equal(store.get("L2").campaign_id, "L1");
    assert.equal(store.get("L3").campaign_id, "L1");
    const drifted = db.prepare(`
      WITH RECURSIVE walk(lease_id, root) AS (
        SELECT lease_id, lease_id FROM leases WHERE parent_lease_id IS NULL
        UNION ALL
        SELECT l.lease_id, w.root FROM leases l JOIN walk w ON l.parent_lease_id = w.lease_id
      )
      SELECT l.lease_id FROM leases l JOIN walk w ON w.lease_id = l.lease_id
      WHERE l.campaign_id IS NOT w.root
    `).all();
    assert.deepEqual(drifted, []);
    const cmdCamps = db.prepare("SELECT DISTINCT campaign_id AS c FROM lease_commands").all().map((r) => r.c);
    const histCamps = db.prepare("SELECT DISTINCT campaign_id AS c FROM authority_history").all().map((r) => r.c);
    assert.deepEqual(cmdCamps, ["L1"]);
    assert.deepEqual(histCamps, ["L1"]);
  });
});

test("mint under a drifted parent campaign_id is campaign_drift, not inherited", async () => {
  await withStore((store, db) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    db.prepare("UPDATE leases SET campaign_id = 'L-LIE' WHERE lease_id = 'L2'").run();
    const child = mint(store, "L3", "L2");
    assert.equal(child.ok, false);
    assert.equal(child.code, LEASE_CODE.campaign_drift);
    assert.equal(store.get("L3"), null);
  });
});

test("mint replay of the same command_id does not conflict", async () => {
  await withStore((store) => {
    assert.equal(mint(store, "L1").ok, true);
    const replay = mint(store, "L1");
    assert.equal(replay.ok, true);
    assert.equal(replay.replay, true);
    assert.equal(replay.lease.lease_epoch, 1);
  });
});

test("same lease_id different command_id is not idempotent", async () => {
  await withStore((store) => {
    assert.equal(mint(store, "L1", null, "cmd-a").ok, true);
    const second = mint(store, "L1", null, "cmd-b");
    assert.equal(second.ok, false);
    assert.equal(second.code, LEASE_CODE.conflict);
  });
});

test("same command_id different parent is fail-closed", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2");
    assert.equal(mint(store, "L3", "L1", "mint-child").ok, true);
    const clash = mint(store, "L3", "L2", "mint-child");
    assert.equal(clash.ok, false);
    assert.equal(clash.code, LEASE_CODE.conflict);
    assert.equal(store.get("L3").parent_lease_id, "L1");
  });
});

test("authority_change bumps epoch; replay of the same command_id does not", async () => {
  await withStore((store) => {
    mint(store, "L1");
    const cmd = {
      command_id: "bump-1",
      op: LEASE_OP.authority_change,
      lease_id: "L1",
      expected_epoch: 1,
    };
    const once = store.apply(cmd);
    assert.equal(once.ok, true);
    assert.equal(once.lease.lease_epoch, 2);
    assert.equal(once.lease.state, LEASE_STATE.ACTIVE);
    const twice = store.apply(cmd);
    assert.equal(twice.ok, true);
    assert.equal(twice.replay, true);
    assert.equal(twice.lease.lease_epoch, 2);
  });
});

test("renew CAS fails on stale expected_epoch", async () => {
  await withStore((store) => {
    mint(store, "L1");
    store.apply({
      command_id: "bump-1",
      op: LEASE_OP.authority_change,
      lease_id: "L1",
      expected_epoch: 1,
    });
    const stale = store.apply({
      command_id: "renew-stale",
      op: LEASE_OP.renew,
      lease_id: "L1",
      expected_epoch: 1,
    });
    assert.equal(stale.ok, false);
    assert.equal(stale.code, LEASE_CODE.epoch_mismatch);
    const fresh = store.apply({
      command_id: "renew-fresh",
      op: LEASE_OP.renew,
      lease_id: "L1",
      expected_epoch: 2,
    });
    assert.equal(fresh.ok, true);
    assert.equal(fresh.lease.lease_epoch, 2);
  });
});

test("revoke(L2): L2 DRAINING, L3 renew fails, L4 sibling renews, epoch unchanged", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    mint(store, "L3", "L2");
    mint(store, "L4", "L1");

    const revoked = store.apply({
      command_id: "revoke-L2",
      op: LEASE_OP.revoke,
      lease_id: "L2",
    });
    assert.equal(revoked.ok, true);
    assert.equal(revoked.lease.state, LEASE_STATE.DRAINING);
    assert.equal(revoked.lease.lease_epoch, 1);

    const again = store.apply({
      command_id: "revoke-L2-again",
      op: LEASE_OP.revoke,
      lease_id: "L2",
    });
    assert.equal(again.ok, true);
    assert.equal(again.lease.state, LEASE_STATE.DRAINING);
    assert.equal(again.lease.lease_epoch, 1);

    const l3 = store.apply({
      command_id: "renew-L3",
      op: LEASE_OP.renew,
      lease_id: "L3",
      expected_epoch: 1,
    });
    assert.equal(l3.ok, false);
    assert.equal(l3.code, LEASE_CODE.parent_not_active);

    const childMint = mint(store, "L3b", "L2", "mint-L3b");
    assert.equal(childMint.ok, false);
    assert.equal(childMint.code, LEASE_CODE.parent_not_active);

    const l4 = store.apply({
      command_id: "renew-L4",
      op: LEASE_OP.renew,
      lease_id: "L4",
      expected_epoch: 1,
    });
    assert.equal(l4.ok, true);
    assert.equal(l4.lease.state, LEASE_STATE.ACTIVE);

    const l2self = store.apply({
      command_id: "renew-L2",
      op: LEASE_OP.renew,
      lease_id: "L2",
      expected_epoch: 1,
    });
    assert.equal(l2self.ok, false);
    assert.equal(l2self.code, LEASE_CODE.not_active);

    const walk = {
      L3: store.get("L3"),
      L2: store.get("L2"),
      L4: store.get("L4"),
      L1: store.get("L1"),
    };
    assert.equal(walk.L3.lease_id, "L3");
    assert.equal(walk.L3.parent_lease_id, "L2");
    assert.equal(walk.L2.state, LEASE_STATE.DRAINING);
    assert.equal(walk.L4.parent_lease_id, "L1");
    assert.equal(walk.L4.state, LEASE_STATE.ACTIVE);
    assert.equal(walk.L1.state, LEASE_STATE.ACTIVE);
    assert.equal(walk.L3.lease_epoch, 1);

    const coneL2 = new Set(store.cone("L2"));
    assert.ok(coneL2.has("L2"));
    assert.ok(coneL2.has("L3"));
    assert.equal(coneL2.has("L1"), false);
    assert.equal(coneL2.has("L4"), false);
    const coneL1 = new Set(store.cone("L1"));
    assert.ok(coneL1.has("L1"));
    assert.ok(coneL1.has("L2"));
    assert.ok(coneL1.has("L4"));
    assert.ok(coneL1.has("L3"));
  });
});

test("complete_drain is explicit DRAINING → REVOKED; not from ACTIVE", async () => {
  await withStore((store) => {
    mint(store, "L1");
    const tooSoon = store.apply({
      command_id: "drain-early",
      op: LEASE_OP.complete_drain,
      lease_id: "L1",
    });
    assert.equal(tooSoon.ok, false);
    assert.equal(tooSoon.code, LEASE_CODE.invalid_state);
    store.apply({ command_id: "rev", op: LEASE_OP.revoke, lease_id: "L1" });
    const done = store.apply({
      command_id: "drain",
      op: LEASE_OP.complete_drain,
      lease_id: "L1",
    });
    assert.equal(done.ok, true);
    assert.equal(done.lease.state, LEASE_STATE.REVOKED);
    assert.equal(done.lease.lease_epoch, 1);
  });
});

test("pre-D3 lease row is adopted as mint:lease_id replay; other command_id still conflicts", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lease-adopt-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    db.exec(`
      CREATE TABLE leases (
        lease_id TEXT PRIMARY KEY,
        parent_lease_id TEXT,
        lease_epoch INTEGER NOT NULL,
        created_at REAL NOT NULL,
        scope TEXT, budget TEXT, depth TEXT, expiry TEXT
      );
    `);
    db.prepare(
      `INSERT INTO leases (lease_id, parent_lease_id, lease_epoch, created_at)
       VALUES ('L1', NULL, 1, 1)`,
    ).run();
    const store = new LeaseAuthority(db);
    const replay = mint(store, "L1");
    assert.equal(replay.ok, true);
    assert.equal(replay.replay, true);
    assert.equal(store.get("L1").state, LEASE_STATE.ACTIVE);
    assert.equal(store.get("L1").campaign_id, "L1");
    const other = mint(store, "L1", null, "cmd-b");
    assert.equal(other.ok, false);
    assert.equal(other.code, LEASE_CODE.conflict);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("failed command_id replays the first result", async () => {
  await withStore((store) => {
    mint(store, "L1");
    const cmd = {
      command_id: "renew-drain",
      op: LEASE_OP.renew,
      lease_id: "L1",
      expected_epoch: 99,
    };
    const once = store.apply(cmd);
    assert.equal(once.ok, false);
    assert.equal(once.code, LEASE_CODE.epoch_mismatch);
    const twice = store.apply(cmd);
    assert.equal(twice.ok, false);
    assert.equal(twice.replay, true);
    assert.equal(twice.code, LEASE_CODE.epoch_mismatch);
  });
});

test("walkForPublish: missing row / cycle truncate; ancestors before self", async () => {
  await withStore((store, db) => {
    mint(store, "R");
    mint(store, "P", "R");
    mint(store, "W", "P");
    const get = (id) => store.get(id);
    const live = walkForPublish(get, "W");
    assert.equal(live.ok, true);
    assert.equal(live.reached_root, true);
    assert.equal(live.walked_depth, 3);

    const missing = walkForPublish(get, "NOPE");
    assert.equal(missing.ok, false);
    assert.equal(missing.reason, "writer_walk_truncated");
    assert.equal(missing.reached_root, false);

    store.apply({ command_id: "rev-W", op: LEASE_OP.revoke, lease_id: "W" });
    const self = walkForPublish(get, "W");
    assert.equal(self.ok, false);
    assert.equal(self.reason, "writer_lease_revoked");
    assert.equal(self.reached_root, true);

    store.apply({ command_id: "rev-P", op: LEASE_OP.revoke, lease_id: "P" });
    const parent = walkForPublish(get, "W");
    assert.equal(parent.ok, false);
    assert.equal(parent.reason, "writer_ancestor_revoked");

    db.prepare("UPDATE leases SET parent_lease_id = 'W' WHERE lease_id = 'R'").run();
    const cycle = walkForPublish(get, "W");
    assert.equal(cycle.ok, false);
    assert.equal(cycle.reason, "writer_walk_truncated");
    assert.equal(cycle.reached_root, false);
  });
});
