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
  MAX_LINEAGE_DEPTH,
  walkForPublish,
  migrateLeaseAuthority,
} from "../../../shared/lease_authority.js";
import { liveLease } from "../../../broker/checks.js";

async function withStore(fn, opts = {}) {
  const dir = await mkdtemp(join(tmpdir(), "lease-auth-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    const store = new LeaseAuthority(db, opts);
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
    assert.equal(r.lease.lease_id, "L1");
    assert.equal(r.lease.parent_lease_id, null);
    assert.equal(r.lease.campaign_id, "L1");
    assert.equal(r.lease.lease_epoch, 1);
    assert.equal(r.lease.state, LEASE_STATE.ACTIVE);
    assert.equal(r.lease.envelope, null);
    assert.equal(r.lease.policy_digest, null);
    assert.deepEqual(r.lease.egress, []);
    assert.deepEqual(r.lease.axis, []);
    assert.equal(r.lease.cred_ref, null);
    assert.equal(typeof r.lease.expiry, "number");
    assert.ok(r.lease.expiry > Date.now() / 1000);
  });
});

test("mint persists the AXIS capability names, sorted; a mint without them replays as before", async () => {
  await withStore((store) => {
    const cmd = { command_id: "mint:LG", op: LEASE_OP.mint, lease_id: "LG", envelope: "ExecuteLocal", axis: ["rocm", "gpu", "rocm"] };
    const r = store.apply(cmd);
    assert.equal(r.ok, true);
    assert.deepEqual(r.lease.axis, ["gpu", "rocm"]);
    assert.deepEqual(store.get("LG").axis, ["gpu", "rocm"]);
    assert.equal(store.apply(cmd).replay, true);
    assert.equal(store.apply({ ...cmd, axis: ["rocm"] }).code, "conflict");
    const plain = { command_id: "mint:LN", op: LEASE_OP.mint, lease_id: "LN", envelope: "ExecuteLocal" };
    assert.equal(store.apply(plain).ok, true);
    assert.equal(store.apply({ ...plain, axis: [] }).replay, true);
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

test("a parent campaign_id edited outside the broker is state_mismatch, not inherited", async () => {
  await withStore((store, db) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    db.prepare("UPDATE leases SET campaign_id = 'L-LIE' WHERE lease_id = 'L2'").run();
    const child = mint(store, "L3", "L2");
    assert.equal(child.ok, false);
    assert.equal(child.code, LEASE_CODE.state_mismatch);
    assert.equal(store.get("L3"), null);
  });
});

test("mint under a parent whose campaign_id drifted before the log started is campaign_drift", async () => {
  const dir = await mkdtemp(join(tmpdir(), "lease-auth-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    migrateLeaseAuthority(db);
    const add = db.prepare(
      "INSERT INTO leases (lease_id, parent_lease_id, campaign_id, lease_epoch, created_at, state) VALUES (?, ?, ?, 1, ?, 'ACTIVE')",
    );
    add.run("L1", null, "L1", 1);
    add.run("L2", "L1", "L-LIE", 2);
    const store = new LeaseAuthority(db);
    const child = mint(store, "L3", "L2");
    assert.equal(child.ok, false);
    assert.equal(child.code, LEASE_CODE.campaign_drift);
    assert.equal(store.get("L3"), null);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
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

test("revoke(L1): a lease two levels down neither renews nor mints, though its parent is still ACTIVE", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    mint(store, "L3", "L2");
    mint(store, "X1");
    mint(store, "X2", "X1");
    assert.equal(store.apply({ command_id: "revoke-L1", op: LEASE_OP.revoke, lease_id: "L1" }).ok, true);
    assert.equal(store.get("L2").state, LEASE_STATE.ACTIVE, "a revoke marks only the lease it names");

    const sub = mint(store, "L3b", "L2", "mint-L3b");
    assert.equal(sub.ok, false);
    assert.equal(sub.code, LEASE_CODE.parent_not_active);
    assert.equal(sub.lease.lease_id, "L1", "the refusal names the revoked lease");
    assert.equal(store.get("L3b"), null);

    const deep = mint(store, "L4", "L3", "mint-L4");
    assert.equal(deep.code, LEASE_CODE.parent_not_active, "three levels down too");

    const renew = store.apply({ command_id: "renew-L3", op: LEASE_OP.renew, lease_id: "L3", expected_epoch: 1 });
    assert.equal(renew.ok, false);
    assert.equal(renew.code, LEASE_CODE.parent_not_active);

    assert.equal(mint(store, "X3", "X2", "mint-X3").ok, true, "another tree is untouched");
  });
});

test("a COMPLETING lease two levels up refuses new leases under it, and lets those below renew", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    mint(store, "L3", "L2");
    const busy = store.apply({ command_id: "complete-L1", op: LEASE_OP.complete, lease_id: "L1" });
    assert.equal(busy.lease.state, LEASE_STATE.COMPLETING);

    const sub = mint(store, "L3b", "L2", "mint-L3b");
    assert.equal(sub.code, LEASE_CODE.parent_not_active);
    const renew = store.apply({ command_id: "renew-L3", op: LEASE_OP.renew, lease_id: "L3", expected_epoch: 1 });
    assert.equal(renew.ok, true);
  });
});

test("a renew refused by a revoke further up records the lease that asked and names the stopped one", async () => {
  await withStore((store, db) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    mint(store, "L3", "L2");
    assert.equal(store.apply({ command_id: "auth-L3", op: LEASE_OP.authority_change, lease_id: "L3", expected_epoch: 1 }).ok, true);
    store.apply({ command_id: "revoke-L1", op: LEASE_OP.revoke, lease_id: "L1" });

    const renew = store.apply({ command_id: "renew-L3", op: LEASE_OP.renew, lease_id: "L3", expected_epoch: 2 });
    assert.equal(renew.code, LEASE_CODE.parent_not_active);
    assert.equal(renew.lease.lease_id, "L3");
    assert.equal(renew.stopped_lease_id, "L1");
    const rowOf = (id) => db.prepare("SELECT lease_id, resulting_state, resulting_epoch FROM lease_commands WHERE command_id = ?").get(id);
    assert.deepEqual(rowOf("renew-L3"), { lease_id: "L3", resulting_state: LEASE_STATE.ACTIVE, resulting_epoch: 2 });

    const direct = store.apply({ command_id: "renew-L2", op: LEASE_OP.renew, lease_id: "L2", expected_epoch: 1 });
    assert.equal(direct.lease.lease_id, "L2");
    assert.equal(direct.stopped_lease_id, "L1", "a stopped parent is named the same way");
  });
});

test("mint, renew and liveLease stop at the same chain length", async () => {
  await withStore((store) => {
    mint(store, "D0");
    for (let i = 1; i <= MAX_LINEAGE_DEPTH; i += 1) assert.equal(mint(store, `D${i}`, `D${i - 1}`).ok, true, `${i} above`);
    const last = `D${MAX_LINEAGE_DEPTH}`;
    assert.equal(liveLease({ leases: () => store }, last).ok, true);
    assert.equal(store.apply({ command_id: "renew-last", op: LEASE_OP.renew, lease_id: last, expected_epoch: 1 }).ok, true);

    const over = mint(store, "over", last);
    assert.equal(over.ok, false);
    assert.equal(over.code, LEASE_CODE.not_found);
    assert.match(over.error, /longer than 32/);
    assert.equal(store.get("over"), null);
  });
});

/** Leases written before the authority log, which adopts them as they are: chains no command would make. */
async function withAdopted(rows, fn) {
  const dir = await mkdtemp(join(tmpdir(), "lease-adopt-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    migrateLeaseAuthority(db);
    const insert = db.prepare("INSERT INTO leases (lease_id, parent_lease_id, campaign_id, lease_epoch, state, created_at) VALUES (?, ?, ?, 1, ?, ?)");
    for (const [id, parent, state = LEASE_STATE.ACTIVE] of rows) insert.run(id, parent, rows[0][0], state, Date.now() / 1000);
    await fn(new LeaseAuthority(db));
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("a chain already too long is refused on renew, as liveLease refuses it", async () => {
  const rows = [["D0", null]];
  for (let i = 1; i <= MAX_LINEAGE_DEPTH + 1; i += 1) rows.push([`D${i}`, `D${i - 1}`]);
  await withAdopted(rows, (store) => {
    const last = `D${MAX_LINEAGE_DEPTH + 1}`;
    assert.equal(liveLease({ leases: () => store }, last).reason, "lineage_too_deep");
    const renew = store.apply({ command_id: "renew-last", op: LEASE_OP.renew, lease_id: last, expected_epoch: 1 });
    assert.equal(renew.code, LEASE_CODE.not_found);
    assert.match(renew.error, /longer than 32/);
    assert.equal(renew.lease.lease_id, last);
  });
});

test("a chain that loops refuses mint and renew", async () => {
  await withAdopted([["L1", "L3"], ["L2", "L1"], ["L3", "L2"]], (store) => {
    const sub = mint(store, "L4", "L3");
    assert.equal(sub.code, LEASE_CODE.not_found);
    assert.equal(sub.error, "parent chain broken");
    assert.equal(store.get("L4"), null);
    const renew = store.apply({ command_id: "renew-L3", op: LEASE_OP.renew, lease_id: "L3", expected_epoch: 1 });
    assert.equal(renew.code, LEASE_CODE.not_found);
    assert.equal(renew.error, "parent chain broken");
  });
});

test("a COMPLETED lease two levels up refuses mint and renew", async () => {
  await withAdopted([["L1", null, LEASE_STATE.COMPLETED], ["L2", "L1"], ["L3", "L2"]], (store) => {
    const sub = mint(store, "L3b", "L2");
    assert.equal(sub.code, LEASE_CODE.lease_completed);
    assert.equal(sub.lease.lease_id, "L1");
    assert.equal(store.get("L3b"), null);
    const renew = store.apply({ command_id: "renew-L3", op: LEASE_OP.renew, lease_id: "L3", expected_epoch: 1 });
    assert.equal(renew.code, LEASE_CODE.lease_completed);
    assert.equal(renew.lease.lease_id, "L3");
    assert.equal(renew.stopped_lease_id, "L1");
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

test("cone() ends on a tampered parent cycle", async () => {
  await withStore((store, db) => {
    mint(store, "Rc");
    mint(store, "Pc", "Rc");
    mint(store, "Wc", "Pc");
    db.prepare("UPDATE leases SET parent_lease_id = 'Wc' WHERE lease_id = 'Rc'").run();
    assert.deepEqual(store.cone("Rc").sort(), ["Pc", "Rc", "Wc"]);
  });
});

test("child mint expiry is min(own, parent); root has a future expiry", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    const parent = store.get("L1");
    const child = store.get("L2");
    assert.ok(parent.expiry > Date.now() / 1000);
    assert.equal(typeof child.expiry, "number");
    assert.ok(child.expiry <= parent.expiry);
  });
});

test("complete live descendant → COMPLETING; child renews; idle cone joins COMPLETED", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    const busy = store.apply({
      command_id: "complete-busy",
      op: LEASE_OP.complete,
      lease_id: "L1",
    });
    assert.equal(busy.ok, true);
    assert.equal(busy.lease.state, LEASE_STATE.COMPLETING);
    const childMint = mint(store, "L2b", "L1", "mint-L2b");
    assert.equal(childMint.ok, false);
    assert.equal(childMint.code, LEASE_CODE.parent_not_active);
    const childRenew = store.apply({
      command_id: "renew-L2-completing",
      op: LEASE_OP.renew,
      lease_id: "L2",
      expected_epoch: 1,
    });
    assert.equal(childRenew.ok, true);
    const parentRenew = store.apply({
      command_id: "renew-L1-completing",
      op: LEASE_OP.renew,
      lease_id: "L1",
      expected_epoch: 1,
    });
    assert.equal(parentRenew.ok, false);
    assert.equal(parentRenew.code, LEASE_CODE.lease_completing);
    store.apply({ command_id: "rev-child", op: LEASE_OP.revoke, lease_id: "L2" });
    store.apply({
      command_id: "drain-child",
      op: LEASE_OP.complete_drain,
      lease_id: "L2",
    });
    assert.equal(store.get("L1").state, LEASE_STATE.COMPLETED);
    const renew = store.apply({
      command_id: "renew-done",
      op: LEASE_OP.renew,
      lease_id: "L1",
      expected_epoch: 1,
    });
    assert.equal(renew.ok, false);
    assert.equal(renew.code, LEASE_CODE.lease_completed);
    assert.notEqual(renew.code, LEASE_CODE.not_active);
  });
});

test("complete requires a root", async () => {
  await withStore((store) => {
    mint(store, "L1");
    mint(store, "L2", "L1");
    const child = store.apply({
      command_id: "complete-child",
      op: LEASE_OP.complete,
      lease_id: "L2",
    });
    assert.equal(child.ok, false);
    assert.equal(child.code, LEASE_CODE.invalid_op);
  });
});

test("sliding ttl: admit inside window; idle past ttl expires, not revoke", async () => {
  let now = 1_000;
  await withStore(
    (store) => {
      const minted = store.apply({
        command_id: "mint:Lttl",
        op: LEASE_OP.mint,
        lease_id: "Lttl",
      });
      assert.equal(minted.ok, true);
      now = 1_005;
      const renew = store.apply({
        command_id: "renew-in-window",
        op: LEASE_OP.renew,
        lease_id: "Lttl",
        expected_epoch: 1,
      });
      assert.equal(renew.ok, true);
      assert.equal(renew.lease.state, LEASE_STATE.ACTIVE);
      now = 1_020;
      const late = store.apply({
        command_id: "renew-late",
        op: LEASE_OP.renew,
        lease_id: "Lttl",
        expected_epoch: 1,
      });
      assert.equal(late.ok, false);
      assert.equal(late.code, LEASE_CODE.lease_expired);
      assert.notEqual(late.code, LEASE_CODE.not_active);
      assert.equal(store.get("Lttl").state, LEASE_STATE.EXPIRED);
    },
    { clock: () => now, ttlSec: 10 },
  );
});

test("legacy expiry=null first touch is now+ttl, not created_at+ttl", async () => {
  let now = 10_000;
  const dir = await mkdtemp(join(tmpdir(), "lease-legacy-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    mint(new LeaseAuthority(db, { clock: () => now, ttlSec: 10 }), "Llegacy");
    // A ledger from before expiry and the authority log, adopted as it stands.
    db.exec(`DELETE FROM authority_log; DELETE FROM ledger_meta WHERE key = 'l4_started';
             UPDATE leases SET expiry = NULL, created_at = 1 WHERE lease_id = 'Llegacy'`);
    const store = new LeaseAuthority(db, { clock: () => now, ttlSec: 10 });
    assert.equal(store.get("Llegacy").expiry, null);
    now = 10_000;
    store.touchRootExpiry("Llegacy");
    const touched = store.get("Llegacy");
    assert.equal(touched.state, LEASE_STATE.ACTIVE);
    assert.equal(touched.expiry, 10_010);
    now = 10_011;
    const late = store.evaluateExpiry("Llegacy");
    assert.equal(late.state, LEASE_STATE.EXPIRED);
    assert.equal(store.integrityReport().ok, true);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("nested ttl: child cannot outlive parent; expireDueAll expires the cone", async () => {
  let now = 1_000;
  await withStore(
    (store) => {
      mint(store, "Lroot");
      mint(store, "Lchild", "Lroot");
      assert.ok(store.get("Lchild").expiry <= store.get("Lroot").expiry);
      now = 1_020;
      const ids = store.expireDueAll();
      assert.ok(ids.includes("Lroot"));
      assert.ok(ids.includes("Lchild"));
      assert.equal(store.get("Lroot").state, LEASE_STATE.EXPIRED);
      assert.equal(store.get("Lchild").state, LEASE_STATE.EXPIRED);
    },
    { clock: () => now, ttlSec: 10 },
  );
});

test("a mint's principal uid is in its replay key only when it has one", async () => {
  await withStore((store, db) => {
    const asserted = { command_id: "mint:A", op: LEASE_OP.mint, lease_id: "A", principal_user: "alice" };
    assert.equal(store.apply(asserted).ok, true);
    assert.equal(store.apply(asserted).replay, true);
    const payload = db.prepare("SELECT payload FROM lease_commands WHERE command_id = 'mint:A'").get().payload;
    assert.equal(payload.includes("principal_uid"), false, "a mint without a uid is stored, and replays, as before");
    const kernel = { ...asserted, command_id: "mint:K", lease_id: "K", principal_uid: 1001, principal_source: "kernel" };
    assert.equal(store.apply(kernel).ok, true);
    assert.equal(store.apply(kernel).replay, true);
    assert.equal(store.apply({ ...kernel, principal_uid: 1002 }).code, LEASE_CODE.conflict);
    assert.equal(store.apply({ ...kernel, principal_uid: undefined, principal_source: undefined }).code, LEASE_CODE.conflict);
  });
});

test("a child that names its own user brings its own uid; one that names none inherits the root's", async () => {
  await withStore((store) => {
    store.apply({ command_id: "mint:R", op: LEASE_OP.mint, lease_id: "R", principal_user: "alice", principal_uid: 1001, principal_source: "kernel" });
    mint(store, "C", "R");
    store.apply({ command_id: "mint:P", op: LEASE_OP.mint, lease_id: "P", parent_lease_id: "R", principal_user: "gas-policy-probe" });
    assert.deepEqual([store.get("C").principal_user, store.get("C").principal_uid, store.get("C").principal_source], ["alice", 1001, "kernel"]);
    assert.deepEqual([store.get("P").principal_user, store.get("P").principal_uid, store.get("P").principal_source], ["gas-policy-probe", null, null]);
  });
});

test("listResumableRoots says when each root started, was last used and expires, the last used first", async () => {
  let now = 1_000;
  await withStore(
    (store) => {
      const root = (id) => store.apply({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, principal_user: "alice" });
      root("La");
      now = 1_010;
      root("Lb");
      mint(store, "Lchild", "Lb");
      now = 1_050;
      const listed = store.listResumableRoots({ user: "alice" });
      assert.deepEqual(
        listed.map(({ lease_id, started_at, last_active, expires_at }) => ({ lease_id, started_at, last_active, expires_at })),
        [
          { lease_id: "Lb", started_at: 1_010, last_active: 1_010, expires_at: 1_110 },
          { lease_id: "La", started_at: 1_000, last_active: 1_000, expires_at: 1_100 },
        ],
        "a child is no root of its own",
      );
      now = 1_105;
      assert.deepEqual(store.listResumableRoots({ user: "alice" }).map((c) => c.lease_id), ["Lb"], "an expired root is not resumable");
    },
    { clock: () => now, ttlSec: 100 },
  );
});

test("listResumableRoots is identity-scoped; empty user list is all stamped-or-not roots", async () => {
  await withStore((store) => {
    store.apply({
      command_id: "mint:La",
      op: LEASE_OP.mint,
      lease_id: "La",
      principal_user: "alice",
      principal_tenant: "t",
      principal_workspace: "/a",
    });
    store.apply({
      command_id: "mint:Lb",
      op: LEASE_OP.mint,
      lease_id: "Lb",
      principal_user: "bob",
      principal_tenant: "t",
      principal_workspace: "/a",
    });
    const alice = store.listResumableRoots({
      user: "alice",
      tenant: "t",
      workspace: "/a",
    });
    assert.deepEqual(
      alice.map((c) => c.lease_id),
      ["La"],
    );
    const bob = store.listResumableRoots({
      user: "bob",
      tenant: "t",
      workspace: "/a",
    });
    assert.deepEqual(
      bob.map((c) => c.lease_id),
      ["Lb"],
    );
  });
});
