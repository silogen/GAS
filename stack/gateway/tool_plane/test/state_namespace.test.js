// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import Database from "better-sqlite3";

import { LeaseAuthority, LEASE_OP } from "../../../shared/lease_authority.js";
import {
  ENVELOPE_CODE,
  audienceInCone,
  declareEnvelope,
  ensureLeaseWorkspace,
  inboxPath,
  migrateEnvelopes,
  resolveInWorkspace,
  stateRootFromAuditDb,
  tmpPath,
  workspacePath,
} from "../../../shared/state_namespace.js";

test("state root is a sibling of AUDIT_DB unless AXIS_STATE_ROOT is set", () => {
  const db = join(tmpdir(), "axis-audit.db");
  assert.equal(stateRootFromAuditDb(db, {}), join(tmpdir(), "axis-audit.state"));
  const override = join(tmpdir(), "lease-state");
  assert.equal(stateRootFromAuditDb(db, { AXIS_STATE_ROOT: override }), resolve(override));
});

test("a lease's TMPDIR is AXIS's {tmpdir}, <lease>/.axis-tmp, which the gateway never creates", async () => {
  const dir = await mkdtemp(join(tmpdir(), "m1-tmp-"));
  try {
    const ws = ensureLeaseWorkspace(dir, "L-A");
    assert.equal(tmpPath(dir, "L-A"), join(ws, ".axis-tmp"));
    assert.equal(existsSync(join(ws, ".axis-tmp")), false);
    assert.equal(tmpPath(dir, "../L-A"), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("resolveInWorkspace does not name a sibling lease path", async () => {
  const dir = await mkdtemp(join(tmpdir(), "m1-resolve-"));
  try {
    const a = ensureLeaseWorkspace(dir, "L-A");
    const b = ensureLeaseWorkspace(dir, "L-B");
    await writeFile(join(a, "memory.db"), "A-SECRET");
    const inside = resolveInWorkspace(a, "memory.db");
    assert.equal(inside.ok, true);
    assert.equal(inside.path, join(a, "memory.db"));
    const escape = resolveInWorkspace(b, join("..", "L-A", "memory.db"));
    assert.equal(escape.ok, false);
    assert.equal(escape.code, ENVELOPE_CODE.not_nameable);
    assert.equal(existsSync(join(b, "memory.db")), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("envelope audience must be a subset of the writer's cone", async () => {
  const dir = await mkdtemp(join(tmpdir(), "m1-cone-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    const store = new LeaseAuthority(db);
    store.apply({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
    store.apply({
      command_id: "mint:L-A-child",
      op: LEASE_OP.mint,
      lease_id: "L-A-child",
      parent_lease_id: "L-A",
    });
    store.apply({ command_id: "mint:L-B", op: LEASE_OP.mint, lease_id: "L-B" });
    const coneA = store.cone("L-A");
    assert.equal(audienceInCone(coneA, ["L-A"]), true);
    assert.equal(audienceInCone(coneA, ["L-A-child"]), true);
    assert.equal(audienceInCone(coneA, ["L-B"]), false);
    const coneChild = store.cone("L-A-child");
    assert.equal(audienceInCone(coneChild, ["L-A"]), false);
    assert.equal(audienceInCone(coneChild, ["L-A-child"]), true);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("declareEnvelope: sibling share refuses; child share projects into inbox", async () => {
  const dir = await mkdtemp(join(tmpdir(), "m1-env-"));
  const db = new Database(join(dir, "audit.db"));
  try {
    migrateEnvelopes(db);
    const store = new LeaseAuthority(db);
    store.apply({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
    store.apply({
      command_id: "mint:L-A-child",
      op: LEASE_OP.mint,
      lease_id: "L-A-child",
      parent_lease_id: "L-A",
    });
    store.apply({ command_id: "mint:L-B", op: LEASE_OP.mint, lease_id: "L-B" });
    const a = ensureLeaseWorkspace(dir, "L-A");
    await writeFile(join(a, "memory.db"), "A-SECRET");

    const sibling = declareEnvelope({
      db,
      cone: store.cone("L-A"),
      stateRoot: dir,
      writer_lease_id: "L-A",
      name: "memory.db",
      audience: ["L-B"],
    });
    assert.equal(sibling.ok, false);
    assert.equal(sibling.code, ENVELOPE_CODE.cross_lease_state);
    assert.equal(existsSync(join(inboxPath(dir, "L-B"), "memory.db")), false);

    const child = declareEnvelope({
      db,
      cone: store.cone("L-A"),
      stateRoot: dir,
      writer_lease_id: "L-A",
      name: "memory.db",
      audience: ["L-A-child"],
    });
    assert.equal(child.ok, true);
    const envRow = db
      .prepare("SELECT campaign_id FROM envelopes WHERE writer_lease_id = 'L-A' AND name = 'memory.db'")
      .get();
    assert.equal(envRow.campaign_id, "L-A");
    const projected = await readFile(join(inboxPath(dir, "L-A-child"), "memory.db"), "utf8");
    assert.equal(projected, "A-SECRET");
    assert.equal(workspacePath(dir, "L-B") !== workspacePath(dir, "L-A"), true);

    const up = declareEnvelope({
      db,
      cone: store.cone("L-A-child"),
      stateRoot: dir,
      writer_lease_id: "L-A-child",
      name: "poison.db",
      audience: ["L-A"],
    });
    assert.equal(up.ok, false);
    assert.equal(up.code, ENVELOPE_CODE.cross_lease_state);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});
