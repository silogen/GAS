// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, rmdir, writeFile } from "node:fs/promises";
import { chmodSync, existsSync, lstatSync, statSync, symlinkSync } from "node:fs";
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

// Windows file symlinks need a privilege; a junction is a directory link
// lstat reports as a symlink and needs none.
const fileLinks = process.platform === "win32" ? { skip: "file symlinks need a privilege on Windows" } : {};
function dirLink(target, path) {
  symlinkSync(resolve(target), path, process.platform === "win32" ? "junction" : "dir");
}

async function shareFixture(prefix) {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  const db = new Database(join(dir, "audit.db"));
  migrateEnvelopes(db);
  const store = new LeaseAuthority(db);
  store.apply({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
  for (const child of ["L-A-c1", "L-A-c2"]) {
    store.apply({ command_id: `mint:${child}`, op: LEASE_OP.mint, lease_id: child, parent_lease_id: "L-A" });
  }
  store.apply({ command_id: "mint:L-B", op: LEASE_OP.mint, lease_id: "L-B" });
  const a = ensureLeaseWorkspace(dir, "L-A");
  const b = ensureLeaseWorkspace(dir, "L-B");
  await writeFile(join(b, "secret.txt"), "B-SECRET");
  const share = (args) =>
    declareEnvelope({ db, cone: store.cone("L-A"), stateRoot: dir, writer_lease_id: "L-A", audience: ["L-A-c1"], ...args });
  const close = async () => {
    db.close();
    await rm(dir, { recursive: true, force: true });
  };
  return { dir, db, a, b, share, close };
}

function assertRefused(dir, res, name, code = ENVELOPE_CODE.envelope_symlink) {
  assert.equal(res.ok, false);
  assert.equal(res.code, code);
  assert.equal(existsSync(join(inboxPath(dir, "L-A-c1"), name)), false);
}

test("declareEnvelope: a symlinked source leaf is envelope_symlink, nothing is copied", fileLinks, async () => {
  const t = await shareFixture("m1-link-leaf-");
  try {
    symlinkSync(join(t.b, "secret.txt"), join(t.a, "notes.txt"));
    const res = t.share({ name: "notes.txt" });
    assertRefused(t.dir, res, "notes.txt");
    assert.equal(t.db.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 0);
  } finally {
    await t.close();
  }
});

test("declareEnvelope: a symlinked parent directory is envelope_symlink", async () => {
  const t = await shareFixture("m1-link-parent-");
  try {
    dirLink(t.b, join(t.a, "linked"));
    const res = t.share({ name: "secret.txt", sourceRelPath: join("linked", "secret.txt") });
    assertRefused(t.dir, res, "secret.txt");
  } finally {
    await t.close();
  }
});

// A link whose target is inside the writer's workspace is refused too: the
// writer can name the target itself, and publish's export_symlink does the same.
test("declareEnvelope: a link that points inside the workspace is still refused", async () => {
  const t = await shareFixture("m1-link-inside-");
  try {
    await mkdir(join(t.a, "real"), { recursive: true });
    await writeFile(join(t.a, "real", "notes.txt"), "A-NOTES");
    dirLink(join(t.a, "real"), join(t.a, "alias"));
    assertRefused(t.dir, t.share({ name: "notes.txt", sourceRelPath: join("alias", "notes.txt") }), "notes.txt");
    if (process.platform !== "win32") {
      symlinkSync(join(t.a, "real", "notes.txt"), join(t.a, "notes-link.txt"));
      assertRefused(t.dir, t.share({ name: "notes-link.txt" }), "notes-link.txt");
    }
    const direct = t.share({ name: "notes.txt", sourceRelPath: join("real", "notes.txt") });
    assert.equal(direct.ok, true);
  } finally {
    await t.close();
  }
});

test("declareEnvelope: a source that is not a regular file is invalid", async () => {
  const t = await shareFixture("m1-not-file-");
  try {
    await mkdir(join(t.a, "adir"), { recursive: true });
    assertRefused(t.dir, t.share({ name: "adir" }), "adir", ENVELOPE_CODE.invalid);
    assertRefused(t.dir, t.share({ name: "missing.txt" }), "missing.txt", ENVELOPE_CODE.invalid);
  } finally {
    await t.close();
  }
});

test("declareEnvelope: a linked recipient inbox or inbox object is refused before any copy", async () => {
  const t = await shareFixture("m1-link-dest-");
  try {
    await writeFile(join(t.a, "memory.db"), "A-STATE");
    const c2 = ensureLeaseWorkspace(t.dir, "L-A-c2");
    await rmdir(join(c2, "inbox"));
    dirLink(t.b, join(c2, "inbox"));
    const res = t.share({ name: "memory.db", audience: ["L-A-c1", "L-A-c2"] });
    assertRefused(t.dir, res, "memory.db");
    assert.equal(existsSync(join(t.b, "memory.db")), false);
    assert.equal(t.db.prepare("SELECT COUNT(*) AS n FROM envelopes").get().n, 0);
  } finally {
    await t.close();
  }
});

test("declareEnvelope: a symlink planted at the inbox object name is not written through", fileLinks, async () => {
  const t = await shareFixture("m1-link-dest-leaf-");
  try {
    await writeFile(join(t.a, "memory.db"), "A-STATE");
    ensureLeaseWorkspace(t.dir, "L-A-c1");
    const inbox = inboxPath(t.dir, "L-A-c1");
    symlinkSync(join(t.b, "secret.txt"), join(inbox, "memory.db"));
    const res = t.share({ name: "memory.db" });
    assert.equal(res.ok, false);
    assert.equal(res.code, ENVELOPE_CODE.envelope_symlink);
    assert.equal(lstatSync(join(inbox, "memory.db")).isSymbolicLink(), true);
    assert.equal(await readFile(join(t.b, "secret.txt"), "utf8"), "B-SECRET");
  } finally {
    await t.close();
  }
});

test("declareEnvelope: a nested regular file still projects, with its mode, and replays", async () => {
  const t = await shareFixture("m1-nested-");
  try {
    await mkdir(join(t.a, "notes"), { recursive: true });
    const src = join(t.a, "notes", "plan.md");
    await writeFile(src, "A-PLAN");
    if (process.platform !== "win32") chmodSync(src, 0o640);
    const args = { name: "plan.md", sourceRelPath: join("notes", "plan.md"), audience: ["L-A-c1", "L-A-c2"] };
    const first = t.share(args);
    assert.equal(first.ok, true);
    assert.equal(first.replay, false);
    for (const id of ["L-A-c1", "L-A-c2"]) {
      const dest = join(inboxPath(t.dir, id), "plan.md");
      assert.equal(await readFile(dest, "utf8"), "A-PLAN");
      if (process.platform !== "win32") assert.equal(statSync(dest).mode & 0o777, 0o640);
    }
    const again = t.share(args);
    assert.equal(again.ok, true);
    assert.equal(again.replay, true);
  } finally {
    await t.close();
  }
});
