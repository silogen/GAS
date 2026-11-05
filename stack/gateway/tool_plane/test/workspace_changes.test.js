// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a subagent changed, against the files of the turn that delegated to
// it, delivered into that turn's inbox/ (workspace_changes.js).

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { changedSince, changesBetween, deliverChanges, hasChanges, treeManifest } from "../workspace_changes.js";

async function withState(fn) {
  const stateRoot = await mkdtemp(join(tmpdir(), "changes-"));
  try {
    await fn(stateRoot);
  } finally {
    await rm(stateRoot, { recursive: true, force: true });
  }
}

function put(dir, rel, text) {
  mkdirSync(dirname(join(dir, rel)), { recursive: true });
  writeFileSync(join(dir, rel), text);
}

test("the changes are what the subagent added, modified and deleted; inbox/, tmp/ and links are not files of the work", async () => {
  await withState((stateRoot) => {
    const turn = join(stateRoot, "turn");
    const sub = join(stateRoot, "sub");
    for (const dir of [turn, sub]) {
      put(dir, "app.py", "v1");
      put(dir, "old.txt", "old");
      put(dir, "src/keep.py", "keep");
    }
    const before = treeManifest(turn);
    put(sub, "app.py", "v2");
    put(sub, "tests/test_app.py", "ok");
    put(sub, "inbox/from-below/CHANGES.json", "{}");
    put(sub, "tmp/scratch", "x");
    put(sub, ".axis-tmp/scratch", "x");
    if (process.platform !== "win32") symlinkSync("/etc/passwd", join(sub, "link"));
    rmSync(join(sub, "old.txt"));
    const changes = changesBetween(before, treeManifest(sub));
    assert.deepEqual(changes, { added: ["tests/test_app.py"], modified: ["app.py"], deleted: ["old.txt"] });
    assert.equal(hasChanges(changes), true);
    assert.equal(hasChanges(changesBetween(before, treeManifest(turn))), false);
  });
});

test("the changed paths the delegating turn changed too are named", async () => {
  await withState((stateRoot) => {
    const turn = join(stateRoot, "turn");
    put(turn, "app.py", "v1");
    put(turn, "other.py", "same");
    const before = treeManifest(turn);
    const changes = { added: ["new.py"], modified: ["app.py", "other.py"], deleted: [] };
    put(turn, "app.py", "edited here");
    put(turn, "new.py", "also added here");
    assert.deepEqual(changedSince(turn, before, changes), ["app.py", "new.py"]);
  });
});

test("the added and modified files land in the turn's inbox/ with CHANGES.json; past the caps, CHANGES.json alone", async () => {
  await withState((stateRoot) => {
    const sub = join(stateRoot, "sub-lease");
    put(sub, "app.py", "v2");
    put(sub, "tests/test_app.py", "ok");
    const changes = { added: ["tests/test_app.py"], modified: ["app.py"], deleted: ["old.txt"] };
    const out = deliverChanges({ stateRoot, toLease: "turn-lease", fromDir: sub, name: "subagent-1", changes, meta: { session: "s" } });
    assert.deepEqual(out, { dir: "inbox/subagent-1", files: 2, bytes: 4, included: true });
    const box = join(stateRoot, "turn-lease", "inbox", "subagent-1");
    assert.equal(readFileSync(join(box, "files", "app.py"), "utf8"), "v2");
    assert.equal(readFileSync(join(box, "files", "tests", "test_app.py"), "utf8"), "ok");
    const manifest = JSON.parse(readFileSync(join(box, "CHANGES.json"), "utf8"));
    assert.deepEqual(
      [manifest.session, manifest.added, manifest.modified, manifest.deleted, manifest.files_included],
      ["s", ["tests/test_app.py"], ["app.py"], ["old.txt"], true],
    );

    const big = deliverChanges({ stateRoot, toLease: "turn-lease", fromDir: sub, name: "subagent-2", changes, maxBytes: 3 });
    assert.equal(big.included, false);
    assert.equal(existsSync(join(stateRoot, "turn-lease", "inbox", "subagent-2", "files")), false);
    assert.equal(JSON.parse(readFileSync(join(stateRoot, "turn-lease", "inbox", "subagent-2", "CHANGES.json"), "utf8")).files_included, false);
    assert.equal(deliverChanges({ stateRoot, toLease: "turn-lease", fromDir: sub, name: "subagent-3", changes, maxFiles: 1 }).included, false);
    assert.equal(deliverChanges({ stateRoot, toLease: "../escape", fromDir: sub, name: "x", changes }), null);
  });
});
