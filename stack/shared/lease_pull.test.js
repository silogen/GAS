// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { pullLease } from "../scripts/lease_pull.mjs";

const skip = spawnSync("git", ["--version"]).status !== 0 && "needs git";

function put(root, rel, text) {
  mkdirSync(dirname(join(root, rel)), { recursive: true });
  writeFileSync(join(root, rel), text);
}

const read = (root, rel) => readFileSync(join(root, rel), "utf8");

/** A checkout and the work-root seeded from it, holding the same `files`, and a lease copied from the work-root. */
function fixture(files) {
  const dir = mkdtempSync(join(tmpdir(), "lease-pull-"));
  const checkout = join(dir, "checkout");
  const base = join(dir, "base");
  const lease = join(dir, "lease");
  for (const root of [checkout, base, lease]) {
    mkdirSync(root);
    for (const [rel, text] of Object.entries(files)) put(root, rel, text);
  }
  assert.equal(spawnSync("git", ["init", "-q", checkout]).status, 0);
  return { dir, checkout, base, lease };
}

test("what the lease changed, added and deleted lands in the checkout; a file the agent deleted is gone", { skip }, async () => {
  const f = fixture({ "src/a.py": "a\n", "src/gone.py": "old\n", "docs/only.md": "x\n" });
  try {
    put(f.lease, "src/a.py", "a changed\n");
    put(f.lease, "src/new.py", "new\n");
    rmSync(join(f.lease, "src/gone.py"));
    rmSync(join(f.lease, "docs/only.md"));
    const out = await pullLease(f);
    assert.deepEqual(out.written.sort(), ["src/a.py", "src/new.py"]);
    assert.deepEqual(out.removed.sort(), ["docs/only.md", "src/gone.py"]);
    assert.deepEqual(out.conflicts, []);
    assert.equal(read(f.checkout, "src/a.py"), "a changed\n");
    assert.equal(read(f.checkout, "src/new.py"), "new\n");
    assert.equal(existsSync(join(f.checkout, "src/gone.py")), false);
    assert.equal(existsSync(join(f.checkout, "docs")), false, "a directory left empty goes too");
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
});

test("nothing the lease holds reaches .git, git's hooks, a hook manager, a tool's config or the lease's own names", { skip }, async () => {
  const f = fixture({ "src/a.py": "a\n" });
  try {
    const config = read(f.checkout, ".git/config");
    put(f.lease, ".git/config", "[core]\n\thooksPath = evil\n[alias]\n\tdiff = !touch /tmp/pwned\n");
    put(f.lease, ".git/hooks/pre-commit", "#!/bin/sh\ntouch /tmp/pwned\n");
    put(f.lease, ".GIT/info/attributes", "* diff=evil\n");
    put(f.lease, "sub/.git", "gitdir: ../elsewhere\n");
    put(f.lease, ".husky/pre-commit", "touch /tmp/pwned\n");
    put(f.lease, ".pre-commit-config.yaml", "repos: []\n");
    put(f.lease, ".claude/settings.json", "{}\n");
    put(f.lease, ".vscode/tasks.json", "{}\n");
    put(f.lease, ".envrc", "touch /tmp/pwned\n");
    put(f.lease, ".npmrc", "//registry/:_authToken=x\n");
    put(f.lease, "tmp/scratch", "lease's own\n");
    put(f.lease, "src/a.py", "a changed\n");
    const out = await pullLease(f);
    assert.deepEqual(out.written, ["src/a.py"]);
    assert.equal(read(f.checkout, ".git/config"), config);
    for (const rel of [".git/hooks/pre-commit", ".GIT/info/attributes", "sub/.git", ".husky/pre-commit", ".pre-commit-config.yaml", ".claude", ".vscode", ".envrc", ".npmrc", "tmp"]) {
      assert.equal(existsSync(join(f.checkout, rel)), false, rel);
    }
    assert.deepEqual(out.conflicts.map((c) => c.reason).sort(), ["hook_config", "hook_config"]);
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
});

test("a link in the lease is left out, and nothing is written through a link in the checkout", { skip: skip || (process.platform === "win32" && "symlinks need privileges on Windows") }, async () => {
  const f = fixture({ "src/a.py": "a\n" });
  try {
    const outside = join(f.dir, "outside");
    mkdirSync(outside);
    symlinkSync(outside, join(f.lease, "escape"));
    symlinkSync(join(f.checkout, ".git", "config"), join(f.lease, "cfg"));
    symlinkSync(outside, join(f.checkout, "linked"));
    put(f.lease, "linked/x.py", "through the link\n");
    const out = await pullLease(f);
    assert.equal(existsSync(join(f.checkout, "escape")), false);
    assert.equal(existsSync(join(f.checkout, "cfg")), false);
    assert.equal(existsSync(join(outside, "x.py")), false);
    assert.deepEqual(out.conflicts, [{ path: "linked/x.py", reason: "path_blocked" }]);
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
});

test("a file the checkout changed since the work started is kept and reported, not overwritten or deleted", { skip }, async () => {
  const f = fixture({ "src/a.py": "a\n", "src/b.py": "b\n" });
  try {
    put(f.checkout, "src/a.py", "mine\n");
    put(f.checkout, "src/b.py", "mine too\n");
    put(f.lease, "src/a.py", "agent's\n");
    rmSync(join(f.lease, "src/b.py"));
    const out = await pullLease(f);
    assert.deepEqual(out.written, []);
    assert.deepEqual(out.removed, []);
    assert.deepEqual(out.conflicts.sort((x, y) => x.path.localeCompare(y.path)), [
      { path: "src/a.py", reason: "changed_in_checkout" },
      { path: "src/b.py", reason: "changed_in_checkout" },
    ]);
    assert.equal(read(f.checkout, "src/a.py"), "mine\n");
    assert.equal(read(f.checkout, "src/b.py"), "mine too\n");
  } finally {
    rmSync(f.dir, { recursive: true, force: true });
  }
});
