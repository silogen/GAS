// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), "pin_merge.sh");

function repo(t) {
  const dir = mkdtempSync(join(tmpdir(), "pin-merge-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env, GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@t", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@t" };
  const git = (...args) => execFileSync("git", ["-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", ...args], { cwd: dir, env, encoding: "utf8" }).trim();
  const commit = (file, msg) => {
    writeFileSync(join(dir, file), msg);
    git("add", file);
    git("commit", "-qm", msg);
    return git("rev-parse", "HEAD");
  };
  git("init", "-q");
  const base = commit("a", "base");
  git("checkout", "-qb", "pr");
  const gated = commit("b", "gated");
  const pin = (ref, want) => spawnSync("bash", [SCRIPT, ref, want], { cwd: dir, env, encoding: "utf8" });
  return { git, commit, base, gated, pin };
}

test("a merge of the gated commit pins its first parent as the base", (t) => {
  const r = repo(t);
  r.git("checkout", "-q", "main");
  r.git("merge", "-q", "--no-ff", "-m", "merge", "pr");
  const merge = r.git("rev-parse", "HEAD");
  const got = r.pin("HEAD", r.gated);
  assert.equal(got.status, 0, got.stderr);
  assert.equal(got.stdout, `base=${r.base}\nhead=${merge}\n`);
});

test("a PR that moved after the gate is refused", (t) => {
  const r = repo(t);
  r.commit("c", "pushed after the gate");
  r.git("checkout", "-q", "main");
  r.git("merge", "-q", "--no-ff", "-m", "merge", "pr");
  const got = r.pin("HEAD", r.gated);
  assert.equal(got.status, 2);
  assert.match(got.stderr, /not [0-9a-f]{40}, the commit the gate passed/);
  assert.equal(got.stdout, "");
});

test("a squash or rebase merge cannot be traced to the gated commit and is refused", (t) => {
  const r = repo(t);
  r.git("checkout", "-q", "main");
  r.git("merge", "-q", "--squash", "pr");
  r.git("commit", "-qm", "squash");
  let got = r.pin("HEAD", r.gated);
  assert.equal(got.status, 2);
  assert.match(got.stderr, /1 parent\(s\), not the two of a merge/);
  // A rebase merge of one commit is the gated commit's content on a new parent.
  r.git("checkout", "-q", "pr");
  got = r.pin("HEAD", r.gated);
  assert.equal(got.status, 2);
  assert.equal(got.stdout, "");
});

test("a merge whose second parent is not the gated commit is refused", (t) => {
  const r = repo(t);
  r.git("checkout", "-q", "main");
  r.git("checkout", "-qb", "other");
  r.commit("d", "something else");
  r.git("checkout", "-q", "main");
  r.git("merge", "-q", "--no-ff", "-m", "merge", "other");
  assert.equal(r.pin("HEAD", r.gated).status, 2);
  assert.equal(r.pin("no-such-ref", r.gated).status, 2);
});
