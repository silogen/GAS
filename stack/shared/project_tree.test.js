// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A checkout in and out of a session (GAS #103): the export's refusals, names
// as the filesystem resolves them, the frames, what may hold credentials, and
// a pull that writes the agent's edits in place and never the developer's.

import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  LANDED_REASONS,
  credentialName,
  fileFacts,
  guardedDirs,
  inPlaceSink,
  isGitConfig,
  isGitFetchHead,
  isRefusedFile,
  localState,
  mayLeaveWork,
  pullInto,
  readFrames,
  sanitizedGitConfig,
  scanTree,
  writeFrames,
} from "./project_tree.js";

const tmp = (t) => {
  const dir = mkdtempSync(join(tmpdir(), "project-tree-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const put = (root, rel, text) => {
  mkdirSync(join(root, rel, ".."), { recursive: true });
  writeFileSync(join(root, rel), text);
};
const facts = (root, rel) => {
  const f = fileFacts(join(root, rel));
  return { sha256: f.sha256, exec: f.exec };
};

test("the same refusals as the sandbox's export: the shared vectors", () => {
  const vectors = JSON.parse(readFileSync(new URL("./refused_paths.vectors.json", import.meta.url), "utf8"));
  for (const rel of vectors.refused) assert.equal(mayLeaveWork(rel), false, rel);
  for (const rel of vectors.allowed.filter((r) => !/^\.git\//i.test(r))) assert.equal(mayLeaveWork(rel), true, rel);
  assert.equal(isRefusedFile("sub/.git"), true);
  assert.equal(isRefusedFile("sub/.gitignore"), false);
});

test("a baseline path the work no longer lists, under a newer rule, stays in the checkout", async (t) => {
  const checkout = tmp(t);
  put(checkout, "src/__pycache__/mod.cpython-312.pyc", "developer's\n");
  put(checkout, ".venv/pyvenv.cfg", "developer's\n");
  const baseline = Object.fromEntries(["src/__pycache__/mod.cpython-312.pyc", ".venv/pyvenv.cfg"].map((r) => [r, facts(checkout, r)]));
  const r = await pullInto({ checkout, remote: {}, baseline, fetch: async () => {} });
  assert.deepEqual([r.written, r.removed, r.conflicts, r.baseline], [[], [], [], {}]);
  assert.equal(readFileSync(join(checkout, "src/__pycache__/mod.cpython-312.pyc"), "utf8"), "developer's\n");
  assert.equal(readFileSync(join(checkout, ".venv/pyvenv.cfg"), "utf8"), "developer's\n");
});

test("only work files leave: nothing in .git, nothing refused, not the lease's own names", () => {
  for (const rel of ["src/a.c", "docs/x.md", ".gitignore", "deep/tmp/x"]) assert.equal(mayLeaveWork(rel), true, rel);
  for (const rel of [".git/objects/ab", ".git/HEAD", "sub/.git", ".vscode/settings.json", "inbox/e.json", "tmp/x", ".axis-tmp/y", "../x", "/etc/passwd", "a/../../b"]) {
    assert.equal(mayLeaveWork(rel), false, rel);
  }
});

test("frames carry files and their executable bit, and refuse a broken stream", async (t) => {
  const src = tmp(t);
  const dst = tmp(t);
  put(src, "a.txt", "alpha\n");
  put(src, "bin/run.sh", "#!/bin/sh\n");
  if (process.platform !== "win32") (await import("node:fs")).chmodSync(join(src, "bin/run.sh"), 0o755);
  put(src, "empty", "");
  const pipe = new PassThrough();
  const sent = writeFrames(pipe, src, ["a.txt", "bin/run.sh", "empty", "missing"]).then((r) => (pipe.end(), r));
  const got = [];
  const gone = [];
  const { files } = await readFrames(pipe, {
    onFile: (h) => {
      got.push(h);
      const chunks = [];
      return { write: (c) => chunks.push(Buffer.from(c)), close: () => put(dst, h.path, Buffer.concat(chunks)), abort: () => {} };
    },
    onGone: (p) => gone.push(p),
  });
  const out = await sent;
  assert.deepEqual([out.files, out.bytes, [...out.sent.keys()]], [3, 16, ["a.txt", "bin/run.sh", "empty"]]);
  assert.deepEqual(out.sent.get("a.txt"), { size: 6, sha256: fileFacts(join(src, "a.txt")).sha256 }, "what went, hashed as it went");
  assert.equal(files, 3);
  assert.deepEqual(gone, ["missing"]);
  assert.equal(readFileSync(join(dst, "a.txt"), "utf8"), "alpha\n");
  assert.equal(readFileSync(join(dst, "empty"), "utf8"), "");
  if (process.platform !== "win32") assert.equal(got.find((h) => h.path === "bin/run.sh").exec, true);

  const bad = async (text) => {
    const p = new PassThrough();
    p.end(text);
    let aborted = 0;
    await assert.rejects(
      readFrames(p, { onFile: () => ({ write() {}, close() {}, abort: () => (aborted += 1) }) }),
      (e) => e.code === "bad_frames",
    );
    return aborted;
  };
  assert.equal(await bad(`${JSON.stringify({ path: "a", size: 10 })}\nabc`), 1);
  await bad(`${JSON.stringify({ path: "../escape", size: 1 })}\nx${JSON.stringify({ end: true })}\n`);
  await bad(`${JSON.stringify({ path: "a", size: 1 })}\nx`);
  const big = new PassThrough();
  big.end(`${JSON.stringify({ path: "a", size: 5 })}\nhello${JSON.stringify({ end: true })}\n`);
  await assert.rejects(readFrames(big, { onFile: () => null, maxBytes: 4 }), /more than 4 bytes/);

  // Given bytes go in place of a file's.
  const given = new PassThrough();
  const wrote = writeFrames(given, src, ["a.txt"], { content: new Map([["a.txt", Buffer.from("[core]\n")]]) }).then((r) => (given.end(), r));
  let body = "";
  await readFrames(given, { onFile: () => ({ write: (c) => (body += c), close() {}, abort() {} }) });
  assert.equal(body, "[core]\n");
  assert.equal((await wrote).sent.get("a.txt").size, 7);
});

test("a name is judged as the checkout's filesystem may resolve it (git's verify_path)", () => {
  for (const rel of [".GIT./config", ".git /HEAD", "GIT~1/hooks/x", ".git::$INDEX_ALLOCATION/hooks/x", ".g\u200cit/hooks/x", "sub/\ufeff.git/config",
    ".vscode./settings.json", ".ENVRC ", "PROGRA~1/x", "CON", "a/nul.txt", "lpt1.log"]) {
    assert.equal(mayLeaveWork(rel), false, JSON.stringify(rel));
  }
  for (const rel of ["src/a.c", "git~", "docs/.gitkeep", "a.b.c", "console.log", ".gitignore"]) assert.equal(mayLeaveWork(rel), true, rel);
});

test("nothing lands in .git or a guarded directory, by any name the filesystem resolves to it", async (t) => {
  const checkout = tmp(t);
  put(checkout, ".git/HEAD", "ref: refs/heads/main\n");
  put(checkout, "githooks/pre-commit", "mine\n");
  const guard = guardedDirs(checkout, ["githooks", "absent"]);
  assert.equal(guard.size, 2);
  const blocked = (root, rel, g) =>
    assert.throws(() => inPlaceSink(root, rel, { exec: false, onDone() {}, guard: g }), (e) => e.code === "path_blocked", rel);
  blocked(checkout, ".git/hooks/post-checkout", guard);
  blocked(checkout, "githooks/pre-push", guard);
  // A case-insensitive filesystem resolves .GIT to .git: the guard knows it by what it is.
  if (existsSync(join(checkout, ".GIT"))) {
    blocked(checkout, ".GIT/hooks/post-checkout", guard);
    assert.equal(localState(checkout, ".GIT/HEAD", guard), "blocked");
  }
  assert.equal(existsSync(join(checkout, ".git/hooks")), false);
  // A worktree's .git file: the directory it names is guarded too.
  const worktree = tmp(t);
  put(worktree, "real-git/HEAD", "ref: refs/heads/main\n");
  put(worktree, ".git", "gitdir: real-git\n");
  blocked(worktree, "real-git/hooks/post-checkout", guardedDirs(worktree));
});

test("an edit the developer makes while a pull runs is kept: each write and removal checks the file again", async (t) => {
  const checkout = tmp(t);
  const work = tmp(t);
  for (const rel of ["a.c", "b.c", "gone.c"]) {
    put(checkout, rel, "v1\n");
    put(work, rel, "v1\n");
  }
  const baseline = Object.fromEntries(["a.c", "b.c", "gone.c"].map((r) => [r, facts(checkout, r)]));
  put(work, "a.c", "agent\n");
  put(work, "b.c", "agent\n");
  put(work, "new.c", "agent\n");
  rmSync(join(work, "gone.c"));
  const remote = Object.fromEntries([...scanTree(work).files].map(([rel, f]) => [rel, f]));
  const fetch = async (rels, onFile, onGone) => {
    // After the plan, before anything lands: the developer saves a.c, deletes
    // b.c, edits gone.c and creates new.c.
    put(checkout, "a.c", "dev\n");
    rmSync(join(checkout, "b.c"));
    put(checkout, "gone.c", "dev\n");
    put(checkout, "new.c", "dev\n");
    const p = new PassThrough();
    writeFrames(p, work, rels).then(() => p.end());
    await readFrames(p, { onFile, onGone });
  };
  const r = await pullInto({ checkout, remote, baseline, fetch });
  assert.deepEqual([r.written, r.removed], [[], []]);
  assert.deepEqual(r.conflicts.sort((a, b) => (a.path < b.path ? -1 : 1)), [
    { path: "a.c", reason: "changed_in_checkout" },
    { path: "b.c", reason: "deleted_in_checkout" },
    { path: "gone.c", reason: "changed_in_checkout" },
    { path: "new.c", reason: "exists_in_checkout" },
  ]);
  assert.equal(readFileSync(join(checkout, "a.c"), "utf8"), "dev\n");
  assert.equal(existsSync(join(checkout, "b.c")), false);
  assert.equal(readFileSync(join(checkout, "gone.c"), "utf8"), "dev\n");
  assert.equal(readFileSync(join(checkout, "new.c"), "utf8"), "dev\n");
  assert.equal([...scanTree(checkout).files.keys()].some((k) => k.includes(".gas-")), false, "no temporary file is left");
  assert.deepEqual(r.baseline["a.c"], baseline["a.c"], "the baseline stays where the developer and the work last agreed");
  assert.equal("gone.c" in r.baseline, false);
});

test("a held path is a conflict and never written; a path that stays is neither", async (t) => {
  const checkout = tmp(t);
  const work = tmp(t);
  put(work, "githooks/pre-push", "agent\n");
  put(work, ".env", "TOKEN=agent\n");
  put(work, "src/a.c", "agent\n");
  const remote = Object.fromEntries([...scanTree(work).files].map(([rel, f]) => [rel, f]));
  const fetch = async (rels, onFile, onGone) => {
    assert.deepEqual(rels, ["src/a.c"]);
    const p = new PassThrough();
    writeFrames(p, work, rels).then(() => p.end());
    await readFrames(p, { onFile, onGone });
  };
  const r = await pullInto({
    checkout,
    remote,
    baseline: {},
    fetch,
    held: (rel) => (rel.startsWith("githooks/") ? "hooks_path" : null),
    stay: new Set([".env"]),
  });
  assert.deepEqual([r.written, r.conflicts], [["src/a.c"], [{ path: "githooks/pre-push", reason: "hooks_path" }]]);
  assert.equal(existsSync(join(checkout, "githooks")), false);
  assert.equal(existsSync(join(checkout, ".env")), false);
  assert.deepEqual(LANDED_REASONS.includes("hooks_path"), true);
});

test("names that commonly hold credentials, and a .git config's sections beyond [core] and [extensions]", () => {
  for (const rel of [".env", "app/.env.local", ".env.production", ".ENV", ".npmrc", "x/.pypirc", ".netrc", "_netrc", "keys/id_ed25519",
    "certs/server.key", "tls.pem", "a/.ssh/config", ".git-credentials", ".pgpass"]) {
    assert.ok(credentialName(rel), rel);
  }
  for (const rel of [".env.example", ".env.sample", "src/env.js", "environment.yml", "id_card.txt", "docs/ssh.md", ".npmrc.md", ".yarnrc.yml"]) {
    assert.equal(credentialName(rel), null, rel);
  }
  assert.equal(credentialName(".aws", { isDir: true }), "a credentials directory");
  assert.equal(credentialName("src", { isDir: true }), null);

  for (const rel of [".git/config", "sub/.git/config", ".git/modules/x/config", ".git/worktrees/w/config.worktree"]) assert.equal(isGitConfig(rel), true, rel);
  for (const rel of ["config", ".gitconfig", "src/.git-config"]) assert.equal(isGitConfig(rel), false, rel);
  assert.equal(isGitFetchHead(".git/FETCH_HEAD"), true);
  assert.equal(isGitFetchHead("FETCH_HEAD"), false);

  const config = [
    "[core]",
    "\trepositoryformatversion = 1",
    "\tbare = false",
    '[remote "origin"]',
    "\turl = https://me:ghp_secret@github.com/o/r.git",
    "[http]",
    "\textraheader = AUTHORIZATION: basic c2VjcmV0",
    "[extensions]",
    "\tobjectformat = sha256",
    "[credential]",
    "\thelper = store",
    "[include]",
    "\tpath = ../shared.gitconfig",
    "",
  ].join("\n");
  const kept = sanitizedGitConfig(config);
  assert.doesNotMatch(kept, /ghp_secret|extraheader|helper|include|shared\.gitconfig/);
  assert.match(kept, /repositoryformatversion = 1/);
  assert.match(kept, /objectformat = sha256/);
  assert.equal(sanitizedGitConfig('[remote "o"]\n\turl = x\n'), "");
});

test("a pull writes the agent's edits in place and keeps the developer's", async (t) => {
  const checkout = tmp(t);
  const work = tmp(t);
  for (const [rel, text] of [["src/a.c", "a1\n"], ["src/b.c", "b1\n"], ["README.md", "r1\n"], ["old.txt", "old\n"], ["mine-too.txt", "m1\n"]]) {
    put(checkout, rel, text);
    put(work, rel, text);
  }
  const baseline = Object.fromEntries(["src/a.c", "src/b.c", "README.md", "old.txt", "mine-too.txt"].map((r) => [r, facts(checkout, r)]));
  // The agent: edits a.c and README, adds new.c, deletes old.txt and
  // mine-too.txt, writes editor and git config the export refuses.
  put(work, "src/a.c", "a2\n");
  put(work, "README.md", "r2\n");
  put(work, "src/new/new.c", "n1\n");
  rmSync(join(work, "old.txt"));
  rmSync(join(work, "mine-too.txt"));
  put(work, ".vscode/settings.json", "{}");
  put(work, ".git/hooks/pre-commit", "evil");
  put(work, ".git/HEAD", "ref: refs/heads/agent\n");
  // The developer, meanwhile: edits README and mine-too.txt, adds a file of their own.
  put(checkout, "README.md", "r-dev\n");
  put(checkout, "mine-too.txt", "m-dev\n");
  put(checkout, "scratch.txt", "dev only\n");
  const dirIno = statSync(join(checkout, "src")).ino;

  const remote = Object.fromEntries([...scanTree(work).files].map(([rel, f]) => [rel, { sha256: f.sha256, size: f.size, exec: f.exec }]));
  const fetch = async (rels, onFile, onGone) => {
    const p = new PassThrough();
    writeFrames(p, work, rels).then(() => p.end());
    await readFrames(p, { onFile, onGone });
  };
  const r = await pullInto({ checkout, remote, baseline, fetch });

  assert.deepEqual(r.written.sort(), ["src/a.c", "src/new/new.c"]);
  assert.deepEqual(r.removed, ["old.txt"]);
  assert.deepEqual(r.conflicts.sort((a, b) => (a.path < b.path ? -1 : 1)), [
    { path: "README.md", reason: "changed_in_checkout" },
    { path: "mine-too.txt", reason: "changed_in_checkout" },
  ]);
  assert.equal(readFileSync(join(checkout, "src/a.c"), "utf8"), "a2\n");
  assert.equal(readFileSync(join(checkout, "src/new/new.c"), "utf8"), "n1\n");
  assert.equal(readFileSync(join(checkout, "README.md"), "utf8"), "r-dev\n");
  assert.equal(readFileSync(join(checkout, "mine-too.txt"), "utf8"), "m-dev\n");
  assert.equal(readFileSync(join(checkout, "scratch.txt"), "utf8"), "dev only\n");
  assert.equal(existsSync(join(checkout, "old.txt")), false);
  assert.equal(existsSync(join(checkout, ".vscode")), false);
  assert.equal(existsSync(join(checkout, ".git")), false);
  assert.equal(statSync(join(checkout, "src")).ino, dirIno, "the directory an editor watches is the same one");
  assert.equal([...scanTree(checkout).files.keys()].some((k) => k.includes(".gas-")), false, "no temporary file is left");
  // The baseline moved on for what was written, and kept README's for the conflict.
  assert.deepEqual(r.baseline["src/a.c"], facts(checkout, "src/a.c"));
  assert.deepEqual(r.baseline["README.md"], baseline["README.md"]);
  assert.equal("old.txt" in r.baseline, false);
  assert.equal("mine-too.txt" in r.baseline, false);

  // Nothing new: the next pull changes nothing and reports README again.
  const again = await pullInto({ checkout, remote, baseline: r.baseline, fetch });
  assert.deepEqual([again.written, again.removed, again.conflicts], [[], [], [{ path: "README.md", reason: "changed_in_checkout" }]]);
  // The developer takes the agent's README: it agrees again, nothing is written.
  put(checkout, "README.md", "r2\n");
  const agreed = await pullInto({ checkout, remote, baseline: r.baseline, fetch });
  assert.deepEqual([agreed.written, agreed.conflicts], [[], []]);
  assert.deepEqual(agreed.baseline["README.md"].sha256, remote["README.md"].sha256);
});

test("a pull never writes through a link in the checkout", { skip: process.platform === "win32" }, async (t) => {
  const checkout = tmp(t);
  const outside = tmp(t);
  const work = tmp(t);
  symlinkSync(outside, join(checkout, "linked"));
  put(work, "linked/payload.txt", "x\n");
  symlinkSync(join(outside, "target.txt"), join(checkout, "file-link.txt"));
  put(work, "file-link.txt", "y\n");
  const remote = Object.fromEntries([...scanTree(work).files].map(([rel, f]) => [rel, f]));
  const r = await pullInto({
    checkout,
    remote,
    baseline: {},
    fetch: async () => assert.fail("nothing is fetched for a blocked path"),
  });
  assert.deepEqual(r.conflicts.map((c) => c.reason), ["path_blocked", "path_blocked"]);
  assert.equal(existsSync(join(outside, "payload.txt")), false);
  assert.equal(existsSync(join(outside, "target.txt")), false);
});
