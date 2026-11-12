// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A checkout in and out of a session (GAS #103): the export's refusals, the
// frames, and a pull that writes the agent's edits in place and never the
// developer's.

import { test } from "node:test";
import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  fileFacts,
  isRefusedFile,
  isRefusedPath,
  mayLeaveWork,
  pullInto,
  readFrames,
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

test("the same refusals as the sandbox's export (export.rs)", () => {
  for (const rel of [".git/hooks/pre-commit", "sub/.git/config", "a/.git/info/attributes", ".git/commondir", ".git/modules/sub/config",
    ".vscode/settings.json", "x/.VSCODE/tasks.json", ".claude/settings.json", ".envrc", "a/.mcp.json", "w.code-workspace", ".idea/x.run.xml"]) {
    assert.equal(isRefusedPath(rel), true, rel);
  }
  for (const rel of [".git/objects/ab/cd", ".git/HEAD", ".git/refs/heads/main", "src/main.c", "README.md"]) {
    assert.equal(isRefusedPath(rel), false, rel);
  }
  assert.equal(isRefusedFile("sub/.git"), true);
  assert.equal(isRefusedFile("sub/.gitignore"), false);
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
  assert.deepEqual(await sent, { files: 3, bytes: 16 });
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
