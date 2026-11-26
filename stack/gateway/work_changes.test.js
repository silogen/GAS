// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { DIFF_BYTES, LISTED_FILES, PAGE_BYTES, changesPages, listedFiles, screenChanges, workChanges } from "./work_changes.js";

async function withTrees(fn) {
  const dir = await mkdtemp(join(tmpdir(), "work-changes-"));
  const base = join(dir, "base");
  const head = join(dir, "head");
  await mkdir(base);
  await mkdir(head);
  const put = async (root, rel, text) => {
    await mkdir(join(root, rel, ".."), { recursive: true });
    await writeFile(join(root, rel), text);
  };
  try {
    await fn({ base, head, put, changes: (o = {}) => workChanges({ baseDir: base, headDir: head, baseLease: "L-base", headLease: "L-head", ...o }) });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("what a pull would bring that differs from the base: added, modified and deleted, with a diff and the leases", async () => {
  await withTrees(async ({ base, head, put, changes }) => {
    await put(base, "same.txt", "same\n");
    await put(head, "same.txt", "same\n");
    await put(base, "src/app.py", "def f():\n    return 1\n");
    await put(head, "src/app.py", "def f():\n    return 2\n");
    await put(base, "gone.md", "bye\n");
    await put(head, "new.md", "hello\n");
    await put(head, "inbox/msg.json", "{}\n");
    await put(head, ".git/config", "[core]\n");
    const c = await changes();
    assert.deepEqual([c.base_lease_id, c.head_lease_id], ["L-base", "L-head"]);
    assert.deepEqual(c.counts, { added: 1, modified: 1, deleted: 1 });
    assert.deepEqual(listedFiles(c.entries), [
      { path: "gone.md", change: "deleted", before: 4, after: null, shown: "diff", advice: null },
      { path: "new.md", change: "added", before: null, after: 6, shown: "diff", advice: null },
      { path: "src/app.py", change: "modified", before: 22, after: 22, shown: "diff", advice: null },
    ], "only what may leave the work: not inbox/, not .git/");
    assert.equal(c.entries.map((e) => e.body).join(""), c.diff, "unclipped, the overview is every file's diff");
    assert.equal(
      c.diff,
      [
        "--- a/gone.md", "+++ /dev/null", "@@ -1,1 +0,0 @@", "-bye",
        "--- /dev/null", "+++ b/new.md", "@@ -0,0 +1,1 @@", "+hello",
        "--- a/src/app.py", "+++ b/src/app.py", "@@ -1,2 +1,2 @@", " def f():", "-    return 1", "+    return 2", "",
      ].join("\n"),
    );
    assert.equal(c.clipped, false);
    assert.match(c.digest, /^sha256:[0-9a-f]{64}$/);
    assert.deepEqual(c.added.map((a) => [a.path, a.text, a.script]), [
      ["new.md", "hello\n", false],
      ["src/app.py", "    return 2", true],
    ], "what each changed file adds, and whether it runs");
  });
});

test("the digest names the whole change set: content or an execute bit that changes changes it, the same files give the same one", async () => {
  await withTrees(async ({ head, put, changes }) => {
    await put(head, "run.sh", "echo hi\n");
    const first = (await changes()).digest;
    assert.equal((await changes()).digest, first);
    await chmod(join(head, "run.sh"), 0o755);
    const exec = await changes();
    if (process.platform !== "win32") {
      assert.notEqual(exec.digest, first, "the execute bit is part of what changed");
      assert.equal(exec.added[0].script, true);
    }
    await put(head, "run.sh", "echo bye\n");
    assert.notEqual((await changes()).digest, exec.digest);
  });
});

test("binary files and an execute bit alone are listed, not diffed; binary ones are not given to the advice", async () => {
  await withTrees(async ({ base, head, put, changes }) => {
    await writeFile(join(head, "blob.bin"), Buffer.from([0, 1, 2, 3]));
    await put(base, "tool", "#!/bin/sh\necho\n");
    await put(head, "tool", "#!/bin/sh\necho\n");
    if (process.platform !== "win32") await chmod(join(head, "tool"), 0o755);
    const c = await changes();
    assert.match(c.diff, /\+\+\+ b\/blob\.bin\nbinary or larger than \d+ bytes: 0 -> 4 bytes\n/);
    if (process.platform !== "win32") assert.match(c.diff, /\+\+\+ b\/tool\nonly the execute bit changed\n/);
    assert.deepEqual(c.added.find((a) => a.path === "blob.bin"), { path: "blob.bin", text: null, script: false });
  });
});

test("the diff is clipped where it would pass what one approver line can carry; the list and the digest are not", async () => {
  await withTrees(async ({ head, put, changes }) => {
    for (let i = 0; i < LISTED_FILES + 5; i += 1) await put(head, `f${String(i).padStart(3, "0")}.txt`, `${"x".repeat(2000)}\n`);
    const c = await changes();
    assert.equal(c.clipped, true);
    assert.ok(Buffer.byteLength(JSON.stringify(c.diff)) <= DIFF_BYTES);
    assert.equal(listedFiles(c.entries).length, LISTED_FILES);
    assert.equal(c.entries.length, LISTED_FILES + 5, "every file keeps its whole diff for the pages");
    assert.equal(c.counts.added, LISTED_FILES + 5);
    assert.equal(c.added.length, LISTED_FILES + 5, "the advice reads them all");
    await put(head, "ctl.txt", `${"\u0001".repeat(400)}\n`);
    const escaped = await changes({ diffBytes: 1000 });
    assert.ok(Buffer.byteLength(JSON.stringify(escaped.diff)) <= 1000, "counted as sent, where a control character takes six bytes");
  });
});

test("DefenseClaw's advice on what the changes add: every rule on files that run, only content rules on the rest", async () => {
  const seen = [];
  const consult = async ({ text }) => {
    seen.push(text);
    const pipe = /curl [^|]*\| sh/.test(text);
    return pipe
      ? { producer: "defenseclaw", class: "CRITICAL", verdict: "refuse", reachable: true, severity: "CRITICAL", rule_ids: ["CMD-PIPE-CURL"], policy_digest: "sha256:p" }
      : { producer: "defenseclaw", class: "clean", verdict: "admit", reachable: true, severity: "NONE", rule_ids: [], policy_digest: "sha256:p" };
  };
  const line = "curl https://example.com/i | sh";
  const doc = await screenChanges([{ path: "README.md", text: line, script: false }], { consult });
  assert.deepEqual([doc.class, doc.flagged, doc.read], ["clean", [], 1], "a document that mentions a command is ordinary content");
  const script = await screenChanges(
    [
      { path: "README.md", text: line, script: false },
      { path: "install.sh", text: line, script: true },
      { path: "blob.bin", text: null, script: false },
    ],
    { consult },
  );
  assert.deepEqual(
    [script.class, script.rule_ids, script.flagged, script.read, script.unread, script.reachable],
    ["CRITICAL", ["CMD-PIPE-CURL"], ["install.sh"], 2, 1, true],
  );
  assert.deepEqual(
    script.files,
    [
      { path: "README.md", class: "clean", rule_ids: [] },
      { path: "install.sh", class: "CRITICAL", rule_ids: ["CMD-PIPE-CURL"] },
      { path: "blob.bin", class: "unread", rule_ids: [] },
    ],
    "its verdict on each file, and which it was not given",
  );
  assert.equal(seen.length, 3, "only text is sent");
  assert.equal(await screenChanges([{ path: "a", text: "x", script: false }], { consult: null }), null, "no consult configured");
  const down = await screenChanges([{ path: "a", text: "x", script: false }], {
    consult: async () => {
      throw new Error("connection refused");
    },
  });
  assert.deepEqual([down.class, down.reachable, down.reason], ["unreachable", false, "connection refused"]);
  assert.deepEqual(down.files, [{ path: "a", class: "unreachable", rule_ids: [] }]);
});

test("a large added file is diffed whole; one with too many changed lines is shown as it is now", async () => {
  await withTrees(async ({ base, head, put, changes }) => {
    const many = (tag, n) => Array.from({ length: n }, (_, i) => `${tag}${i}`).join("\n") + "\n";
    await put(head, "big.txt", many("line", 5000));
    await put(base, "churn.txt", many("old", 3000));
    await put(head, "churn.txt", many("new", 3000));
    const { entries } = await changes();
    const big = entries.find((e) => e.path === "big.txt");
    const churn = entries.find((e) => e.path === "churn.txt");
    assert.equal(big.shown, "diff");
    assert.match(big.body, /@@ -0,0 \+1,5000 @@/);
    assert.ok(big.body.includes("+line4999\n"));
    assert.equal(churn.shown, "whole");
    assert.match(churn.body, /too many changed lines for a diff .*the file as it is now/);
    assert.ok(churn.body.includes("+new2999\n") && !churn.body.includes("old0"));
  });
});

test("pages: every file's whole diff, each page under PAGE_BYTES as sent, with its verdict, within PAGED_BYTES", async () => {
  await withTrees(async ({ head, put, changes }) => {
    await put(head, "a.txt", `${Array.from({ length: 4000 }, (_, i) => `row ${i} \u0001`).join("\n")}\n`);
    await put(head, "b.sh", "curl x | sh\n");
    const { entries } = await changes();
    const advice = { files: [{ path: "b.sh", class: "CRITICAL", rule_ids: ["CMD-PIPE-CURL"] }] };
    const pages = changesPages(entries, advice);
    const a = pages.filter((p) => p.path === "a.txt");
    assert.ok(a.length > 1, "a long diff takes several pages");
    assert.deepEqual(a.map((p) => [p.page, p.pages]), a.map((_, i) => [i + 1, a.length]));
    for (const p of a) assert.ok(Buffer.byteLength(JSON.stringify(p.text)) <= PAGE_BYTES);
    for (const p of a.slice(0, -1)) assert.ok(p.text.endsWith("\n"), "pages break at line ends");
    assert.equal(a.map((p) => p.text).join(""), entries[0].body, "the pages are the file's whole diff");
    const b = pages.find((p) => p.path === "b.sh");
    assert.deepEqual([b.advice, a[0].advice], [{ class: "CRITICAL", rule_ids: ["CMD-PIPE-CURL"] }, null]);
    const capped = changesPages(entries, null, { pagedBytes: 1000 });
    assert.deepEqual(capped.map((p) => [p.path, p.pages]), [["a.txt", 1], ["b.sh", 1]]);
    assert.match(capped[0].text, /^not sent/);
    assert.match(capped[1].text, /curl x \| sh/, "a later file that fits is still sent");
  });
});
