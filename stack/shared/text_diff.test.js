// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { addedLines, linesOf, unifiedHunks } from "./text_diff.js";

const lines = (n, f = (i) => `line ${i}`) => Array.from({ length: n }, (_, i) => f(i + 1)).join("\n") + "\n";

test("a unified diff of two texts: hunks with three lines of context, line numbers from 1", () => {
  const before = lines(10);
  const after = before.replace("line 5\n", "line five\n");
  assert.equal(
    unifiedHunks(before, after),
    ["@@ -2,7 +2,7 @@", " line 2", " line 3", " line 4", "-line 5", "+line five", " line 6", " line 7", " line 8", ""].join("\n"),
  );
});

test("the same texts give no hunks; an empty side counts from line 0", () => {
  assert.equal(unifiedHunks("a\nb\n", "a\nb\n"), "");
  assert.equal(unifiedHunks("", "new\n"), "@@ -0,0 +1,1 @@\n+new\n");
  assert.equal(unifiedHunks("gone\n", ""), "@@ -1,1 +0,0 @@\n-gone\n");
});

test("changes far apart are separate hunks, close ones one hunk", () => {
  const before = lines(40);
  const far = before.replace("line 3\n", "THREE\n").replace("line 30\n", "THIRTY\n");
  assert.equal((unifiedHunks(far, before).match(/^@@/gm) ?? []).length, 2);
  const near = before.replace("line 3\n", "THREE\n").replace("line 8\n", "EIGHT\n");
  assert.equal((unifiedHunks(near, before).match(/^@@/gm) ?? []).length, 1);
});

test("applying the hunks to the old text gives the new one", () => {
  const before = lines(200, (i) => `row ${i % 7} ${i}`);
  const after = linesOf(before)
    .filter((_, i) => i % 11 !== 0)
    .map((l, i) => (i % 13 === 0 ? `${l} changed` : l))
    .concat(["appended"])
    .join("\n") + "\n";
  const out = [];
  const old = linesOf(before);
  let at = 0;
  for (const line of linesOf(unifiedHunks(before, after, { context: 0 }))) {
    const h = /^@@ -(\d+),(\d+) /.exec(line);
    if (h) {
      const start = Number(h[2]) === 0 ? Number(h[1]) : Number(h[1]) - 1;
      while (at < start) out.push(old[at++]);
    } else if (line.startsWith("-")) at += 1;
    else if (line.startsWith("+")) out.push(line.slice(1));
  }
  while (at < old.length) out.push(old[at++]);
  assert.equal(out.join("\n") + "\n", after);
});

test("an edit script longer than maxEdits gives null, not a slow diff", () => {
  const before = lines(500, (i) => `a${i}`);
  const after = lines(500, (i) => `b${i}`);
  assert.equal(unifiedHunks(before, after, { maxEdits: 100 }), null);
  assert.equal(addedLines(before, after, { maxEdits: 100 }), null);
  assert.ok(unifiedHunks(before, after, { maxEdits: 1000 }));
});

test("with one side empty, or all that differs added or removed in one place, any number of lines is diffed", () => {
  const many = lines(500, (i) => `n${i}`);
  assert.match(unifiedHunks("", many, { maxEdits: 10 }), /^@@ -0,0 \+1,500 @@\n\+n1\n/);
  assert.match(unifiedHunks(many, "", { maxEdits: 10 }), /^@@ -1,500 \+0,0 @@\n-n1\n/);
  assert.equal(addedLines("head\n", `head\n${many}`, { maxEdits: 10 }), many.replace(/\n$/, ""));
});

test("addedLines is only what the new text adds", () => {
  assert.equal(addedLines("keep\nold\n", "keep\nnew one\nnew two\n"), "new one\nnew two");
  assert.equal(addedLines("same\n", "same\n"), "");
});
