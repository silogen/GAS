// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { commitView, justify } from "./native_commit.js";

const h = (s) => `h:${s}`;
const file = (lease, after) => ({ after: after === null ? null : Buffer.from(after), lease: lease === null ? null : { hash: h(lease), bytes: Buffer.from(lease) } });
const change = (path, before, after, extra = {}) => ({ path, ...(before === null ? {} : { before: { hash: h(before) } }), ...(after === null ? {} : { after: { hash: h(after) } }), ...extra });
const edit = (id, path, old_string, new_string, status = "done") => ({ id, tool: "Edit", path, input: { old_string, new_string }, status });
const write = (id, path, content, status = "done") => ({ id, tool: "Write", path, input: { content }, status });

test("changes the calls explain are applied, from the scan's before to its after", () => {
  const scan = { changes: [change("a.py", "x = 1\n", "x = 2\n"), change("new.py", null, "n\n")], irregular: [] };
  const files = new Map([["a.py", file("x = 1\n", "x = 2\n")], ["new.py", file(null, "n\n")]]);
  const d = justify({ scan, files, calls: [edit("t1", "a.py", "x = 1", "x = 2"), write("t2", "new.py", "n\n")] });
  assert.deepEqual(d, {
    apply: [{ path: "a.py", expect: h("x = 1\n"), after: h("x = 2\n") }, { path: "new.py", expect: null, after: h("n\n") }],
    baseline: [],
    conflicts: [],
    divergence: [],
  });
});

test("a change no call explains is divergence: none announced, another content, a delete, a link", () => {
  const scan = {
    changes: [change("a.py", "a\n", "b\n"), change("w.py", "w\n", "planted\n"), change("gone.py", "g\n", null)],
    irregular: [{ path: "link", kind: "symlink" }],
  };
  const files = new Map([["a.py", file("a\n", "b\n")], ["w.py", file("w\n", "planted\n")], ["gone.py", file("g\n", null)]]);
  const d = justify({ scan, files, calls: [write("t1", "w.py", "announced\n"), edit("t2", "gone.py", "g", "h")] });
  assert.deepEqual(
    d.divergence.map((x) => x.path).sort(),
    ["a.py", "gone.py", "link", "w.py"],
  );
  assert.equal(d.apply.length, 0);
  assert.match(d.divergence.find((x) => x.path === "a.py").why, /no call announced/);
  assert.match(d.divergence.find((x) => x.path === "link").why, /symlink/);
});

test("a lease file a call changed since the view's copy is a conflict, sent to the apply so the runner resets the view", () => {
  const scan = { changes: [change("a.py", "v\n", "mine\n")], irregular: [] };
  const files = new Map([["a.py", file("theirs\n", "mine\n")]]);
  const d = justify({ scan, files, calls: [write("t1", "a.py", "mine\n")] });
  assert.deepEqual(d.conflicts, [{ path: "a.py", ids: ["t1"] }]);
  assert.deepEqual(d.apply, [{ path: "a.py", expect: h("v\n"), after: h("mine\n") }]);
  assert.deepEqual(d.divergence, []);
});

test("the baseline is taken, another path GAS never syncs is divergence", () => {
  const scan = { changes: [change(".claude/settings.local.json", null, "{}", { refused: true }), change(".vscode/settings.json", null, "{}", { refused: true })], irregular: [] };
  const d = justify({ scan, files: new Map(), calls: [] });
  assert.deepEqual(d.baseline, [".claude/settings.local.json"]);
  assert.deepEqual(d.divergence.map((x) => x.path), [".vscode/settings.json"]);
});

test("a failed call is no part of the chain: its change there is divergence, its absence is right", () => {
  const scan = { changes: [change("a.py", "a\n", "b\n")], irregular: [] };
  const files = new Map([["a.py", file("a\n", "b\n")]]);
  assert.match(justify({ scan, files, calls: [edit("t1", "a.py", "a", "b", "failed")] }).divergence[0].why, /no call announced/);
  assert.deepEqual(justify({ scan: { changes: [], irregular: [] }, files: new Map([["a.py", file("a\n", null)]]), calls: [edit("t1", "a.py", "a", "b", "failed")] }).divergence, []);
});

test("a call reported done that left the file as it was is divergence, unless it wrote what was there", () => {
  const files = new Map([["a.py", { after: null, lease: { hash: h("a\n"), bytes: Buffer.from("a\n") } }]]);
  const none = { changes: [], irregular: [] };
  assert.match(justify({ scan: none, files, calls: [edit("t1", "a.py", "a", "b")] }).divergence[0].why, /reported done, but the file did not change/);
  assert.deepEqual(justify({ scan: none, files, calls: [write("t1", "a.py", "a\n")] }).divergence, []);
});

test("two Edits to one file are committed from the first's result", () => {
  const scan = { changes: [change("a.py", "a = 1\nb = 1\n", "a = 2\nb = 2\n")], irregular: [] };
  const files = new Map([["a.py", file("a = 1\nb = 1\n", "a = 2\nb = 2\n")]]);
  const d = justify({ scan, files, calls: [edit("t1", "a.py", "a = 1", "a = 2"), edit("t2", "a.py", "b = 1", "b = 2")] });
  assert.equal(d.apply.length, 1);
  assert.deepEqual(d.divergence, []);
});

test("commitView scans, reads the changed and called paths, and applies only when nothing diverged", async () => {
  const asked = [];
  const sandbox = {
    viewScan: async () => (asked.push("scan"), { scan_id: 7, changes: [change("a.py", "a\n", "b\n"), change(".claude/settings.local.json", null, "{}", { refused: true })], irregular: [] }),
    viewRead: async (q) => (asked.push(["read", q]), [{ path: "a.py", after: Buffer.from("b\n").toString("base64"), lease: { hash: h("a\n"), bytes: Buffer.from("a\n").toString("base64") } }]),
    viewApply: async (q) => (asked.push(["apply", q]), { applied: ["a.py"], conflicts: [], baseline: [".claude/settings.local.json"], duration_ms: 1 }),
  };
  const done = await commitView(sandbox, { lease: "L1", calls: [edit("t1", "a.py", "a", "b")] });
  assert.deepEqual(asked[1], ["read", { lease: "L1", scanId: 7, paths: ["a.py"] }], "never a path GAS never syncs");
  assert.deepEqual(asked[2][1].entries, [{ path: "a.py", expect: h("a\n"), after: h("b\n") }]);
  assert.deepEqual(asked[2][1].baseline, [".claude/settings.local.json"]);
  assert.deepEqual(done.apply.applied, ["a.py"]);

  asked.length = 0;
  const diverged = await commitView(sandbox, { lease: "L1", calls: [] });
  assert.equal(diverged.apply, null);
  assert.ok(!asked.some((a) => Array.isArray(a) && a[0] === "apply"), "nothing is applied when anything diverged");
});
