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
    rewinds: [],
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
  assert.match(justify({ scan, files, calls: [edit("t1", "a.py", "a", "b", "failed")] }).divergence[0].why, /reported failed/);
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

const held = (entries) => new Map(Object.entries(entries).map(([path, list]) => [path, list.map(([s, lease]) => ({ hash: s === null ? null : h(s), executable: false, lease }))]));

test("a change with no call, back to a state the file held this session, is a rewind; to any other, divergence", () => {
  const states = held({ "a.py": [["x = 1\n", "L1"], ["x = 2\n", "L1"]], "b.py": [["old\n", "L0"]], "n.py": [[null, "L1"], ["n\n", "L1"]] });
  const scan = { changes: [change("a.py", "x = 2\n", "x = 1\n"), change("b.py", "new\n", "old\n"), change("n.py", "n\n", null), change("c.py", "c\n", "x = 1\n")], irregular: [] };
  const files = new Map([["a.py", file("x = 2\n", "x = 1\n")], ["b.py", file("new\n", "old\n")], ["n.py", file("n\n", null)], ["c.py", file("c\n", "x = 1\n")]]);
  const d = justify({ scan, files, calls: [], states, lease: "L1" });
  assert.deepEqual(d.rewinds, [
    { path: "a.py", expect: h("x = 2\n"), after: h("x = 1\n"), current: true },
    { path: "b.py", expect: h("new\n"), after: h("old\n"), current: false },
    { path: "n.py", expect: h("n\n"), after: null, current: true },
  ]);
  assert.deepEqual(d.divergence, [{ path: "c.py", why: "changed with no call announced, and to no state it held this session" }], "another file's state is not this one's");
});

test("a rewind must match the state's executable bit, and a file with a call this commit is checked against its calls, never taken as a rewind", () => {
  const states = held({ "a.py": [["x = 1\n", "L1"]] });
  const exec = { changes: [change("a.py", "x = 2\n", "x = 1\n", { after: { hash: h("x = 1\n"), executable: true } })], irregular: [] };
  assert.equal(justify({ scan: exec, files: new Map([["a.py", file("x = 2\n", "x = 1\n")]]), calls: [], states, lease: "L1" }).divergence.length, 1);
  const called = { changes: [change("a.py", "x = 2\n", "x = 1\n")], irregular: [] };
  const d = justify({ scan: called, files: new Map([["a.py", file("x = 2\n", "x = 1\n")]]), calls: [write("t1", "a.py", "other\n")], states, lease: "L1" });
  assert.deepEqual([d.rewinds.length, d.divergence.length], [0, 1]);
});

test("commitView judges each rewind: what is allowed is applied, what is refused has its view copy reset; by default only this lease's states", async () => {
  const asked = [];
  const sandbox = {
    viewScan: async () => ({ scan_id: 9, changes: [change("a.py", "x = 2\n", "x = 1\n"), change("b.py", "new\n", "old\n"), change("n.py", "n\n", null)], irregular: [] }),
    viewRead: async () => [
      { path: "a.py", after: Buffer.from("x = 1\n").toString("base64"), lease: { hash: h("x = 2\n"), bytes: Buffer.from("x = 2\n").toString("base64") } },
      { path: "b.py", after: Buffer.from("old\n").toString("base64"), lease: { hash: h("new\n"), bytes: Buffer.from("new\n").toString("base64") } },
      { path: "n.py", lease: { hash: h("n\n"), bytes: Buffer.from("n\n").toString("base64") } },
    ],
    viewApply: async (q) => (asked.push(q), { applied: q.entries.map((e) => e.path), conflicts: [], baseline: [], reset: q.reset, duration_ms: 1 }),
  };
  const states = held({ "a.py": [["x = 1\n", "L1"]], "b.py": [["old\n", "L0"]], "n.py": [[null, "L0"]] });
  const judged = [];
  const judgeRewind = async (r) => (judged.push(r), r.path === "b.py" ? { allow: false, reason: "the policy does not allow it." } : { allow: true });
  const out = await commitView(sandbox, { lease: "L1", calls: [], states, judgeRewind });
  assert.deepEqual(judged, [
    { id: "gas-rewind:9:a.py", path: "a.py", content: "x = 1\n", current: true },
    { id: "gas-rewind:9:b.py", path: "b.py", content: "old\n", current: false },
    { id: "gas-rewind:9:n.py", path: "n.py", content: null, current: false },
  ]);
  assert.deepEqual(asked[0].entries, [{ path: "a.py", expect: h("x = 2\n"), after: h("x = 1\n") }, { path: "n.py", expect: h("n\n"), after: null }]);
  assert.deepEqual(asked[0].reset, ["b.py"]);
  assert.deepEqual([out.rewound, out.refused], [["a.py", "n.py"], [{ path: "b.py", reason: "the policy does not allow it." }]]);

  asked.length = 0;
  const plain = await commitView(sandbox, { lease: "L1", calls: [], states });
  assert.deepEqual(plain.rewound, ["a.py"]);
  assert.deepEqual(asked[0].reset, ["b.py", "n.py"], "an earlier lease's state with nothing to judge it again is refused");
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
