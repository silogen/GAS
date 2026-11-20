// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { applyRefusedText, commitRecord, conflictText, createNativeSession, divergenceText } from "./native_session.js";

const EDIT = { id: "t1", name: "Edit", path: "a.py", input: { file_path: "/work/project/a.py", old_string: "x", new_string: "y" }, allow: true };
const tools = [{ name: "Read" }];
const result = (id, is_error = false, content = "ok") => ({ type: "tool_result", tool_use_id: id, content, ...(is_error ? { is_error } : {}) });
const request = (results, withTools = true) => ({
  ...(withTools ? { tools } : {}),
  messages: [{ role: "user", content: "go" }, { role: "assistant", content: [] }, { role: "user", content: results }],
});

test("only released native writes join the chain, and a request without every result is no sync point", () => {
  const s = createNativeSession({ commit: async () => ({}) });
  s.announce([EDIT, { ...EDIT, id: "t2", allow: false }, { id: "t3", name: "Read", path: "a.py", input: {}, allow: true }, { id: "t4", name: "mcp__axis__run", allow: false, split: true }]);
  assert.deepEqual(s.pending().map((p) => p.id), ["t1"]);
  assert.equal(s.isSyncPoint(request([])), false, "the Edit's result has not come");
  s.observe(request([result("t1")], false));
  assert.equal(s.isSyncPoint(request([result("t1")], false)), false, "a side request, offering no tools, never commits");
  assert.equal(s.isSyncPoint(request([result("t1")])), true);
  assert.equal(s.pending()[0].status, "done");
});

test("a sync point commits what Claude Code reported, done or failed, and clears the chain", async () => {
  const seen = [];
  const s = createNativeSession({ commit: async (sandbox, q) => (seen.push(q), { scan: {}, decision: {}, apply: { applied: ["a.py"], conflicts: [] } }) });
  s.announce([EDIT, { ...EDIT, id: "t2", path: "b.py" }]);
  s.observe(request([result("t1"), result("t2", true, "Edit failed")]));
  const out = await s.sync({}, "L1");
  assert.deepEqual(seen[0].calls.map((c) => [c.id, c.status]), [["t1", "done"], ["t2", "failed"]]);
  assert.equal(seen[0].lease, "L1");
  assert.deepEqual(out.conflicted, []);
  assert.deepEqual(s.pending(), []);
  assert.equal(s.isSyncPoint(request([])), true, "with nothing pending, every main-loop request is a sync point");
});

test("a conflicted call's result is rewritten to the conflict's error, now and in every later request", async () => {
  const s = createNativeSession({ commit: async () => ({ apply: { applied: [], conflicts: [{ path: "a.py" }] } }) });
  s.announce([EDIT]);
  const body = request([result("t1", false, "The file /work/project/a.py has been updated.")]);
  s.observe(body);
  assert.deepEqual((await s.sync({}, "L1")).conflicted, ["t1"]);
  assert.equal(s.rewrite(body), 1);
  const [r] = body.messages[2].content;
  assert.deepEqual(r, { type: "tool_result", tool_use_id: "t1", content: conflictText("/work/project/a.py"), is_error: true });
  assert.equal(s.rewrite(body), 0, "already rewritten");
  const later = request([result("t1", false, "The file /work/project/a.py has been updated.")]);
  assert.equal(s.rewrite(later), 1, "the same in every later request");
});

test("the ledger's record of a commit names each file, its hashes and its calls, and nothing for a commit that did nothing", async () => {
  const scan = { scan_id: 3, changes: [{ path: "a.py", before: { hash: "h:a" }, after: { hash: "h:b" } }] };
  const s = createNativeSession({ commit: async () => ({ scan, decision: { divergence: [] }, apply: { applied: ["a.py"], conflicts: [], baseline: [".claude/settings.local.json"] } }) });
  s.announce([EDIT]);
  s.observe(request([result("t1")]));
  assert.deepEqual(commitRecord(await s.sync({}, "L1")), {
    scan_id: 3,
    applied: [{ path: "a.py", before: "h:a", after: "h:b", provenance: "call", tool_use_ids: ["t1"] }],
    conflicts: [],
    rewinds_refused: [],
    baseline: [".claude/settings.local.json"],
    divergence: [],
    applied_by: "tool_user",
  });
  assert.equal(commitRecord({ scan: { scan_id: 4, changes: [] }, apply: { applied: [], conflicts: [], baseline: [] }, calls: [] }), null);
  const rewind = commitRecord({
    scan: { scan_id: 5, changes: [{ path: "a.py", before: { hash: "h:b" }, after: { hash: "h:a" } }] },
    rewound: ["a.py"],
    refused: [{ path: "b.py", reason: "the policy does not allow it." }],
    apply: { applied: ["a.py"], conflicts: [], baseline: [], reset: ["b.py"] },
    calls: [],
  });
  assert.deepEqual(rewind.applied, [{ path: "a.py", before: "h:b", after: "h:a", provenance: "rewind", tool_use_ids: [] }]);
  assert.deepEqual(rewind.rewinds_refused, [{ path: "b.py", reason: "the policy does not allow it." }]);
});

test("each commit that applies records its files' states with the lease, the rewind targets the next commit is given", async () => {
  const seen = [];
  const scans = [
    { scan_id: 1, changes: [{ path: "a.py", before: { hash: "h:o" }, after: { hash: "h:a" } }, { path: "n.py", after: { hash: "h:n", executable: true } }] },
    { scan_id: 2, changes: [] },
  ];
  const s = createNativeSession({
    commit: async (sandbox, q) => (seen.push(new Map([...q.states].map(([p, l]) => [p, l.map((x) => ({ ...x }))]))), { scan: scans[seen.length - 1], apply: { applied: seen.length === 1 ? ["a.py", "n.py"] : [], conflicts: [] } }),
  });
  await s.sync({}, "L1");
  assert.deepEqual(s.held("a.py"), [{ hash: "h:o", executable: false, lease: "L1" }, { hash: "h:a", executable: false, lease: "L1" }]);
  assert.deepEqual(s.held("n.py"), [{ hash: null, executable: false, lease: "L1" }, { hash: "h:n", executable: true, lease: "L1" }], "before it was made, it was no file");
  await s.sync({}, "L2");
  assert.deepEqual(seen[1].get("a.py").map((x) => x.hash), ["h:o", "h:a"]);
  s.record("a.py", { hash: "h:o" }, "L1");
  assert.equal(s.held("a.py").length, 2, "a state is kept once per lease");
});

test("a rewind not kept is told in a note on the request's user message, in that request and every later one that carries the message", async () => {
  const refused = [{ path: "b.py", reason: "the policy does not allow it." }];
  const s = createNativeSession({
    commit: async () => ({ scan: { changes: [] }, rewound: ["c.py"], refused, apply: { applied: [], conflicts: [{ path: "c.py" }], baseline: [], reset: ["b.py"] } }),
  });
  const prompt = { tools, messages: [{ role: "user", content: "earlier" }, { role: "assistant", content: [{ type: "text", text: "done" }] }, { role: "user", content: "now this" }] };
  const out = await s.sync({}, "L2", { body: prompt });
  const note = `${refusedNote}\n${conflictNote}`;
  assert.deepEqual(out.told, [refusedNote, conflictNote]);
  assert.equal(s.rewrite(prompt), 1);
  assert.deepEqual(prompt.messages[2].content, [{ type: "text", text: "now this" }, { type: "text", text: note }]);
  assert.equal(s.rewrite(prompt), 0, "once per request");
  const later = {
    tools,
    messages: [
      { role: "user", content: "earlier" },
      { role: "assistant", content: [{ type: "text", text: "done" }] },
      { role: "user", content: [{ type: "text", text: "now this", cache_control: { type: "ephemeral" } }] },
      { role: "assistant", content: [{ type: "text", text: "ok" }] },
      { role: "user", content: "next" },
    ],
  };
  assert.equal(s.rewrite(later), 1, "a cache marker moved onto the message changes nothing");
  assert.equal(later.messages[2].content.at(-1).text, note);
  const rewound = { tools, messages: [{ role: "user", content: "earlier" }, { role: "assistant", content: [] }, { role: "user", content: "something else" }] };
  assert.equal(s.rewrite(rewound), 0, "a conversation rewound past the message carries no note");
});

const refusedNote = "GAS did not keep the rewind of /work/project/b.py: the policy does not allow it. It holds what it held before the rewind; read it again before you change it.";
const conflictNote = "GAS did not keep the rewind of /work/project/c.py: a command changed it since it was last kept, so it holds what that command left. Read it again before you change it.";

test("an apply AXIS refuses stops the session with apply_refused, its own reason, recorded and never swallowed", async () => {
  const s = createNativeSession({
    commit: async () => {
      throw new Error("rejected: apply_refused: a.py: write: Permission denied (exit 1: AXIS: denied)");
    },
  });
  s.announce([EDIT]);
  s.observe(request([result("t1")]));
  const out = await s.sync({}, "L1");
  assert.equal(s.stopped, null, "it is no divergence");
  assert.equal(s.stopText, applyRefusedText(out.apply_refused));
  assert.match(s.stopText, /refused \(rejected: apply_refused: a\.py: write/);
  assert.deepEqual([commitRecord(out).apply_refused, commitRecord(out).divergence], [out.apply_refused, []]);
  const other = createNativeSession({ commit: async () => Promise.reject(new Error("view: scan 3 is not the last scan")) });
  await assert.rejects(other.sync({}, "L1"), /not the last scan/, "any other failure is the request's, not a stop");
  assert.equal(other.stopText, null);
});

test("a rewind of the conversation only: a shorter history is no error, needs no result of its own, and commits nothing new", async () => {
  const commits = [];
  const s = createNativeSession({ commit: async (sandbox, q) => (commits.push(q), { scan: { changes: [] }, apply: { applied: [], conflicts: [{ path: "a.py" }] } }) });
  s.announce([EDIT]);
  s.observe(request([result("t1")]));
  await s.sync({}, "L1");
  const shorter = { tools, messages: [{ role: "user", content: "start over from here" }] };
  s.observe(shorter);
  assert.equal(s.isSyncPoint(shorter), true);
  assert.equal(s.rewrite(shorter), 0, "the conflicted call left the history: it is never looked up");
  await s.sync({}, "L1", { body: shorter });
  assert.deepEqual(commits.at(-1).calls, []);
  assert.equal(s.stopText, null);
});

test("divergence stops the session, with why", async () => {
  const divergence = [{ path: "c.txt", why: "changed with no call announced" }];
  const s = createNativeSession({ commit: async () => ({ apply: null, decision: { divergence } }) });
  await s.sync({}, "L1");
  assert.deepEqual(s.stopped, divergence);
  assert.match(divergenceText(divergence), /GAS stopped this session: .*c\.txt: changed with no call announced/);
});
