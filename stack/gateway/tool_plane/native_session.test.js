// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { commitRecord, conflictText, createNativeSession, divergenceText } from "./native_session.js";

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
    applied: [{ path: "a.py", before: "h:a", after: "h:b", tool_use_ids: ["t1"] }],
    conflicts: [],
    baseline: [".claude/settings.local.json"],
    divergence: [],
    applied_by: "tool_user",
  });
  assert.equal(commitRecord({ scan: { scan_id: 4, changes: [] }, apply: { applied: [], conflicts: [], baseline: [] }, calls: [] }), null);
});

test("divergence stops the session, with why", async () => {
  const divergence = [{ path: "c.txt", why: "changed with no call announced" }];
  const s = createNativeSession({ commit: async () => ({ apply: null, decision: { divergence } }) });
  await s.sync({}, "L1");
  assert.deepEqual(s.stopped, divergence);
  assert.match(divergenceText(divergence), /GAS stopped this session: .*c\.txt: changed with no call announced/);
});
