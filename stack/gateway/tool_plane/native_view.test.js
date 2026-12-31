// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { createNativeSession } from "./native_session.js";
import { createNativeView, notKeptText } from "./native_view.js";

const EDIT = (id, path = "a.py") => ({ id, name: "Edit", path, input: { file_path: `/work/project/${path}`, old_string: "x", new_string: "y" }, allow: true });
const tools = [{ name: "Read" }];
const result = (id, content = "ok") => ({ type: "tool_result", tool_use_id: id, content });
const request = (results) => ({ tools, messages: [{ role: "user", content: "go" }, { role: "assistant", content: [] }, { role: "user", content: results }] });

/** A view over a fake sandbox: `states` is the lease authority, `commits`
 *  what each commit was asked. */
function fixture({ commit, policyFor = (id) => `policy of ${id}` } = {}) {
  const log = [];
  const states = { L1: "ACTIVE", L2: "ACTIVE" };
  const ended = new Set();
  const withdrawn = new Set();
  const records = [];
  const commits = [];
  const session = createNativeSession({
    commit: commit ?? (async (sandbox, q) => (commits.push(q), { scan: { scan_id: commits.length, changes: [] }, apply: { applied: [], conflicts: [], baseline: [] } })),
  });
  const executor = {
    axisMode: "per_call",
    viewLeaseId: null,
    fills: [],
    view: async (lease, fn) => (executor.viewLeaseId === lease ? fn({}, `dir-${lease}`) : null),
    fillView: async (lease) => (executor.fills.push(lease), (executor.viewLeaseId = lease), { written: 1, removed: 0 }),
  };
  const prepared = [];
  const view = createNativeView({
    session,
    executor,
    prepare: async (lease) => prepared.push(lease),
    leaseState: (id) => states[id] ?? null,
    endedHere: (id) => ended.has(id),
    withdrawn: (id) => withdrawn.has(id),
    policyFor,
    onRecord: (r) => records.push(r),
    log: (...a) => log.push(a.join(" ")),
  });
  return { session, executor, view, states, ended, withdrawn, records, commits, prepared };
}

test("a turn's first native call fills the view from its lease, seeded first, once; a lease not ACTIVE is never filled", async () => {
  const f = fixture();
  assert.equal(await f.view.ensure("L1"), true);
  assert.equal(await f.view.ensure("L1"), true);
  assert.deepEqual([f.prepared, f.executor.fills, f.view.lease], [["L1"], ["L1"], "L1"]);
  f.states.L3 = "REVOKED";
  assert.equal(await f.view.ensure("L3"), false);
  assert.equal(await f.view.ensure(null), false);
  assert.deepEqual(f.executor.fills, ["L1"], "no fill from a lease that cannot run");
  const [a, b] = await Promise.all([f.view.ensure("L2"), f.view.ensure("L2")]);
  assert.deepEqual([a, b, f.executor.fills], [true, true, ["L1", "L2"]], "two calls at once wait for one fill");
});

test("a sync point commits under the lease the view holds, and the ledger record names it", async () => {
  const commit = async (sandbox, q) => ({ scan: { scan_id: 4, changes: [{ path: "a.py", before: { hash: "h:a" }, after: { hash: "h:b" } }] }, apply: { applied: ["a.py"], conflicts: [], baseline: [] }, lease: q.lease });
  const f = fixture({ commit });
  assert.deepEqual(await f.view.sync(request([])), { changed: false }, "before the first fill there is nothing to commit");
  await f.view.ensure("L1");
  f.session.announce([EDIT("t1")]);
  await f.view.sync(request([result("t1")]));
  assert.equal(f.records.length, 1);
  assert.equal(f.records[0].lease_id, "L1");
  const evidence = f.records[0];
  assert.deepEqual([evidence.axis_mode_requested, evidence.axis_mode_effective, evidence.axis_invoked, evidence.axis_enforced],
    ["per_call", "per_call", true, null]);
  assert.match(evidence.policy_digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(evidence.axis_starts, 1);
  assert.ok(evidence.wall_ms >= 0);
  assert.deepEqual(f.records[0].applied.map((a) => [a.path, a.tool_use_ids]), [["a.py", ["t1"]]]);
});

test("a lease revoked before its calls were kept: each result says so, the drop is in the ledger, and the next fill resets the view", async () => {
  const f = fixture();
  await f.view.ensure("L1");
  f.session.announce([EDIT("t1"), EDIT("t2", "b.py")]);
  f.states.L1 = "REVOKED";
  const body = request([result("t1"), result("t2")]);
  assert.deepEqual(await f.view.sync(body), { changed: true });
  assert.equal(f.commits.length, 0, "nothing is committed under a revoked lease");
  assert.deepEqual(body.messages[2].content.map((r) => [r.content, r.is_error]), [
    [notKeptText("/work/project/a.py"), true],
    [notKeptText("/work/project/b.py"), true],
  ]);
  assert.deepEqual(f.records.map((r) => [r.lease_id, r.dropped_because, r.dropped.map((d) => d.path)]), [["L1", "lease_revoked", ["a.py", "b.py"]]]);
  assert.equal(f.records[0].axis_invoked, false);
  assert.equal(f.records[0].axis_starts, 0);
  assert.equal(f.view.lease, null);
  const later = request([result("t1")]);
  await f.view.sync(later);
  assert.equal(later.messages[2].content[0].content, notKeptText("/work/project/a.py"), "and in every later request");
  assert.equal(await f.view.ensure("L2"), true);
  assert.deepEqual(f.executor.fills, ["L1", "L2"], "the next lease's fill resets the view");
});

test("a lease gone from the sandbox before its calls were kept drops them too; one ended here at a turn boundary keeps them", async () => {
  const f = fixture();
  await f.view.ensure("L1");
  f.session.announce([EDIT("t1")]);
  f.executor.viewLeaseId = null;
  await f.view.sync(request([result("t1")]));
  assert.equal(f.records[0].dropped_because, "lease_gone");

  const g = fixture();
  await g.view.ensure("L1");
  g.session.announce([EDIT("t1")]);
  g.states.L1 = "REVOKED";
  g.ended.add("L1");
  await g.view.sync(request([result("t1")]));
  assert.deepEqual([g.commits.length, g.commits[0].lease], [1, "dir-L1"], "committed under the lease it was granted under");
});

test("a lease whose catalog row was withdrawn keeps none of its calls, though it is ACTIVE or ended here at a turn boundary, and is not filled again", async () => {
  for (const ended of [false, true]) {
    const f = fixture();
    await f.view.ensure("L1");
    f.session.announce([EDIT("t1")]);
    if (ended) {
      f.states.L1 = "REVOKED";
      f.ended.add("L1");
    }
    f.withdrawn.add("L1");
    const body = request([result("t1")]);
    assert.deepEqual(await f.view.sync(body), { changed: true });
    assert.deepEqual([f.commits.length, f.records[0].dropped_because], [0, "row_withdrawn"]);
    assert.equal(body.messages[2].content[0].content, notKeptText("/work/project/a.py"));
    f.states.L1 = "ACTIVE";
    assert.equal(await f.view.ensure("L1"), false);
  }
});

test("a switch to the next lease with calls still pending does not keep them", async () => {
  const f = fixture();
  await f.view.ensure("L1");
  f.session.announce([EDIT("t1")]);
  await f.view.ensure("L2");
  assert.deepEqual(f.records.map((r) => r.dropped_because), ["turn_ended"]);
  const body = request([result("t1")]);
  await f.view.sync(body);
  assert.equal(body.messages[2].content[0].content, notKeptText("/work/project/a.py"));
  assert.equal(f.commits.length, 1, "and the request commits under the new lease, with nothing pending");
  assert.deepEqual(f.commits[0].calls, []);
});

test("the apply runs under the lease's own policy; a lease none passes its pin for stops the session with apply_refused", async () => {
  const policies = { L1: "policy of L1" };
  const f = fixture({ policyFor: (id) => policies[id] ?? null });
  await f.view.ensure("L1");
  await f.view.sync(request([]));
  assert.equal(f.commits[0].policy, "policy of L1");
  await f.view.ensure("L2");
  f.session.announce([EDIT("t1")]);
  const out = await f.view.sync(request([result("t1")]));
  assert.match(out.refuse, /GAS stopped this session: .*no AXIS policy for lease L2 passes its pin/);
  assert.equal(f.commits.length, 1, "nothing is applied under a policy that is not the lease's");
  assert.deepEqual([f.records.at(-1).lease_id, f.records.at(-1).apply_refused], ["L2", "no AXIS policy for lease L2 passes its pin"]);
  assert.equal(f.records.at(-1).axis_invoked, false);
  assert.match((await f.view.sync(request([]))).refuse, /no AXIS policy/, "and every later request is refused");

  const bare = fixture({ policyFor: null });
  await bare.view.ensure("L1");
  assert.match((await bare.view.sync(request([]))).refuse, /no AXIS policy for lease L1/, "without policyFor, never the sandbox's baked policy");
  assert.equal(bare.commits.length, 0);
});

test("what a GAS call changed, copied back into the view, is a rewind target under that call's lease", () => {
  const f = fixture();
  f.view.copied({
    leaseId: "L1",
    copy: {
      changes: [
        { path: "out.txt", after: { hash: "h:o", executable: false } },
        { path: "a.py", before: { hash: "h:a" }, after: { hash: "h:b", executable: true } },
        { path: ".envrc", after: { hash: "h:e" }, refused: true },
      ],
    },
  });
  assert.deepEqual(f.session.held("out.txt").map((s) => [s.hash, s.lease]), [[null, "L1"], ["h:o", "L1"]]);
  assert.deepEqual(f.session.held("a.py").map((s) => [s.hash, s.executable]), [["h:a", false], ["h:b", true]]);
  assert.deepEqual(f.session.held(".envrc"), [], "never a path GAS never syncs");
});
