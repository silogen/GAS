// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The work's taint from its axis.taint rows (shared/work_taint.js), with the
// examples in stack/PLANNED_ROUTES.md, "Provenance across sessions".

import { test } from "node:test";
import assert from "node:assert/strict";

import { inheritedSessions, workTaint } from "./work_taint.js";

const tainted = (session, extra = {}) => ({ session, taint: { taint_id: `t-${session}`, reasons: ["outside_source"], tools: ["mcp__qa__ask"], cleared: null, ...extra } });
const cleared = (session, extra = {}) => ({ session, taint: { taint_id: `t-${session}`, reasons: ["outside_source"], cleared: { by: "bob", reason: "plain documentation" }, ...extra } });
const inherits = (session, from) => ({ session, taint: { taint_id: `t-${session}`, reasons: ["inherited"], inherited: from.map((s) => ({ session: s })), cleared: null } });
const holding = (rows) => workTaint(rows).sources.map((s) => s.session);

test("a work with no taint rows, or whose sessions are all cleared, is untainted", () => {
  assert.deepEqual(workTaint([]), { tainted: false, sources: [] });
  assert.equal(workTaint(null).tainted, false);
  assert.equal(workTaint([tainted("A"), cleared("A")]).tainted, false);
});

test("a session whose newest row is not cleared taints the work, and is shown with its evidence", () => {
  const evidence = [{ tool: "mcp__qa__ask", source_class: "outside", digest: "sha256:aa", reasons: ["outside_source"], classifier: null }];
  const work = workTaint([tainted("A", { rule_ids: ["R1"], digests: ["sha256:aa"], evidence })]);
  assert.equal(work.tainted, true);
  assert.deepEqual(work.sources, [
    {
      session: "A",
      taint_id: "t-A",
      reasons: ["outside_source"],
      tools: ["mcp__qa__ask"],
      rule_ids: ["R1"],
      digests: ["sha256:aa"],
      evidence: [{ tool: "mcp__qa__ask", source_class: "outside", digest: "sha256:aa", reasons: ["outside_source"] }],
    },
  ]);
  assert.deepEqual(holding([cleared("A"), tainted("A")]), ["A"], "a tainting row after a clear takes the clear back");
});

test("example 1: two taints, one clear. B did not inherit from A, so A is not lifted", () => {
  assert.deepEqual(holding([tainted("A"), tainted("B"), cleared("B")]), ["A"]);
});

test("example 2: a clear lifts what was inherited. C started tainted from A and is cleared, so the work is untainted", () => {
  assert.deepEqual(holding([tainted("A"), inherits("C", ["A"])]), ["A", "C"]);
  assert.deepEqual(holding([tainted("A"), inherits("C", ["A"]), cleared("C")]), []);
});

test("example 3: a later row taints the work again. A writes a tainting row after the row that named it", () => {
  const rows = [tainted("A"), inherits("B", ["A"]), cleared("B")];
  assert.deepEqual(holding(rows), [], "A is lifted");
  assert.deepEqual(holding([...rows, tainted("A")]), ["A"]);
});

test("a clear lifts only the sessions its inherited row named", () => {
  assert.deepEqual(holding([tainted("A"), inherits("C", ["A"]), tainted("B"), cleared("C")]), ["B"]);
});

test("a chain: each later session names every session holding the work, so one clear lifts them all", () => {
  const rows = [tainted("A"), inherits("C", ["A"]), inherits("E", ["A", "C"])];
  assert.deepEqual(holding(rows), ["A", "C", "E"]);
  assert.deepEqual(holding([...rows, cleared("E")]), []);
});

test("a delegate subagent's inherited_from names its parent, like inherited", () => {
  const sub = { session: "sub", taint: { taint_id: "t-P", reasons: ["inherited"], inherited_from: "P", cleared: null } };
  assert.deepEqual(inheritedSessions(sub.taint), ["P"]);
  assert.deepEqual(holding([tainted("P"), sub]), ["P", "sub"]);
  assert.deepEqual(holding([tainted("P"), sub, cleared("sub")]), [], "clearing the subagent lifts the parent it inherited from");
});

test("rows without a session or a taint are skipped", () => {
  assert.deepEqual(holding([{ session: null, taint: { cleared: null } }, { session: "A", taint: null }, tainted("B")]), ["B"]);
});
