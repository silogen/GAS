// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The work's taint from its axis.taint rows (shared/work_taint.js), with the
// examples in stack/PLANNED_ROUTES.md, "Provenance across sessions".

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SqliteSink } from "./sqlite_sink.js";
import { carriedBy, inheritedSessions, workTaint } from "./work_taint.js";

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
      carried_by: ["files", "conversation"],
      wrote_base: null,
      wrote_at: null,
      wrote_generation: null,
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

test("a taint carries through the files when the session wrote after it, through the conversation when the later session continues it", () => {
  const c1 = "11111111-1111-4111-8111-111111111111";
  const c2 = "22222222-2222-4222-8222-222222222222";
  const searched = tainted("A", { wrote: false, conversation_id: c1 });
  assert.deepEqual(holding([searched]), ["A"], "a session whose conversation is not known may be continuing A's");
  assert.deepEqual(workTaint([searched], { conversation: c2 }), { tainted: false, sources: [] }, "a new conversation, no file written after it");
  assert.deepEqual(workTaint([searched], { conversation: c1 }).sources.map((s) => s.carried_by), [["conversation"]]);

  const wrote = tainted("A", { wrote: true, conversation_id: c1 });
  assert.deepEqual(workTaint([wrote], { conversation: c2 }).sources.map((s) => s.carried_by), [["files"]]);
  assert.deepEqual(workTaint([wrote], { conversation: c1 }).sources.map((s) => s.carried_by), [["files", "conversation"]]);

  assert.deepEqual(carriedBy({ cleared: null }, c2), ["files", "conversation"], "a row that does not say carries both ways");
  assert.deepEqual(carriedBy({ wrote: false, conversation_id: null }, c2), ["conversation"], "no conversation of its own: any session may be continuing it");
});

test("a source that no longer carries is not lifted either: a resume of its conversation still finds it", () => {
  const c1 = "11111111-1111-4111-8111-111111111111";
  const c2 = "22222222-2222-4222-8222-222222222222";
  const rows = [tainted("A", { wrote: false, conversation_id: c1 }), tainted("B", { wrote: false, conversation_id: c2 })];
  assert.deepEqual(holding([...rows]), ["A", "B"]);
  assert.equal(workTaint(rows, { conversation: "33333333-3333-4333-8333-333333333333" }).tainted, false);
  assert.deepEqual(workTaint(rows, { conversation: c2 }).sources.map((s) => s.session), ["B"]);
});

test("rows without a session or a taint are skipped", () => {
  assert.deepEqual(holding([{ session: null, taint: { cleared: null } }, { session: "A", taint: null }, tainted("B")]), ["B"]);
});

// SqliteSink.taintHistory gives each session's newest row only. Every row the
// gateway writes carries the session's whole taint so far (its `inherited`
// list and its clear), so the newest one is enough for the fold.
async function ledger(t) {
  const dir = await mkdtemp(join(tmpdir(), "work-taint-sink-"));
  const sink = new SqliteSink({ dbPath: join(dir, "audit.db") });
  t.after(async () => {
    sink.close?.();
    await rm(dir, { recursive: true, force: true });
  });
  const row = (session, taint) => ({ event: "axis.taint", time: Date.now() / 1000, campaign_id: "root-1", identity: { session }, taint });
  const write = (rows) => sink.runInWriteTx(() => rows.forEach((r) => sink.insertEvent(row(r.session, r.taint))));
  return { sink, write };
}

test("taintHistory gives each session's newest row, in ledger order, and nothing of another work", async (t) => {
  const { sink, write } = await ledger(t);
  write([
    tainted("A", { generation: 1 }),
    tainted("B", { generation: 1 }),
    tainted("A", { generation: 2 }),
    cleared("A", { generation: 2 }),
  ]);
  sink.emit({ event: "axis.taint", time: Date.now() / 1000, campaign_id: "root-2", identity: { session: "X" }, taint: tainted("X").taint });
  assert.deepEqual(
    sink.taintHistory("root-1").map((r) => [r.session, r.taint.generation, Boolean(r.taint.cleared)]),
    [["B", 1, false], ["A", 2, true]],
  );
});

test("the examples hold on newest rows only, as the gateway writes them", async (t) => {
  const { sink, write } = await ledger(t);
  write([tainted("A"), inherits("C", ["A"])]);
  assert.deepEqual(holding(sink.taintHistory("root-1")), ["A", "C"]);
  write([cleared("C", { inherited: [{ session: "A" }] })]);
  assert.deepEqual(holding(sink.taintHistory("root-1")), [], "example 2: C's clear lifts A");
  write([tainted("A")]);
  assert.deepEqual(holding(sink.taintHistory("root-1")), ["A"], "example 3: A's later row taints the work again");
});

test("taintHistory counts sessions, not rows: a busy session is read, more than 5000 sessions are refused whole", async (t) => {
  const { sink, write } = await ledger(t);
  write(Array.from({ length: 6000 }, (_, i) => tainted("busy", { generation: i + 1 })));
  const busy = sink.taintHistory("root-1");
  assert.equal(busy.length, 1, "6000 rows of one session are one session");
  assert.equal(busy[0].taint.generation, 6000, "its newest row");

  write(Array.from({ length: 4999 }, (_, i) => tainted(`s-${i}`)));
  assert.equal(sink.taintHistory("root-1").length, 5000, "5000 sessions are read whole");
  write([tainted("one-more")]);
  const over = sink.taintHistory("root-1");
  assert.ok(over === null, `5001 sessions: no history, never the first 5000 of it (got ${over?.length} rows)`);
});
