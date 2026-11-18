// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteSink } from "./sqlite_sink.js";
import { formatDagDot, formatDagMermaid, formatDagText, selectDag, traceDag } from "./trace_dag.js";

const S = "sess-1";
const CHILD = "sess-sub";

const turn = (time, n, trace, session = S) => ({
  event: "llm.turn_classified", time, identity: { session }, trace_id: trace, turn: n, envelope: "ExecuteLocal",
});
const request = (seq, time, ids, { trace = "t1", session = S, messages = 1 } = {}) => ({
  event: "llm.request", time, identity: { session }, trace_id: trace,
  request: { seq, model: "claude", messages }, result: { duration_ms: 500, stop_reason: ids.length ? "tool_use" : "end_turn", tool_use_ids: ids },
});
const toolcall = (time, id, { trace = "t1", session = S, argv = ["bash", "-c", "ls"], evidence = [] } = {}) => ({
  event: "axis.toolcall", time, identity: { session }, trace_id: trace,
  command: { seq: 0, argv_redacted: argv }, decision: "allow", outcome: "ok",
  admission: { decision: "admit", evidence }, harness: { client: "claude-code", tool_use_id: id },
});
const ingress = (time, id, seq, { trace = "t1", session = S, tool = "mcp__axis__run", digest = `sha256:${id}` } = {}) => ({
  event: "llm.ingress", time, identity: { session }, trace_id: trace, request_seq: seq,
  ingress: { tool_use_id: id, tool, digest, chars: 10, taint: [] },
});

async function dagOf(events) {
  const dir = await mkdtemp(join(tmpdir(), "trace-dag-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteSink({ dbPath });
  for (const e of events) sink.emit(e);
  sink.close();
  const db = new Database(dbPath, { readonly: true });
  try {
    return traceDag(db);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const has = (dag, from, to, kind) => dag.edges.some((e) => e.from === from && e.to === to && e.kind === kind);

// The model asks for two calls; the gateway runs one, the harness runs the
// other itself; both results arrive with the next request.
const ONE_TURN = [
  turn(100, 0, "t1"),
  request(0, 101, ["toolu_a", "toolu_b"]),
  toolcall(101.5, "toolu_a"),
  ingress(101.6, "toolu_a", 1),
  ingress(101.7, "toolu_b", 1, { tool: "Read" }),
  request(1, 103, [], { messages: 5 }),
];

test("a turn: prompt, request, the calls it asked for, their results, the request they fed", async () => {
  const dag = await dagOf(ONE_TURN);
  assert.equal(dag.acyclic, true);
  assert.deepEqual(dag.roots, [`S:${S}`]);
  assert.ok(has(dag, `S:${S}`, `T:${S}:t1`, "opened"));
  assert.ok(has(dag, `T:${S}:t1`, `R:${S}:0`, "prompted"));
  for (const id of ["toolu_a", "toolu_b"]) {
    assert.ok(has(dag, `R:${S}:0`, `C:${S}:${id}`, "asked"));
    assert.ok(has(dag, `C:${S}:${id}`, `I:${S}:${id}`, "returned"));
    assert.ok(has(dag, `I:${S}:${id}`, `R:${S}:1`, "fed"));
  }
  assert.ok(!has(dag, `T:${S}:t1`, `R:${S}:1`, "prompted"), "a request a result fed is not hung off the turn too");
  assert.deepEqual(dag.gaps, { not_recorded: [`C:${S}:toolu_b`], no_result: [], result_not_fed: [], loose: [] });
  const order = dag.nodes.map((n) => n.id);
  assert.ok(order.indexOf(`R:${S}:0`) < order.indexOf(`C:${S}:toolu_a`));
  assert.ok(order.indexOf(`I:${S}:toolu_b`) < order.indexOf(`R:${S}:1`));
  assert.match(dag.nodes.find((n) => n.id === `C:${S}:toolu_a`).label, /^run: bash -c ls \[ok\]$/);
});

test("turns chain in order, a delegate call starts the subagent's session, and its end joins its start", async () => {
  const dag = await dagOf([
    ...ONE_TURN,
    turn(110, 1, "t2"),
    request(2, 111, ["toolu_d"], { trace: "t2" }),
    { event: "axis.subagent.start", time: 111.2, identity: { session: S },
      subagent: { session: CHILD, lease_id: "L2", parent_lease_id: "L1", depth: 1, envelope: "ReadOnly", tool_use_id: "toolu_d" } },
    turn(111.3, 0, "c1", CHILD),
    request(0, 112, ["toolu_c"], { trace: "c1", session: CHILD }),
    toolcall(112.2, "toolu_c", { trace: "c1", session: CHILD }),
    ingress(112.3, "toolu_c", 1, { trace: "c1", session: CHILD }),
    request(1, 113, [], { trace: "c1", session: CHILD }),
    { event: "axis.subagent.end", time: 113.5, identity: { session: S }, subagent: { session: CHILD, lease_id: "L2", depth: 1, outcome: "answered" } },
    ingress(113.6, "toolu_d", 3, { trace: "t2", tool: "mcp__axis__delegate" }),
    request(3, 115, [], { trace: "t2" }),
  ]);
  assert.equal(dag.acyclic, true);
  assert.ok(has(dag, `T:${S}:t1`, `T:${S}:t2`, "next_turn"));
  assert.ok(has(dag, `C:${S}:toolu_d`, `S:${CHILD}`, "delegated"));
  assert.ok(has(dag, `S:${CHILD}`, `T:${CHILD}:c1`, "opened"));
  assert.ok(has(dag, `I:${S}:toolu_d`, `R:${S}:3`, "fed"));
  const delegate = dag.nodes.find((n) => n.id === `C:${S}:toolu_d`);
  assert.equal(delegate.via, "delegate");
  assert.match(delegate.label, /delegate to sess-sub ReadOnly \[answered\]/);
  assert.equal(dag.nodes.filter((n) => n.kind === "call" && n.session === S && n.via === "delegate").length, 1);
  assert.deepEqual(dag.roots, [`S:${S}`], "the subagent's session hangs under the call that started it");

  const second = selectDag(dag, { trace: "t2" });
  assert.ok(second.nodes.some((n) => n.id === `R:${CHILD}:1`), "a turn takes its subagent's work with it");
  assert.ok(!second.nodes.some((n) => n.id === `T:${S}:t1`));
  const first = selectDag(dag, { trace: "t1" });
  assert.ok(!first.nodes.some((n) => n.id === `T:${S}:t2`), "not the turns after it");
  assert.equal(selectDag(dag, { session: CHILD }).nodes.filter((n) => n.session === S).length, 0);
});

test("a call no key links hangs off its turn, and a result a later call cited points at it", async () => {
  const dag = await dagOf([
    ...ONE_TURN,
    toolcall(104, null, { argv: ["make"] }),
    toolcall(105, "toolu_e", { evidence: [{ kind: "ingress", digest: "sha256:toolu_a" }] }),
  ]);
  assert.equal(dag.acyclic, true);
  const loose = dag.nodes.find((n) => n.kind === "call" && n.attrs.argv?.[0] === "make");
  assert.equal(loose.loose, true);
  assert.ok(has(dag, `T:${S}:t1`, loose.id, "in_turn"));
  assert.ok(has(dag, `I:${S}:toolu_a`, `C:${S}:toolu_e`, "cited"));
  assert.deepEqual(dag.gaps.no_result, [`C:${S}:toolu_e`]);
  const text = formatDagText(dag).join("\n");
  assert.match(text, /make \[ok\]  \[no key links it\]/);
  assert.match(text, /in_turn run: bash -c ls \[ok\]  \[no key links it\]  \[cites: result mcp__axis__run, 10 chars\]/);
});

test("without llm.turn_classified, a request's trace is its turn", async () => {
  const dag = await dagOf([request(0, 1, [], { trace: "x" }), request(1, 3, [], { trace: "y" })]);
  const turns = dag.nodes.filter((n) => n.kind === "turn");
  assert.deepEqual(turns.map((t) => [t.trace_id, t.attrs.inferred]), [["x", true], ["y", true]]);
  assert.ok(has(dag, `T:${S}:x`, `T:${S}:y`, "next_turn"));
});

test("a result that names the request that asked for it is a cycle, and is reported", async () => {
  const dag = await dagOf([request(0, 1, ["toolu_a"]), toolcall(1.2, "toolu_a"), ingress(1.3, "toolu_a", 0)]);
  assert.equal(dag.acyclic, false);
  assert.deepEqual(new Set(dag.cycle), new Set([`R:${S}:0`, `C:${S}:toolu_a`, `I:${S}:toolu_a`]));
  assert.match(formatDagText(dag).join("\n"), /NOT acyclic/);
});

test("spans that name the same parents confirm the edges; a call under the wrong request contradicts its edge", async () => {
  const sp = (span_id, parent_span_id, links) => ({ span_id, parent_span_id, ...(links ? { links } : {}) });
  const fed = (span_id, id) => ({ trace_id: "t1", span_id, attributes: { "gas.link.type": "fed_by", "gas.tool_use_id": id } });
  const ROOT = "f".repeat(16);
  const events = [
    { ...request(0, 101, ["toolu_a"]), ...sp("a000000000000000", ROOT) },
    { ...toolcall(101.5, "toolu_a"), ...sp("c000000000000000", "a000000000000000") },
    { ...ingress(101.6, "toolu_a", 1), ...sp("e000000000000000", "c000000000000000") },
    { ...request(1, 103, ["toolu_b"]), ...sp("b000000000000000", ROOT, [fed("e000000000000000", "toolu_a")]) },
    // Asked for by request 1, but its span says request 0.
    { ...toolcall(103.5, "toolu_b"), ...sp("d000000000000000", "a000000000000000") },
    { ...ingress(103.6, "toolu_b", 2), ...sp("9000000000000000", "d000000000000000") },
    { ...request(2, 105, []), ...sp("8000000000000000", ROOT, [fed("9000000000000000", "toolu_b")]) },
  ];
  const right = await dagOf(events);
  assert.deepEqual(right.spans, { edges: 6, agree: 5, disagree: [`asked R:${S}:1 -> C:${S}:toolu_b`] });
  assert.match(formatDagText(right).join("\n"), /edges the OpenTelemetry spans confirm: 5 of 6; they contradict: asked R:sess-1:1 -> C:sess-1:toolu_b/);
  const old = await dagOf(ONE_TURN);
  assert.deepEqual(old.spans, { edges: 0, agree: 0, disagree: [] }, "rows under their turn's root say nothing either way");
});

test("a result of a call the harness ran itself is confirmed under the request that asked for it", async () => {
  const dag = await dagOf([
    { ...request(0, 101, ["toolu_r"]), span_id: "a000000000000000", parent_span_id: "f".repeat(16) },
    { ...ingress(101.6, "toolu_r", 1, { tool: "Read" }), span_id: "e000000000000000", parent_span_id: "a000000000000000" },
  ]);
  assert.deepEqual(dag.spans, { edges: 1, agree: 1, disagree: [] });
});

test("renders as Mermaid and DOT, one group a session", async () => {
  const dag = await dagOf(ONE_TURN);
  const mermaid = formatDagMermaid(dag).join("\n");
  assert.match(mermaid, /^flowchart TD/);
  assert.match(mermaid, /subgraph s0\["session sess-1"\]/);
  assert.equal((mermaid.match(/-->\|asked\|/g) ?? []).length, 2);
  const dot = formatDagDot(dag).join("\n");
  assert.match(dot, /^digraph trace \{/);
  assert.match(dot, /"R:sess-1:0" -> "C:sess-1:toolu_a" \[label="asked"\]/);
});
