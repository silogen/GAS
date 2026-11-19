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
import { formatDagDot, formatDagMermaid, formatDagText, selectDag, selectLayers, traceDag } from "./trace_dag.js";
import { layerOf } from "./trace_layers.js";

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

const link = (type, trace_id, span_id) => ({ trace_id, span_id, attributes: { "gas.link.type": type } });
const bookend = (event, time, session, lease, span, links) => ({
  event, time, identity: { session }, trace_id: `st-${session}`, span_id: span, parent_span_id: null,
  lease_id: lease, campaign_id: "W", ...(links ? { links } : {}),
});

test("a session ends, a later session of the same work continues it, and a subagent's end is the answer entering the turn", async () => {
  const S2 = "sess-2";
  const dag = await dagOf([
    bookend("axis.session_start", 99, S, "W", "5000000000000001"),
    turn(100, 0, "t1"),
    request(0, 101, ["toolu_d"]),
    { event: "axis.subagent.start", time: 101.2, identity: { session: S }, span_id: "5000000000000002",
      subagent: { session: CHILD, lease_id: "L2", depth: 1, envelope: "ReadOnly", tool_use_id: "toolu_d" } },
    bookend("axis.session_start", 101.3, CHILD, "L2", "5000000000000003"),
    turn(101.4, 0, "c1", CHILD),
    request(0, 102, [], { trace: "c1", session: CHILD }),
    bookend("axis.session_end", 103, CHILD, "L2", "5000000000000004", [link("ends", `st-${CHILD}`, "5000000000000003")]),
    { event: "axis.subagent.end", time: 103.1, identity: { session: S }, span_id: "5000000000000005",
      links: [link("ends", `st-${S}`, "5000000000000002"), link("returned_by", `st-${CHILD}`, "5000000000000004")],
      subagent: { session: CHILD, lease_id: "L2", depth: 1, outcome: "answered" } },
    ingress(103.2, "toolu_d", 1, { tool: "mcp__axis__delegate" }),
    request(1, 104, []),
    bookend("axis.session_end", 105, S, "W", "5000000000000006", [link("ends", `st-${S}`, "5000000000000001")]),
    bookend("axis.session_start", 200, S2, "W", "5000000000000007"),
    turn(201, 0, "u1", S2),
    request(0, 202, [], { trace: "u1", session: S2 }),
  ]);
  assert.equal(dag.acyclic, true);
  assert.ok(has(dag, `S:${S}`, `E:${S}`, "ended"));
  assert.ok(has(dag, `E:${S}`, `S:${S2}`, "continued"), "the resumed session continues the session before it on the same work");
  assert.ok(!dag.edges.some((e) => e.kind === "continued" && e.to === `S:${CHILD}`), "a subagent's session continues no one");
  assert.ok(has(dag, `E:${CHILD}`, `I:${S}:toolu_d`, "answered"));
  assert.ok(has(dag, `I:${S}:toolu_d`, `R:${S}:1`, "fed"));
  assert.deepEqual(dag.roots, [`S:${S}`]);
  const verdicts = Object.fromEntries(dag.edges.filter((e) => e.span).map((e) => [`${e.kind} ${e.to}`, e.span]));
  assert.deepEqual(verdicts, { [`ended E:${S}`]: "agree", [`ended E:${CHILD}`]: "agree", [`answered I:${S}:toolu_d`]: "agree" });
  assert.ok(!selectDag(dag, { session: S }).nodes.some((n) => n.session === S2), "a session's subgraph stops where the next session continues it");
  assert.match(formatDagText(dag).join("\n"), /ended end of session sess-1/);
});

test("effects land under the turn whose lease they were: files sent out, what landed of them, a sync-back; an unsynced release is not one", async () => {
  const dag = await dagOf([
    turn(100, 0, "t1"),
    request(0, 101, ["toolu_a"]),
    { ...toolcall(101.5, "toolu_a"), lease_id: "L1" },
    { event: "axis.sandbox_release", time: 102, identity: { session: S }, lease_id: "L1", synced: true, sync_back: { files: 4 }, sandbox: { id: "sb" } },
    { event: "axis.sandbox_release", time: 102.5, identity: { session: S }, lease_id: "L9", synced: false, sandbox: { id: "sb" } },
    { event: "axis.project_out", time: 110, identity: { session: S }, lease_id: "L1", files: 2, span_id: "6000000000000001", trace_id: "st" },
    { event: "axis.project_landed", time: 111, identity: { session: S }, lease_id: "L1", written: 2, removed: 0, kept: 0,
      links: [link("landed_from", "st", "6000000000000001")] },
  ]);
  assert.equal(dag.acyclic, true);
  const effect = (event) => dag.nodes.filter((n) => n.kind === "effect" && n.via === event);
  const [out] = effect("axis.project_out");
  const [landed] = effect("axis.project_landed");
  const releases = effect("axis.sandbox_release");
  assert.equal(releases.length, 1, "only the release that synced files back");
  assert.ok(has(dag, `T:${S}:t1`, out.id, "sent_out"));
  assert.ok(has(dag, out.id, landed.id, "landed"));
  assert.ok(has(dag, `T:${S}:t1`, releases[0].id, "synced_back"));
  assert.equal(dag.edges.find((e) => e.kind === "landed").span, "agree");
  assert.match(landed.label, /landed in the checkout: 2 written, 0 removed, 0 kept/);
});

test("authority: an approval under its turn, the revoke that ended a turn and the call it stopped, taint and its cause; the work alone is the ledger without them", async () => {
  const ROOT = "f".repeat(16);
  const events = [
    { event: "axis.session_start", time: 99, identity: { session: S } },
    { ...turn(100, 0, "t1"), parent_span_id: ROOT },
    request(0, 101, ["toolu_a"]),
    { ...toolcall(101.5, "toolu_a"), lease_id: "L1" },
    ingress(101.6, "toolu_a", 1),
    request(1, 102, []),
    { event: "axis.approval.pending", time: 101.1, identity: { session: S }, links: [link("for_turn", "t1", ROOT)],
      approval: { approval_id: "ap1", turn: 0, envelope: "WriteCapable" } },
    { event: "axis.taint", time: 101.7, identity: { session: S }, taint: { reasons: ["consult_veto"], source_class: "workspace", digest: "sha256:toolu_a", turn: 0 } },
    { event: "axis.taint", time: 99.5, identity: { session: S }, taint: { reasons: ["project_memory"], source_class: "project_memory", digest: "sha256:mem", turn: 0 } },
    // The writer's row: no session, only the lease.
    { event: "axis.authority.changed", time: 102.5, lease_id: "L1", reason: "row_narrowed", revoked: true },
    { event: "axis.authority.changed", time: 102.6, lease_id: "L-unknown", reason: "row_removed", revoked: true },
    { event: "axis.turn_end", time: 103, identity: { session: S }, trace_id: "t1", parent_span_id: ROOT,
      turn_end: { turn: 0, lease_id: "L1", reason: "next_turn", revoked: ["L1"] } },
    turn(104, 1, "t2"),
    request(2, 105, ["toolu_z"], { trace: "t2" }),
    { ...toolcall(105.5, "toolu_z", { trace: "t2" }), lease_id: "L1", decision: "block", outcome: "not_run", block_reason: "lease_revoked" },
  ];
  const dag = await dagOf(events);
  assert.equal(dag.acyclic, true);
  const auth = (event) => dag.nodes.filter((n) => n.kind === "authority" && n.via === event);
  const [pending] = auth("axis.approval.pending");
  const [ended] = auth("axis.turn_end");
  const changed = auth("axis.authority.changed").find((n) => n.attrs.lease_id === "L1");
  const unknown = auth("axis.authority.changed").find((n) => n.attrs.lease_id === "L-unknown");
  const [fromResult, fromMemory] = auth("axis.taint").sort((a, b) => b.time - a.time);
  assert.ok(has(dag, `T:${S}:t1`, pending.id, "approval"));
  assert.equal(dag.edges.find((e) => e.kind === "approval").span, "agree");
  assert.ok(has(dag, `T:${S}:t1`, ended.id, "revoked"));
  assert.ok(has(dag, ended.id, `C:${S}:toolu_z`, "stopped"));
  assert.equal(changed.session, S, "the writer's row is placed by the lease it names");
  assert.ok(has(dag, `T:${S}:t1`, changed.id, "revoked"));
  assert.ok(has(dag, changed.id, `C:${S}:toolu_z`, "stopped"));
  assert.deepEqual([unknown.session, unknown.loose], [null, true]);
  assert.ok(has(dag, `I:${S}:toolu_a`, fromResult.id, "tainted"));
  assert.ok(has(dag, `S:${S}`, fromMemory.id, "memory"));
  assert.match(dag.nodes.find((n) => n.id === `C:${S}:toolu_z`).label, /\[refused: lease_revoked\]$/);
  const text = formatDagText(dag).join("\n");
  assert.match(text, /revoked turn 0 ended \(next_turn\): 1 lease\(s\) revoked  \[authority\]/);
  assert.match(text, /^ {4}approval pending  \[authority\]$/m);
  assert.match(text, /nodes \(6 of authority\)/);
  assert.match(formatDagMermaid(dag).join("\n"), /subgraph s\d+\["the ledger's writer, no session"\]/);

  const work = selectLayers(dag, ["work"]);
  const bare = await dagOf(events.filter((e) => layerOf(e.event) === "work"));
  const shape = (d) => ({
    nodes: d.nodes.map((n) => n.id).sort(),
    edges: d.edges.map((e) => `${e.from} ${e.kind} ${e.to}`).sort(),
  });
  assert.deepEqual(shape(work), shape(bare), "leaving the authority layer out leaves the work as if those rows were never written");
  assert.equal(work.acyclic, true);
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
