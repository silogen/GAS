// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { bindAuthorityLog, migrateAuthorityLog } from "./authority_log.js";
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

async function dagOf(events, setup = null) {
  const dir = await mkdtemp(join(tmpdir(), "trace-dag-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteSink({ dbPath });
  for (const e of events) sink.emit(e);
  sink.close();
  if (setup) {
    const rw = new Database(dbPath);
    try {
      setup(rw);
    } finally {
      rw.close();
    }
  }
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

  const whole = selectDag(dag, { session: S });
  const ids = new Set(whole.nodes.map((n) => n.id));
  assert.ok(ids.has(`T:${S}:t1`) && ids.has(`T:${S}:t2`), "a session's cut has every turn of it, not only the first");
  assert.ok(ids.has(`R:${CHILD}:1`), "and the work of the turns after the first, a subagent's with it");
  assert.ok(has(whole, `T:${S}:t1`, `T:${S}:t2`, "next_turn"));
  assert.deepEqual(
    dag.nodes.filter((n) => n.session === S || n.session === CHILD).map((n) => n.id).filter((id) => !ids.has(id)),
    [],
    "nothing of the session or its subagent is left out",
  );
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
    // The broker's row: no session, only the lease.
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
  assert.equal(changed.session, S, "the broker's row is placed by the lease it names");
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
  assert.match(formatDagMermaid(dag).join("\n"), /subgraph s\d+\["the broker's rows, no session"\]/);

  const work = selectLayers(dag, ["work"]);
  const bare = await dagOf(events.filter((e) => layerOf(e.event) === "work"));
  const shape = (d) => ({
    nodes: d.nodes.map((n) => n.id).sort(),
    edges: d.edges.map((e) => `${e.from} ${e.kind} ${e.to}`).sort(),
  });
  assert.deepEqual(shape(work), shape(bare), "leaving the authority layer out leaves the work as if those rows were never written");
  assert.equal(work.acyclic, true);
});

const PROBE = "policy-probe-1";
const RECEIPT_EVENTS = [
  { event: "axis.session_start", time: 99, identity: { session: S }, lease_id: "W", campaign_id: "W" },
  { ...turn(100, 0, "t1"), lease_id: "L1" },
  { ...request(0, 101, ["toolu_a"]), lease_id: "L1" },
  { event: "axis.toolcall.intent", time: 101.4, identity: { session: S }, command_id: "cmd-1", seq: 0, lease_id: "L1", trace_id: "t1" },
  { ...toolcall(101.5, "toolu_a"), lease_id: "L1" },
  { event: "axis.receipt.redeemed", time: 101.45, identity: { session: S }, command_id: "cmd-1", lease_id: "L1", lease_epoch: 1, policy_digest: "sha256:0123456789abcdef" },
  // The broker's rows with no session: one names the call's command, one a lease no one holds.
  { event: "axis.ticket.checked", time: 101.46, command_id: "cmd-1", lease_id: "L1", kind: "credential", purpose: "git", ok: true },
  { event: "axis.ticket.checked", time: 101.47, command_id: "cmd-x", lease_id: "L-gone", kind: "file", ok: false, reason: "expired" },
  { event: "axis.publish_grant", time: 101.48, command_id: "cmd-1", lease_id: "L1", admission: { decision: "refuse", reason: "no_publish_lease" } },
  { event: "axis.catalog.admit", time: 100.5, identity: { session: S }, trace_id: "t1", parent_lease_id: "W", jev_source: "live",
    authorities: [{ role_id: "build", lease_id: "L3", mint: true }, { role_id: "push", mint: false, reason: "needs_approval" }] },
  { event: "axis.lineage.authority_mismatch", time: 100.6, identity: { session: S }, trace_id: "t1", lease_id: "L1", claimed_role_id: "push", reason: "not_derived" },
  { event: "axis.model_auth_denied", time: 102, identity: { session: S }, trace_id: "t1", model_auth: { reason: "mismatch", suppressed: 2 } },
  { event: "axis.desk_mcp", time: 102.1, identity: { session: S }, trace_id: "t1", desk: { action: "add", server: "qa", decision: "added" } },
  { event: "axis.session_door", time: 98.5, identity: { session: S }, refused: { reason: "peer_is_root", route: "unified" } },
  { event: "axis.lineage.resume_offer", time: 98.6, identity: { session: S }, candidates: [{ lease_id: "W" }] },
  { event: "axis.harness.redeemed", time: 99.1, identity: { session: S }, lease_id: "W", harness_sha256: "sha256:feedfacecafe0000" },
  { event: "axis.terminal.attach", time: 103, identity: { session: S }, lease_id: "W", uid: 1000, sandbox_id: "sb1" },
  { event: "axis.terminal.detach", time: 104, identity: { session: S }, lease_id: "W", sandbox_id: "sb1", reason: "closed", bytes_in: 10, bytes_out: 20 },
  { event: "axis.policy.changed", time: 105, changed: [{ file: "catalog.json", from: "1", to: "2" }] },
  { event: "axis.policy_probe.admitted", time: 50, identity: { session: PROBE }, lease_id: "P0", leases: [{ lease_id: "P1", envelope: "ReadOnly" }] },
  { event: "axis.receipt.redeemed", time: 50.1, identity: { session: PROBE }, command_id: `probe:${PROBE}:0`, lease_id: "P1", lease_epoch: 1 },
];

function writeLeases(db) {
  migrateAuthorityLog(db);
  const log = bindAuthorityLog(db);
  const at = (type, lease_id, parent_lease_id, epoch, state, time, payload = {}) =>
    log.append({ type, lease_id, parent_lease_id, epoch, state, time, payload });
  db.transaction(() => {
    at("mint", "P0", null, 1, "ACTIVE", 49.9);
    at("hop", "P1", "P0", 1, "ACTIVE", 49.95);
    at("mint", "W", null, 1, "ACTIVE", 98.9);
    at("hop", "L1", "W", 1, "ACTIVE", 100.1);
    at("hop", "L3", "L1", 1, "ACTIVE", 100.5);
    at("hop", "L5", "L1", 1, "ACTIVE", 101.2);
    at("renew", "L1", null, 2, "ACTIVE", 101.3);
    at("revoke", "L1", null, 2, "DRAINING", 106);
    at("mint", "L-orphan", null, 1, "ACTIVE", 107);
    at("end", "L-orphan", null, 1, "EXPIRED", 108);
  })();
  db.exec(`CREATE TABLE IF NOT EXISTS leases (lease_id TEXT PRIMARY KEY, parent_lease_id TEXT, campaign_id TEXT,
    lease_epoch INTEGER NOT NULL, created_at REAL NOT NULL, expiry TEXT, state TEXT NOT NULL DEFAULT 'ACTIVE', envelope TEXT)`);
  const lease = db.prepare("INSERT INTO leases (lease_id, parent_lease_id, campaign_id, lease_epoch, created_at, state, envelope) VALUES (?, ?, 'W', ?, ?, ?, ?)");
  lease.run("W", null, 1, 98.9, "ACTIVE", null);
  lease.run("L1", "W", 2, 100.1, "DRAINING", "ExecuteLocal");
  // Before the authority log: in `leases` only.
  lease.run("L6", "W", 1, 98.95, "ACTIVE", "ReadOnly");
}

test("the authority layer around the work: a receipt and a ticket under the call, admission and refusals under the turn, the session's door, harness and terminal", async () => {
  const dag = await dagOf(RECEIPT_EVENTS, writeLeases);
  assert.equal(dag.acyclic, true);
  const one = (event, pred = () => true) => dag.nodes.find((n) => n.kind === "authority" && n.via === event && pred(n));
  const call = `C:${S}:toolu_a`;
  const T1 = `T:${S}:t1`;
  assert.ok(has(dag, call, one("axis.receipt.redeemed", (n) => n.session === S).id, "receipt"), "by the intent's command_id");
  const ticket = one("axis.ticket.checked", (n) => n.attrs.ok);
  assert.ok(has(dag, call, ticket.id, "ticket"));
  assert.equal(ticket.session, S, "a ticket takes the session of the call it was for");
  const gone = one("axis.ticket.checked", (n) => !n.attrs.ok);
  assert.deepEqual([gone.session, gone.loose], [null, true], "a ticket for a lease no one holds is not placed");
  assert.match(gone.label, /ticket file: refused \(expired\)/);
  const publish = one("axis.publish_grant");
  assert.ok(has(dag, call, publish.id, "publish"));
  assert.match(publish.label, /^publish refused: no_publish_lease$/);
  for (const [event, kind] of [["axis.catalog.admit", "admitted"], ["axis.lineage.authority_mismatch", "mismatch"],
    ["axis.model_auth_denied", "denied"], ["axis.desk_mcp", "desk_mcp"]]) {
    assert.ok(has(dag, T1, one(event).id, kind), `${event} under its turn`);
  }
  for (const [event, kind] of [["axis.session_door", "door"], ["axis.lineage.resume_offer", "resume_offer"],
    ["axis.harness.redeemed", "harness"], ["axis.terminal.attach", "terminal"]]) {
    assert.ok(has(dag, `S:${S}`, one(event).id, kind), `${event} under its session`);
  }
  assert.ok(has(dag, one("axis.terminal.attach").id, one("axis.terminal.detach").id, "detached"));
  const policy = one("axis.policy.changed");
  assert.ok(dag.roots.includes(policy.id));
  assert.equal(policy.loose, undefined, "a policy change is of the whole ledger, not a row missing its key");
  assert.match(one("axis.catalog.admit").label, /catalog admitted 2 role\(s\), 1 minted \(live\)/);
  assert.match(one("axis.model_auth_denied").label, /model call refused: mismatch \(and 2 more\)/);
  assert.match(one("axis.desk_mcp").label, /desk MCP add qa: added/);
  assert.match(one("axis.receipt.redeemed", (n) => n.session === S).label, /receipt redeemed: epoch 1, policy 0123456789ab/);
  assert.match(policy.label, /policy changed: catalog\.json/);
});

test("every lease from the authority log and leases: under its session, its turn, its probe or its parent, with its renewals and how it ended", async () => {
  const dag = await dagOf(RECEIPT_EVENTS, writeLeases);
  const lease = (id) => dag.nodes.find((n) => n.id === `L:${id}`);
  const T1 = `T:${S}:t1`;
  assert.ok(has(dag, `S:${S}`, "L:W", "lease"), "the session's own lease");
  assert.ok(has(dag, T1, "L:L1", "lease"), "held by the turn whose request and calls name it");
  assert.ok(has(dag, T1, "L:L3", "lease"), "minted by the turn's catalog admission");
  assert.ok(has(dag, "L:L1", "L:L5", "child"), "no row names it: under its parent");
  assert.equal(lease("L5").session, S);
  assert.ok(has(dag, "L:W", "L:L6", "child"));
  assert.match(lease("L1").label, /^lease L1 ExecuteLocal: minted under its parent, renewed 1x \(epoch 1 to 2\), revoked$/);
  assert.equal(lease("L1").attrs.state, "DRAINING");
  assert.match(lease("L6").label, /^lease L6 ReadOnly: not in the authority log$/);
  const orphan = lease("L-orphan");
  assert.deepEqual([orphan.session, orphan.loose], [null, true], "a lease no row, session or parent places");
  assert.match(orphan.label, /minted, expired$/);
  assert.ok(dag.nodes.filter((n) => n.kind === "lease").every((n) => n.layer === "authority"));
  assert.match(formatDagMermaid(dag).join("\n"), /\[\/"lease L1 ExecuteLocal/);
  assert.match(formatDagDot(dag).join("\n"), /"L:L1" \[label="lease L1[^\]]*shape=parallelogram/);
});

test("a policy probe is a tree of its own, of the authority layer, after the agents' and outside their --session and --trace cuts", async () => {
  const dag = await dagOf(RECEIPT_EVENTS, writeLeases);
  const probe = dag.nodes.find((n) => n.id === `S:${PROBE}`);
  assert.deepEqual([probe.layer, probe.attrs.probe, probe.label], ["authority", true, `policy probe ${PROBE}`]);
  const admitted = dag.nodes.find((n) => n.via === "axis.policy_probe.admitted");
  assert.ok(has(dag, probe.id, admitted.id, "admitted"));
  assert.ok(has(dag, admitted.id, "L:P0", "lease"));
  assert.ok(has(dag, admitted.id, "L:P1", "lease"));
  const receipt = dag.nodes.find((n) => n.via === "axis.receipt.redeemed" && n.session === PROBE);
  assert.ok(has(dag, "L:P1", receipt.id, "receipt"), "a probe's receipt has no call: under its lease");
  assert.ok(dag.roots.includes(probe.id));
  for (const cut of [selectDag(dag, { session: S }), selectDag(dag, { trace: "t1" })]) {
    assert.ok(!cut.nodes.some((n) => n.session === PROBE), "a probe is not in an agent's cut");
  }
  assert.ok(selectDag(dag, { session: PROBE }).nodes.some((n) => n.id === "L:P1"));
  const text = formatDagText(dag).join("\n");
  assert.ok(text.indexOf(`session ${S}`) < text.indexOf(`policy probe ${PROBE}`), "the agents' trees first");
});

test("the work alone is still the ledger without the authority layer, its leases and its probes", async () => {
  const dag = await dagOf(RECEIPT_EVENTS, writeLeases);
  const work = selectLayers(dag, ["work"]);
  const bare = await dagOf(RECEIPT_EVENTS.filter((e) => layerOf(e.event) === "work"));
  const shape = (d) => ({ nodes: d.nodes.map((n) => n.id).sort(), edges: d.edges.map((e) => `${e.from} ${e.kind} ${e.to}`).sort() });
  assert.deepEqual(shape(work), shape(bare));
  assert.ok(!work.nodes.some((n) => n.kind === "lease" || n.session === PROBE));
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
