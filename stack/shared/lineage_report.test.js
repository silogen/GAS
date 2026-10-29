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
import { formatLineageReport, lineageReport, parseRequestsLog } from "./lineage_report.js";

const S = "sess-1";

const request = (seq, time, messages, { trace = "t1", durationMs = 1000, session = S } = {}) => ({
  event: "llm.request", time, identity: { session }, trace_id: trace,
  request: { seq, messages }, result: { duration_ms: durationMs },
});
const toolcall = (seq, time, toolUseId, { trace = "t1" } = {}) => ({
  event: "axis.toolcall", time, identity: { session: S }, trace_id: trace,
  command: { seq }, harness: { client: "claude-code", client_version: "2.1.121", tool_use_id: toolUseId },
});
const ingress = (time, toolUseId, { trace = "t1" } = {}) => ({
  event: "llm.ingress", time, identity: { session: S }, trace_id: trace, turn: 1,
  ingress: { tool_use_id: toolUseId, tool: "mcp__axis__run", digest: `sha256:${toolUseId}` },
});
const turn = (time, n, trace) => ({ event: "llm.turn_classified", time, identity: { session: S }, trace_id: trace, turn: n });

async function report(events, opts) {
  const dir = await mkdtemp(join(tmpdir(), "lineage-report-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteSink({ dbPath });
  for (const e of events) sink.emit(e);
  sink.close();
  const db = new Database(dbPath, { readonly: true });
  try {
    return lineageReport(db, opts);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
}

// One turn the way the unified gateway writes it: the model asks for a call,
// the call runs, its result arrives with the next request.
const ONE_TURN = [
  turn(100, 1, "t1"),
  request(0, 101, 1),
  toolcall(0, 101.5, "toolu_a"),
  ingress(101.6, "toolu_a"),
  request(1, 103, 3),
];

test("a turn whose ids line up: every call has its id and its result row", async () => {
  const r = await report(ONE_TURN);
  assert.deepEqual(r.counts, { sessions: 1, requests: 2, tool_calls: 1, results: 1, outside_calls: 0, turns: 1, compactions: 0 });
  assert.equal(r.tool_use_ids.with_id, 1);
  assert.equal(r.tool_use_ids.from_claude_code, 1);
  assert.deepEqual(r.results, { with_id: 1, matched: 1, unmatched: [] });
  assert.deepEqual(r.turns, [{ session: S, turn: 1, trace_id: "t1", requests: 2, first_seq: 0, first_messages: 1 }]);
  assert.deepEqual(r.overlaps, []);
  assert.deepEqual(r.drops, []);
  assert.equal(r.api, null);
});

test("reports a call without an id and a call whose result never got a row", async () => {
  const r = await report([...ONE_TURN, toolcall(1, 104, null), toolcall(2, 105, "toolu_lost")]);
  assert.deepEqual(r.tool_use_ids.without_id, [{ session: S, seq: 1 }]);
  assert.deepEqual(r.results, { with_id: 2, matched: 1, unmatched: ["toolu_lost"] });
});

test("finds requests that overlap and a history that got shorter", async () => {
  const r = await report([
    ...ONE_TURN,
    request(2, 104, 5),
    // Started at 103.5, before seq 2 ended at 104: the two overlap.
    request(3, 105, 2, { durationMs: 1500 }),
  ]);
  assert.deepEqual(r.overlaps, [{ session: S, seq: 2, with_seq: 3 }]);
  assert.deepEqual(r.drops, [{ session: S, seq: 3, from: 5, to: 2 }]);
});

test("follows each call a request asked for to the request its result fed", async () => {
  const asked = (seq, time, messages, ids) => ({ ...request(seq, time, messages), result: { duration_ms: 1000, tool_use_ids: ids } });
  const r = await report([
    asked(0, 101, 1, ["toolu_a", "toolu_b", "toolu_c"]),
    toolcall(0, 101.5, "toolu_a"),
    toolcall(1, 101.6, "toolu_b"),
    { ...ingress(101.7, "toolu_a"), request_seq: 1 },
    // A row written before llm.ingress named its request.
    ingress(101.8, "toolu_b"),
    asked(1, 103, 3, []),
  ]);
  assert.deepEqual(r.chain, {
    asked: 3, ran: 2, results: 2, fed: 1,
    broken: [{ id: "toolu_b", missing: "request_seq" }, { id: "toolu_c", missing: "call" }],
  });
  assert.match(formatLineageReport("audit.db", r).join("\n"), /calls a request asked for: 3; ran 2, result recorded 2, result names the request it fed 1/);
});

test("without llm.turn_classified rows, turns come from the requests' traces", async () => {
  const r = await report([request(0, 1, 1, { trace: "x" }), request(1, 3, 3, { trace: "x" }), request(2, 5, 1, { trace: "y" })]);
  assert.deepEqual(r.turns.map((t) => [t.trace_id, t.requests]), [["x", 2], ["y", 1]]);
});

test("checks the scripted API's ids against axis.toolcall and llm.ingress", async () => {
  const log = [
    { offered: ["mcp__axis__run"], messages: 1, last: { role: "user", blocks: ["text"] }, input_tokens: 12,
      answer: { type: "tool_use", id: "toolu_a", name: "mcp__axis__run" }, first_text: "run the tests", last_text: "run the tests" },
    { offered: ["mcp__axis__run"], messages: 3, last: { role: "user", blocks: ["tool_result"] }, input_tokens: 190000,
      answer: { type: "tool_use", id: "toolu_b", name: "mcp__axis__run" }, first_text: "run the tests", last_text: "" },
    { offered: [], messages: 5, last: { role: "user", blocks: ["text"] }, input_tokens: 190000,
      answer: { type: "text" }, first_text: "run the tests", last_text: "summarize" },
  ];
  const r = await report(ONE_TURN, { requests: parseRequestsLog(log.map((l) => JSON.stringify(l)).join("\n") + "\n") });
  assert.equal(r.api.seen, 3);
  assert.equal(r.api.without_tool, 1);
  assert.equal(r.api.handed_out, 2);
  assert.deepEqual(r.api.not_in_toolcall, ["toolu_b"]);
  assert.deepEqual(r.api.not_in_ingress, ["toolu_b"]);
  const lines = formatLineageReport("audit.db", r).join("\n");
  assert.match(lines, /handed out 2 tool_use id\(s\): 1 missing from axis\.toolcall, 1 missing from llm\.ingress/);
  assert.match(lines, /user tool_result/);
});
