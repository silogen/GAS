// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A turn's rows link by key on the unified gateway, from the prompt to the
// next call: the request names the tool calls its response asked for
// (llm.request.result.tool_use_ids), the call carries that id
// (axis.toolcall.harness.tool_use_id), its result is recorded under it
// (llm.ingress.ingress.tool_use_id) with the request it came in
// (llm.ingress.request_seq = llm.request.request.seq).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { COMPACTION_INSTRUCTION } from "./inference_plane/anthropic.js";
import { startFakeAnthropic } from "../shared/testing/fake_anthropic.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";
import { lineageReport } from "../shared/lineage_report.js";
import { traceDag } from "../shared/trace_dag.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const TOOLS = [{ name: "mcp__axis__run", description: "run", input_schema: { type: "object" } }];
const CLAUDE = { name: "claude-code", version: "2.1.121" };

async function withGateway(fn, { commands = [] } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "unified-lineage-"));
  const api = await startFakeAnthropic({ commands });
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  const tokenFile = join(dir, "dc.token");
  await writeFile(tokenFile, dc.token);
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "lineage-1",
    AXIS_USER: "alice",
    GAS_POLICY_ENGINES: "none",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: api.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const port = gw.httpServer.address().port;
  const post = async (messages, { stream = false } = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", max_tokens: 16, tools: TOOLS, stream, messages }),
    });
    await res.text();
    return res.status;
  };
  const rows = (event) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const out = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
    db.close();
    return out;
  };
  try {
    await fn({ gw, api, post, rows, env });
  } finally {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await api.close();
    await dc.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("one turn links by key from the prompt to the next call", async () => {
  await withGateway(async ({ gw, api, post, rows, env }) => {
    const history = [{ role: "user", content: "run the tests" }];
    assert.equal(await post(history), 200);
    for (const [i, command] of ["echo one", "echo two"].entries()) {
      const id = api.toolUseIds[i];
      await gw.runTool(command, undefined, { client: CLAUDE, toolUseId: id });
      history.push(
        { role: "assistant", content: [{ type: "tool_use", id, name: "mcp__axis__run", input: { command } }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] },
      );
      assert.equal(await post(history, { stream: i === 1 }), 200);
    }
    const [first, second] = api.toolUseIds;

    const requests = rows("llm.request");
    assert.deepEqual(requests.map((r) => [r.request.seq, r.result.tool_use_ids]), [[0, [first]], [1, [second]], [2, []]]);
    assert.deepEqual(rows("axis.toolcall").map((c) => c.harness.tool_use_id), [first, second]);
    const results = rows("llm.ingress");
    assert.deepEqual(results.map((r) => [r.ingress.tool_use_id, r.request_seq]), [[first, 1], [second, 2]]);
    assert.equal(new Set([...requests, ...results].map((r) => r.trace_id)).size, 1, "one turn, one trace");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      const report = lineageReport(db);
      assert.deepEqual(report.chain, { asked: 2, ran: 2, results: 2, fed: 2, broken: [] });
    } finally {
      db.close();
    }
  }, { commands: ["echo one", "echo two"] });
});

test("the spans make the turn a tree: a call under the request that asked for it, its result under the call, linked from the request it fed", async () => {
  await withGateway(async ({ gw, api, post, rows, env }) => {
    const history = [{ role: "user", content: "run the tests" }];
    await post(history);
    for (const [i, command] of ["echo one", "echo two"].entries()) {
      const id = api.toolUseIds[i];
      await gw.runTool(command, undefined, { client: CLAUDE, toolUseId: id });
      history.push(
        { role: "assistant", content: [{ type: "tool_use", id, name: "mcp__axis__run", input: { command } }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] },
      );
      await post(history);
    }
    await gw.runTool("echo unasked", undefined, { client: CLAUDE, toolUseId: "toolu_nobody_asked" });
    const requests = rows("llm.request");
    const calls = rows("axis.toolcall");
    const results = rows("llm.ingress");
    const [turn] = rows("llm.turn_classified");
    for (const i of [0, 1]) {
      assert.equal(calls[i].parent_span_id, requests[i].span_id, `call ${i} is under the request that asked for it`);
      assert.equal(results[i].parent_span_id, calls[i].span_id, `result ${i} is under its call`);
      assert.deepEqual(requests[i + 1].links, [
        { trace_id: results[i].trace_id, span_id: results[i].span_id, attributes: { "gas.link.type": "fed_by", "gas.tool_use_id": calls[i].harness.tool_use_id } },
      ], `request ${i + 1} links to the result it carried`);
    }
    assert.equal(requests[0].links, undefined, "a prompt's request was fed by no result");
    assert.equal(requests[0].parent_span_id, turn.parent_span_id, "requests stay under the turn's root");
    assert.equal(calls[2].parent_span_id, turn.parent_span_id, "a call no request asked for stays under the turn's root");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      const dag = traceDag(db);
      assert.equal(dag.acyclic, true);
      assert.deepEqual(dag.spans, { edges: 6, agree: 6, disagree: [] });
    } finally {
      db.close();
    }
  }, { commands: ["echo one", "echo two"] });
});

test("both planes' session rows share one session trace, and no row is without a trace", async () => {
  await withGateway(async ({ gw, post, rows, env }) => {
    await post([{ role: "user", content: "run the tests" }]);
    await gw.runTool("echo hi", undefined, { toolUseId: "toolu_t1" });
    const [axisStart] = rows("axis.session_start");
    const [llmStart] = rows("llm.session_start");
    assert.match(axisStart.trace_id, /^[0-9a-f]{32}$/);
    assert.equal(axisStart.trace_id, llmStart.trace_id);
    assert.equal(axisStart.parent_span_id, null);
    assert.match(axisStart.span_id, /^[0-9a-f]{16}$/);
    assert.notEqual(axisStart.span_id, llmStart.span_id);
    const db = new Database(env.AUDIT_DB, { readonly: true });
    // axis.policy.changed is the writer's, of no session.
    const traceless = db
      .prepare("SELECT event FROM events WHERE json_extract(data, '$.trace_id') IS NULL AND event != 'axis.policy.changed'")
      .all()
      .map((r) => r.event);
    db.close();
    assert.deepEqual(traceless, []);
  });
});

test("a session's end row is written once, on the session trace, and names the lease its start did", async () => {
  await withGateway(async ({ gw, post, rows }) => {
    await post([{ role: "user", content: "run the tests" }]);
    await gw.runTool("echo hi", undefined, { toolUseId: "toolu_t1" });
    await gw.close();
    await gw.close();
    const [start] = rows("axis.session_start");
    const [call] = rows("axis.toolcall");
    const ends = rows("axis.session_end");
    assert.equal(ends.length, 1, "closing twice ends the session once");
    const [end] = ends;
    assert.notEqual(call.lease_id, start.lease_id, "the call ran on its turn's lease");
    assert.deepEqual([end.lease_id, end.parent_lease_id, end.campaign_id], [start.lease_id, null, start.campaign_id]);
    assert.equal(end.trace_id, start.trace_id, "both bookends are on the session trace");
    const [llmEnd] = rows("llm.session_end");
    assert.equal(llmEnd.trace_id, end.trace_id, "as is the inference plane's end");
  });
});

test("each plane's session end links to its own start, and the trace DAG confirms the end", async () => {
  await withGateway(async ({ gw, post, rows, env }) => {
    await post([{ role: "user", content: "run the tests" }]);
    await gw.runTool("echo hi", undefined, { toolUseId: "toolu_t1" });
    await gw.close();
    const ends = (start) => [{ trace_id: start.trace_id, span_id: start.span_id, attributes: { "gas.link.type": "ends" } }];
    const [start] = rows("axis.session_start");
    const [llmStart] = rows("llm.session_start");
    assert.deepEqual(rows("axis.session_end")[0].links, ends(start));
    assert.deepEqual(rows("llm.session_end")[0].links, ends(llmStart));
    assert.equal(start.links, undefined, "a session no one delegated links to nothing");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      const dag = traceDag(db);
      const ended = dag.edges.filter((e) => e.kind === "ended");
      assert.deepEqual(ended.map((e) => [e.from, e.to, e.span]), [["S:lineage-1", "E:lineage-1", "agree"]]);
      assert.equal(dag.acyclic, true);
    } finally {
      db.close();
    }
  });
});

// The requests Claude Code 2.1.121 sent on Halo around a compaction: three
// calls, an automatic compaction, the summary it continued from, a /compact,
// and the user's next prompt.
const REMINDER = { type: "text", text: "<system-reminder>As you answer the user's questions, you can use the following context.</system-reminder>" };
const ASK = { type: "text", text: `${COMPACTION_INSTRUCTION} tools. Your task is to create a detailed summary of the conversation so far.` };
const prompt = (text) => ({ role: "user", content: [REMINDER, { type: "text", text }] });
const called = (id) => ({ role: "assistant", content: [{ type: "tool_use", id, name: "mcp__axis__run", input: { command: "echo" } }] });
const answered = (id, more = []) => ({ role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }, ...more] });
const summary = (text) => ({
  role: "user",
  content: [REMINDER, { type: "text", text: `This session is being continued from a previous conversation that ran out of context. ${text}` }],
});

// Claude Code 2.1.317 may end each request with its reminders as a system message.
const SYSTEM_REMINDER = { role: "system", content: [{ type: "text", text: "# Environment\nPrimary working directory: /w" }] };

async function compactionOpensNoTurn(trailing) {
  await withGateway(async ({ post: postBare, rows, env }) => {
    const post = (messages, opts) => postBare([...messages, ...trailing], opts);
    const history = [prompt("Run the tests for this repo in three steps.")];
    await post(history);
    for (const [i, id] of ["toolu_c1", "toolu_c2", "toolu_c3"].entries()) {
      history.push(called(id), answered(id, i === 2 ? [ASK] : []));
      await post(history);
    }
    // Read as a prompt, this summary would be an Investigation turn, ReadOnly.
    const continued = [summary("Summary: investigate the build logs and report what they say.")];
    await post(continued);
    await post([...continued, { role: "assistant", content: "Done." }, { role: "user", content: [ASK] }]);
    await post([summary("Summary: the tests ran."), { role: "assistant", content: "Done." }, prompt("Run the tests once more with the run tool.")]);

    assert.equal(rows("llm.turn_classified").length, 2, "the two prompts, not the summary or /compact");
    const compactions = rows("llm.compaction");
    assert.deepEqual(compactions.map((c) => [c.request_seq, c.compaction.phase]), [[3, "requested"], [4, "continued"], [5, "requested"]]);
    const requests = rows("llm.request");
    const [first] = requests;
    for (const r of requests.slice(0, 6)) {
      assert.deepEqual([r.trace_id, r.lease_id], [first.trace_id, first.lease_id], `request ${r.request.seq} stays in the user's turn`);
    }
    assert.notEqual(requests[6].trace_id, first.trace_id);
    assert.equal(requests[6].lease_id, first.lease_id, "the second prompt asks for the first one's authority, so it keeps the lease");

    const screened = rows("llm.ingress").filter((r) => r.ingress.tool === "compaction_summary");
    assert.deepEqual(screened.map((r) => [r.request_seq, r.ingress.source_class]), [[4, "workspace"]]);
    assert.equal(compactions[1].compaction.summary.digest, screened[0].ingress.digest);
    assert.equal(compactions[1].compaction.messages_before, 7 + trailing.length);

    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      const report = lineageReport(db);
      assert.deepEqual(report.compactions, { requested: 2, continued: 1, summaries_withheld: 0 });
      assert.equal(report.turns.length, 2);
    } finally {
      db.close();
    }
  });
}

test("a compaction opens no turn: the summary keeps the user's trace and lease, and is screened as content", () =>
  compactionOpensNoTurn([]));

test("a compaction opens no turn when Claude Code 2.1.317 ends each request with a system message", () =>
  compactionOpensNoTurn([SYSTEM_REMINDER]));