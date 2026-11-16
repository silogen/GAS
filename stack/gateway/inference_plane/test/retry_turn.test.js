// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A harness re-sends the same request after a cut stream or an overload. The
// proxy runs in this process in front of a stand-in Lemonade, classifying each
// turn; a retry of the request that opened the current turn continues it.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createInferenceProxy } from "../server.js";
import { COMPACTION_INSTRUCTION, conversationDigest } from "../anthropic.js";

function upstream() {
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          type: "message",
          role: "assistant",
          content: [{ type: "text", text: "ok" }],
          stop_reason: "end_turn",
          usage: { input_tokens: 1, output_tokens: 1 },
        }),
      );
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` })),
  );
}

const close = (server) => new Promise((r) => server.close(r));

async function withProxy(fn) {
  const dir = await mkdtemp(join(tmpdir(), "retry-turn-"));
  const local = await upstream();
  const events = [];
  const hooks = { newTurn: [], classified: [] };
  const proxy = createInferenceProxy({
    env: {
      LEMON_UPSTREAM: local.url,
      LEMON_TRANSLATE_LOCAL: "0",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      LLM_SESSION: "retry-turn",
      AXIS_TRACE_STATE: join(dir, "trace.json"),
    },
    sink: { emit: (e) => events.push(e), close: () => {} },
    onNewTurn: (_session, turn) => hooks.newTurn.push(turn),
    onTurnClassified: (_session, turn) => hooks.classified.push(turn),
  });
  const server = http.createServer((req, res) =>
    proxy.handle(req, res).catch((err) => {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    }),
  );
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const post = async (body, path = "/v1/messages") => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    await res.text();
    return res.status;
  };
  const rows = (event) => events.filter((e) => e.event === event);
  // Each model call as [turn, trace, retry_of_turn].
  const turns = () => {
    const requests = rows("llm.request");
    const traces = [...new Set(requests.map((r) => r.trace_id))];
    return requests.map((r) => [r.attributes["axis.turn"], traces.indexOf(r.trace_id), r.request.retry_of_turn]);
  };
  try {
    await fn({ post, rows, turns, hooks });
  } finally {
    proxy.shutdown();
    await Promise.all([server, local.server].map(close));
    await rm(dir, { recursive: true, force: true });
  }
}

const SYSTEM = [{ type: "text", text: "You are a coding agent." }];
const ask = (text, extra = {}) => ({ model: "m", max_tokens: 64, system: SYSTEM, messages: [{ role: "user", content: text }], ...extra });

test("conversationDigest: the system prompt and messages, not how the request asks; null with nothing to compare", () => {
  const d = conversationDigest(ask("run the tests"));
  assert.match(d, /^[0-9a-f]{64}$/);
  assert.equal(conversationDigest(ask("run the tests", { model: "other", stream: true, max_tokens: 1, metadata: { user_id: "u" } })), d);
  assert.notEqual(conversationDigest(ask("run the tests", { system: "another agent" })), d);
  assert.notEqual(conversationDigest(ask("run the test")), d);
  for (const body of [{}, { messages: [] }, { input: [] }, { input: "" }, null]) assert.equal(conversationDigest(body), null);
});

// The fields of a Codex 0.166.0 request (harness capture): its whole
// conversation, developer instructions included, is `input`.
test("conversationDigest on a Responses request: instructions, input and the history the provider keeps; not prompt_cache_key", () => {
  const codex = (input, extra = {}) => ({
    model: "gpt-5.5", stream: true, input,
    tools: [{ type: "function", name: "run" }], tool_choice: "auto", parallel_tool_calls: true,
    reasoning: { effort: "medium" }, store: false, include: ["reasoning.encrypted_content"],
    prompt_cache_key: "019a-session", client_metadata: { originator: "codex_exec" },
    ...extra,
  });
  const input = [
    { type: "message", role: "developer", content: [{ type: "input_text", text: "You are Codex." }] },
    { type: "message", role: "user", content: [{ type: "input_text", text: "run the tests" }] },
  ];
  const d = conversationDigest(codex(input));
  assert.match(d, /^[0-9a-f]{64}$/);
  assert.equal(conversationDigest(codex(structuredClone(input), { prompt_cache_key: "other", client_metadata: {}, stream: false })), d);
  assert.notEqual(conversationDigest(codex([...input, { type: "message", role: "user", content: [{ type: "input_text", text: "and lint" }] }])), d);
  assert.notEqual(conversationDigest(codex(input, { instructions: "You are another agent." })), d);
  assert.notEqual(conversationDigest(codex(input, { previous_response_id: "resp_1" })), d);
  assert.notEqual(conversationDigest(codex(input, { conversation: "conv_1" })), d);
  assert.equal(conversationDigest(codex("run the tests")), conversationDigest(codex("run the tests", { prompt_cache_key: "x" })));
  assert.notEqual(conversationDigest(codex("run the tests")), conversationDigest(codex("run the build")));
});

test("the same first request twice is one turn, classified once, and the second is recorded as its retry", async () => {
  await withProxy(async ({ post, rows, turns, hooks }) => {
    assert.equal(await post(ask("run the tests")), 200);
    // What a harness changes when it re-sends is not the conversation.
    assert.equal(await post(ask("run the tests", { max_tokens: 32000, stream: false, metadata: { user_id: "retry" } })), 200);

    assert.equal(rows("llm.turn_classified").length, 1);
    assert.deepEqual(hooks, { newTurn: [0], classified: [0] });
    assert.deepEqual(turns(), [[0, 0, undefined], [0, 0, 0]]);
  });
});

test("a different prompt after it, or the same prompt under another system prompt, opens a new turn", async () => {
  await withProxy(async ({ post, rows, turns, hooks }) => {
    await post(ask("run the tests"));
    await post(ask("run the tests"));
    await post(ask("investigate the logs"));
    await post(ask("investigate the logs", { system: [{ type: "text", text: "You are a different agent." }] }));

    assert.equal(rows("llm.turn_classified").length, 3);
    assert.deepEqual(hooks, { newTurn: [0, 1, 2], classified: [0, 1, 2] });
    assert.deepEqual(turns(), [[0, 0, undefined], [0, 0, 0], [1, 1, undefined], [2, 2, undefined]]);
  });
});

test("once another turn has opened, the earlier prompt again is a new turn, not a retry of the old one", async () => {
  await withProxy(async ({ post, rows, turns, hooks }) => {
    await post(ask("run the tests"));
    await post(ask("investigate the logs"));
    await post(ask("run the tests"));
    await post(ask("run the tests"));

    assert.equal(rows("llm.turn_classified").length, 3);
    assert.deepEqual(hooks.newTurn, [0, 1, 2]);
    assert.deepEqual(turns(), [[0, 0, undefined], [1, 1, undefined], [2, 2, undefined], [2, 2, 2]]);
  });
});

test("OpenAI Chat: the same messages twice are one turn", async () => {
  await withProxy(async ({ post, rows, turns }) => {
    const chat = (extra = {}) => ({
      model: "m",
      messages: [{ role: "system", content: "You are a coding agent." }, { role: "user", content: "run the tests" }],
      ...extra,
    });
    await post(chat(), "/v1/chat/completions");
    await post(chat({ stream: true, max_tokens: 99 }), "/v1/chat/completions");

    assert.equal(rows("llm.turn_classified").length, 1);
    assert.deepEqual(turns(), [[0, 0, undefined], [0, 0, 0]]);
  });
});

test("a continuation, its last message a tool result, stays in the turn and is not a retry, re-sent or not", async () => {
  await withProxy(async ({ post, rows, turns, hooks }) => {
    const history = [{ role: "user", content: "run the tests" }];
    await post({ model: "m", system: SYSTEM, messages: history });
    history.push(
      { role: "assistant", content: [{ type: "tool_use", id: "toolu_1", name: "mcp__axis__run", input: { command: "pytest" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "ok" }] },
    );
    await post({ model: "m", system: SYSTEM, messages: history });
    await post({ model: "m", system: SYSTEM, messages: history });
    history.push({ role: "assistant", content: "Done." }, { role: "user", content: "run the tests" });
    await post({ model: "m", system: SYSTEM, messages: history });

    assert.equal(rows("llm.turn_classified").length, 2);
    assert.deepEqual(hooks.newTurn, [0, 1]);
    assert.deepEqual(turns(), [[0, 0, undefined], [0, 0, undefined], [0, 0, undefined], [1, 1, undefined]]);
  });
});

// Claude Code 2.1.121's compaction, as unified_lineage.test.js replays it.
test("a compaction still opens no turn, and the next prompt still opens one", async () => {
  await withProxy(async ({ post, rows, turns, hooks }) => {
    const ASK = { type: "text", text: `${COMPACTION_INSTRUCTION} tools. Your task is to create a detailed summary of the conversation so far.` };
    const history = [{ role: "user", content: "Run the tests for this repo." }];
    await post({ model: "m", system: SYSTEM, messages: history });
    history.push(
      { role: "assistant", content: [{ type: "tool_use", id: "toolu_c1", name: "mcp__axis__run", input: { command: "echo" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_c1", content: "ok" }, ASK] },
    );
    await post({ model: "m", system: SYSTEM, messages: history });
    const continued = [{ role: "user", content: "This session is being continued from a previous conversation. Summary: investigate the logs." }];
    await post({ model: "m", system: SYSTEM, messages: continued });
    await post({ model: "m", system: SYSTEM, messages: [...continued, { role: "assistant", content: "Done." }, { role: "user", content: "run the tests" }] });

    assert.deepEqual(rows("llm.compaction").map((c) => c.compaction.phase), ["requested", "continued"]);
    assert.equal(rows("llm.turn_classified").length, 2, "the two prompts, not the summary");
    assert.deepEqual(hooks.newTurn, [0, 1]);
    assert.deepEqual(turns(), [[0, 0, undefined], [0, 0, undefined], [0, 0, undefined], [1, 1, undefined]]);
  });
});
