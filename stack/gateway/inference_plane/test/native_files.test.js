// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code's own file tools through the gateway's model path
// (GAS_NATIVE_FILE_TOOLS=staged): the proxy runs in this process in front of
// a stand-in frontier that streams scripted answers and records what reaches
// it; a stand-in judge refuses what the test names.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createInferenceProxy } from "../server.js";
import { SseParser } from "../native_hold.js";

const DENIED = "mcp__axis__native_denied";
const EDIT = { id: "toolu_e", name: "Edit", input: { file_path: "/work/project/a.py", old_string: "x", new_string: "y" } };
const WRITE = { id: "toolu_w", name: "Write", input: { file_path: "/work/project/.envrc", content: "export X=1\n" } };

function sse(calls) {
  const ev = (type, json) => `event: ${type}\ndata: ${JSON.stringify({ type, ...json })}\n\n`;
  let out = ev("message_start", { message: { id: "msg_1", role: "assistant", content: [], usage: { input_tokens: 5, output_tokens: 0 } } });
  calls.forEach((c, index) => {
    out += ev("content_block_start", { index, content_block: { type: "tool_use", id: c.id, name: c.name, input: {} } });
    out += ev("content_block_delta", { index, delta: { type: "input_json_delta", partial_json: JSON.stringify(c.input) } });
    out += ev("content_block_stop", { index });
  });
  return out + ev("message_delta", { delta: { stop_reason: "tool_use" }, usage: { output_tokens: 9 } }) + ev("message_stop", {});
}

function frontier(answers) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push(JSON.parse(body));
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(answers.shift() ?? sse([]));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` })));
}

const close = (server) => new Promise((r) => server.close(r));

async function withProxy({ env = {}, answers = [], nativeJudge, nativeSync = null, onNativeCalls = null }, fn) {
  const upstream = await frontier(answers);
  const events = [];
  const proxy = createInferenceProxy({
    env: {
      LEMON_FORCE_FRONTIER: "1",
      FRONTIER_UPSTREAM: upstream.url,
      FRONTIER_AUTH_HEADER: "x-api-key",
      FRONTIER_AUTH_KEY: "gateway-frontier-key",
      FRONTIER_MODEL: "claude-sonnet-4.6",
      LLM_SESSION: "native-files",
      GAS_UNGOVERNED_TOOLS: "refuse",
      ...env,
    },
    sink: { emit: (e) => events.push(e), close: () => {} },
    nativeJudge,
    nativeSync,
    onNativeCalls,
  });
  const server = http.createServer((req, res) => proxy.handle(req, res));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const post = (body) =>
    new Promise((resolve, reject) => {
      const data = JSON.stringify(body);
      const req = http.request(
        { host: "127.0.0.1", port: server.address().port, path: "/v1/messages", method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(data) } },
        (res) => {
          let text = "";
          res.on("data", (c) => (text += c));
          res.on("end", () => setImmediate(() => resolve({ status: res.statusCode, text })));
        },
      );
      req.on("error", reject);
      req.end(data);
    });
  try {
    await fn({ post, seen: upstream.seen, events });
  } finally {
    proxy.shutdown();
    await Promise.all([server, upstream.server].map(close));
  }
}

/** The tool calls Claude Code makes of a stream. */
function callsOf(text) {
  const calls = [];
  for (const e of new SseParser().push(text)) {
    const j = e.json;
    if (j?.type === "content_block_start" && j.content_block.type === "tool_use") calls[j.index] = { id: j.content_block.id, name: j.content_block.name, json: "" };
    if (j?.type === "content_block_delta" && j.delta.type === "input_json_delta") calls[j.index].json += j.delta.partial_json;
  }
  return calls.map((c) => ({ id: c.id, name: c.name, input: JSON.parse(c.json || "{}") }));
}

const TOOLS = ["Read", "Edit", "Write", "Bash", "mcp__axis__run", DENIED, "mcp__other__thing"].map((name) => ({ name, input_schema: { type: "object" } }));
const judge = async (call) =>
  call.input.file_path?.endsWith(".envrc")
    ? { allow: false, reason: "GAS refused this Write: .envrc is a path GAS never syncs.", path: ".envrc" }
    : { allow: true, path: "a.py" };

test("a refused native call reaches Claude Code as native_denied, comes back in its own form, and is in the ledger", async () => {
  await withProxy({ env: { GAS_NATIVE_FILE_TOOLS: "staged" }, answers: [sse([EDIT, WRITE]), sse([])], nativeJudge: judge }, async ({ post, seen, events }) => {
    const first = await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: [{ role: "user", content: "fix a.py" }] });
    assert.equal(first.status, 200);
    assert.deepEqual(
      seen[0].tools.map((t) => t.name),
      ["Read", "Edit", "Write", "mcp__axis__run"],
      "under refuse the native file tools are the gateway's; native_denied is never offered",
    );
    const [edit, write] = callsOf(first.text);
    assert.deepEqual(edit, EDIT);
    assert.deepEqual(write, { id: WRITE.id, name: DENIED, input: { tool: "Write", reason: "GAS refused this Write: .envrc is a path GAS never syncs." } });

    const calls = events.filter((e) => e.event === "llm.native_call").map((e) => e.native_call);
    assert.deepEqual(calls, [
      { tool_use_id: EDIT.id, tool: "Edit", path: "a.py", verdict: "allow", reason: null, split: false, expired: false },
      { tool_use_id: WRITE.id, tool: "Write", path: ".envrc", verdict: "deny", reason: "GAS refused this Write: .envrc is a path GAS never syncs.", split: false, expired: false },
    ]);

    const second = await post({
      model: "x",
      stream: true,
      max_tokens: 100,
      tools: TOOLS,
      messages: [
        { role: "user", content: "fix a.py" },
        { role: "assistant", content: [{ type: "tool_use", id: EDIT.id, name: "Edit", input: { replace_all: false, ...EDIT.input } }, { type: "tool_use", id: WRITE.id, name: DENIED, input: write.input }] },
        {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: EDIT.id, content: "The file /work/project/a.py has been updated." },
            { type: "tool_result", tool_use_id: WRITE.id, is_error: true, content: "Write was not run. GAS refused this Write: ..." },
          ],
        },
      ],
    });
    assert.equal(second.status, 200, "native calls in the history do not stop the session under refuse");
    assert.deepEqual(seen[1].messages[1].content[1], { type: "tool_use", id: WRITE.id, name: "Write", input: WRITE.input }, "the refused Write is back in Claude Code's form");
  });
});

test("released calls are announced, a sync rewrites a result before it goes upstream, and a refusal stops the request", async () => {
  const announced = [];
  let refuse = null;
  const nativeSync = async (body) => {
    if (refuse) return { refuse };
    const r = body.messages.at(-1).content.find?.((b) => b.type === "tool_result");
    if (!r) return { changed: false };
    r.content = "rewritten by the commit";
    r.is_error = true;
    return { changed: true };
  };
  await withProxy(
    { env: { GAS_NATIVE_FILE_TOOLS: "staged" }, answers: [sse([EDIT]), sse([])], nativeJudge: judge, nativeSync, onNativeCalls: (calls) => announced.push(...calls) },
    async ({ post, seen }) => {
      await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: [{ role: "user", content: "fix a.py" }] });
      assert.deepEqual(announced.map((c) => [c.id, c.name, c.allow, c.path]), [[EDIT.id, "Edit", true, "a.py"]]);
      assert.deepEqual(announced[0].input, EDIT.input, "with its input, for the commit's check");
      const history = [
        { role: "user", content: "fix a.py" },
        { role: "assistant", content: [{ type: "tool_use", id: EDIT.id, name: "Edit", input: EDIT.input }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: EDIT.id, content: "updated" }] },
      ];
      await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: history });
      assert.deepEqual(seen[1].messages[2].content[0], { type: "tool_result", tool_use_id: EDIT.id, content: "rewritten by the commit", is_error: true });
      refuse = "GAS stopped this session: c.txt changed with no call announced.";
      const stopped = await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: history });
      assert.equal(stopped.status, 409);
      assert.match(JSON.parse(stopped.text).error.message, /stopped this session/);
      assert.equal(seen.length, 2, "a refused request never goes upstream");
    },
  );
});

test("staged needs the unified gateway's judge; off, the native tools are the harness's own as before", async () => {
  assert.throws(() => createInferenceProxy({ env: { GAS_NATIVE_FILE_TOOLS: "staged", LLM_SESSION: "x" }, sink: { emit() {}, close() {} } }), /needs the unified gateway/);
  assert.throws(() => createInferenceProxy({ env: { GAS_NATIVE_FILE_TOOLS: "on", LLM_SESSION: "x" }, sink: { emit() {}, close() {} } }), /off\|staged/);
  await withProxy({ answers: [sse([EDIT])] }, async ({ post, seen }) => {
    const first = await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: [{ role: "user", content: "hi" }] });
    assert.deepEqual(seen[0].tools.map((t) => t.name), ["mcp__axis__run", DENIED], "off, refuse offers only the gateway's own tools");
    assert.deepEqual(callsOf(first.text)[0], EDIT, "and nothing is held");
    const second = await post({
      model: "x",
      stream: true,
      max_tokens: 100,
      tools: TOOLS,
      messages: [{ role: "user", content: "hi" }, { role: "assistant", content: [{ type: "tool_use", id: EDIT.id, name: "Edit", input: EDIT.input }] }, { role: "user", content: [{ type: "tool_result", tool_use_id: EDIT.id, content: "ok" }] }],
    });
    assert.equal(second.status, 400, "a native call in the history stops the session under refuse, as before");
  });
});
