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
import { BASH_SPLIT_TEXT, commandDigest, displayInput } from "../../tool_plane/native_bash.js";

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

async function withProxy({ env = {}, answers = [], nativeJudge, nativeBash = null, nativeSync = null, onNativeCalls = null, upstreamFor = frontier }, fn) {
  const upstream = await upstreamFor(answers);
  const events = [];
  const proxy = createInferenceProxy({
    env: {
      LEMON_FORCE_FRONTIER: "1",
      FRONTIER_UPSTREAM: upstream.url,
      FRONTIER_AUTH_HEADER: "x-api-key",
      FRONTIER_AUTH_KEY: "gateway-frontier-key",
      FRONTIER_MODEL: "claude-sonnet-4.6",
      LEMON_UPSTREAM: upstream.url,
      LLM_SESSION: "native-files",
      GAS_UNGOVERNED_TOOLS: "refuse",
      ...env,
    },
    sink: { emit: (e) => events.push(e), close: () => {} },
    nativeJudge,
    nativeBash,
    nativeSync,
    onNativeCalls,
  });
  const server = http.createServer((req, res) => proxy.handle(req, res));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const post = (body, path = "/v1/messages") =>
    new Promise((resolve, reject) => {
      const data = JSON.stringify(body);
      const req = http.request(
        { host: "127.0.0.1", port: server.address().port, path, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(data) } },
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
      ["Read", "Edit", "Write", "Bash", "mcp__axis__run"],
      "under refuse the native tools are the gateway's; native_denied is never offered",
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

// Claude Code's own Bash (tool_plane/native_bash.js): run by GAS at the
// hold, never released to the harness.
const NATIVE_BASH = "mcp__axis__native_bash";
const B1 = { id: "toolu_b1", name: "Bash", input: { command: "make test", description: "Run the tests", timeout: 60000 } };
const B2 = { id: "toolu_b2", name: "Bash", input: { command: "ls out" } };
const BAD = { id: "toolu_bad", name: "Bash", input: { command: "sleep 9", run_in_background: true } };
const RUN = { id: "toolu_r", name: "mcp__axis__run", input: { command: "id" } };
const BASH_TOOLS = [...TOOLS, { name: NATIVE_BASH, input_schema: { type: "object" } }];

/** A stand-in for the gateway's runNativeBash: each run takes a while and
 *  records when it starts and ends; a background call is refused. */
function bashRunner() {
  const log = [];
  let active = 0;
  const run = async (call) => {
    if (call.input.run_in_background) return { allow: false, reason: "GAS refused this Bash: run_in_background is not available." };
    active += 1;
    log.push(["start", call.id, active]);
    await new Promise((r) => setTimeout(r, 20));
    log.push(["end", call.id]);
    active -= 1;
    return { allow: true, ran: true, command_sha256: commandDigest(call.input.command), command_id: `cmd-${call.id}` };
  };
  return { log, nativeBash: { run, splitReason: BASH_SPLIT_TEXT, display: displayInput } };
}

test("GAS runs each native Bash at the hold, one after the other, and Claude Code gets native_bash in its place", async () => {
  const bash = bashRunner();
  await withProxy({ env: { GAS_NATIVE_FILE_TOOLS: "staged" }, answers: [sse([B1, B2]), sse([])], nativeJudge: judge, nativeBash: bash.nativeBash }, async ({ post, seen, events }) => {
    const first = await post({ model: "x", stream: true, max_tokens: 100, tools: BASH_TOOLS, messages: [{ role: "user", content: "test it" }] });
    assert.equal(first.status, 200);
    assert.deepEqual(seen[0].tools.map((t) => t.name), ["Read", "Edit", "Write", "Bash", "mcp__axis__run"], "native_bash is never offered");
    assert.deepEqual(bash.log, [["start", B1.id, 1], ["end", B1.id], ["start", B2.id, 1], ["end", B2.id]], "the second starts after the first ended");
    const got = callsOf(first.text);
    assert.deepEqual(got, [
      { id: B1.id, name: NATIVE_BASH, input: { command: "make test", description: "Run the tests" } },
      { id: B2.id, name: NATIVE_BASH, input: { command: "ls out" } },
    ]);
    assert.ok(!got.some((c) => c.name === "Bash"), "no Bash call reaches the harness");

    const rows = events.filter((e) => e.event === "llm.native_call").map((e) => e.native_call);
    assert.deepEqual(rows, [
      { tool_use_id: B1.id, tool: "Bash", path: null, verdict: "allow", reason: null, split: false, expired: false, ran: true, command_sha256: commandDigest("make test"), command_id: `cmd-${B1.id}` },
      { tool_use_id: B2.id, tool: "Bash", path: null, verdict: "allow", reason: null, split: false, expired: false, ran: true, command_sha256: commandDigest("ls out"), command_id: `cmd-${B2.id}` },
    ]);
    assert.ok(!JSON.stringify(rows).includes("make test"), "the ledger row has the digest, never the command");

    await post({
      model: "x",
      stream: true,
      max_tokens: 100,
      tools: BASH_TOOLS,
      messages: [
        { role: "user", content: "test it" },
        { role: "assistant", content: got.map((c) => ({ type: "tool_use", ...c })) },
        { role: "user", content: got.map((c) => ({ type: "tool_result", tool_use_id: c.id, content: "ok" })) },
      ],
    });
    assert.deepEqual(
      seen[1].messages[1].content,
      [B1, B2].map((c) => ({ type: "tool_use", ...c })),
      "the model sees its own Bash calls, as it made them",
    );
    assert.ok(!seen[1].tools.some((t) => t.name === NATIVE_BASH));
    assert.equal(bash.log.length, 4, "a later request runs nothing again");
  });
});

test("a native Bash after any call but a Bash that ran is not run, with the same text every time", async () => {
  const bash = bashRunner();
  const split = { tool: "Bash", reason: BASH_SPLIT_TEXT };
  await withProxy(
    {
      env: { GAS_NATIVE_FILE_TOOLS: "staged" },
      answers: [sse([EDIT, B1]), sse([RUN, B2]), sse([BAD, B2]), sse([B1, EDIT])],
      nativeJudge: judge,
      nativeBash: bash.nativeBash,
    },
    async ({ post }) => {
      const ask = async () => callsOf((await post({ model: "x", stream: true, max_tokens: 100, tools: BASH_TOOLS, messages: [{ role: "user", content: "go" }] })).text);
      assert.deepEqual((await ask())[1], { id: B1.id, name: DENIED, input: split }, "after an Edit");
      assert.deepEqual((await ask())[1], { id: B2.id, name: DENIED, input: split }, "after a GAS call");
      const [bad, after] = await ask();
      assert.deepEqual(bad, { id: BAD.id, name: DENIED, input: { tool: "Bash", reason: "GAS refused this Bash: run_in_background is not available." } });
      assert.deepEqual(after, { id: B2.id, name: DENIED, input: split }, "after a Bash that did not run");
      assert.deepEqual(bash.log, [], "none of them ran");
      const [first, edit] = await ask();
      assert.equal(first.name, NATIVE_BASH, "first in its response, it runs");
      assert.deepEqual(edit, EDIT, "and the Edit after it is released");
      assert.deepEqual(bash.log.map(([what, id]) => [what, id]), [["start", B1.id], ["end", B1.id]]);
    },
  );
});

/** A stand-in Lemonade that answers in OpenAI's chat form, streamed or whole,
 *  with each answer's tool calls. */
function lemonade(answers) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const asked = JSON.parse(body);
      seen.push({ path: req.url, body: asked });
      const calls = answers.shift() ?? [];
      const toolCalls = calls.map((c, index) => ({ index, id: c.id, type: "function", function: { name: c.name, arguments: JSON.stringify(c.input) } }));
      if (asked.stream) {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write(`data: ${JSON.stringify({ id: "chatcmpl-1", choices: [{ index: 0, delta: { tool_calls: toolCalls } }] })}\n\n`);
        res.write(`data: ${JSON.stringify({ id: "chatcmpl-1", choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }] })}\n\n`);
        res.end("data: [DONE]\n\n");
      } else {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: "chatcmpl-1", choices: [{ index: 0, message: { role: "assistant", content: null, tool_calls: toolCalls }, finish_reason: "tool_calls" }] }));
      }
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` })));
}

test("on the local tier, translated, a response is held the same way, streamed or whole", async () => {
  const announced = [];
  await withProxy(
    {
      env: { GAS_NATIVE_FILE_TOOLS: "staged", LEMON_FORCE_FRONTIER: "", LEMON_TRANSLATE_LOCAL: "1" },
      answers: [[EDIT, WRITE], [WRITE]],
      nativeJudge: judge,
      onNativeCalls: (calls) => announced.push(...calls),
      upstreamFor: lemonade,
    },
    async ({ post, seen, events }) => {
      const streamed = await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: [{ role: "user", content: "fix a.py" }] });
      assert.equal(streamed.status, 200);
      assert.equal(seen[0].path, "/api/v1/chat/completions", "it went to Lemonade, translated");
      const [edit, write] = callsOf(streamed.text);
      assert.deepEqual(edit, EDIT);
      assert.deepEqual(write, { id: WRITE.id, name: DENIED, input: { tool: "Write", reason: "GAS refused this Write: .envrc is a path GAS never syncs." } });
      assert.ok(!streamed.text.includes("export X=1"), "the refused call's input never reaches Claude Code");

      const whole = await post({ model: "x", stream: false, max_tokens: 100, tools: TOOLS, messages: [{ role: "user", content: "fix a.py" }] });
      assert.equal(whole.status, 200);
      const content = JSON.parse(whole.text).content;
      assert.deepEqual(content.map((b) => b.name), [DENIED]);

      assert.deepEqual(announced.map((c) => [c.name, c.allow]), [["Edit", true], ["Write", false], ["Write", false]], "the commit hears of every verdict");
      assert.equal(events.filter((e) => e.event === "llm.native_call").length, 3);
    },
  );
});

test("under staged a model call on another wire than Anthropic messages is refused and never goes upstream", async () => {
  await withProxy({ env: { GAS_NATIVE_FILE_TOOLS: "staged" }, answers: [sse([EDIT])], nativeJudge: judge }, async ({ post, seen }) => {
    const chat = await post({ model: "x", messages: [{ role: "user", content: "hi" }] }, "/v1/chat/completions");
    assert.equal(chat.status, 400);
    assert.match(JSON.parse(chat.text).error.message, /serves \/v1\/messages only/);
    assert.equal(seen.length, 0);
  });
});

test("under staged with nothing to run it, a native Bash is refused, never released", async () => {
  await withProxy({ env: { GAS_NATIVE_FILE_TOOLS: "staged" }, answers: [sse([B2])], nativeJudge: judge }, async ({ post }) => {
    const [call] = callsOf((await post({ model: "x", stream: true, max_tokens: 100, tools: TOOLS, messages: [{ role: "user", content: "go" }] })).text);
    assert.deepEqual(call, { id: B2.id, name: DENIED, input: { tool: "Bash", reason: "GAS does not run Bash for this session." } });
  });
});
