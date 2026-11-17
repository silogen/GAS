// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code 2.1.121 runs a legacy tool name after its tool check. The proxy
// renames the call to the current tool in the response the harness reads, in
// a JSON body and in a stream, and leaves the arguments as the model sent them.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createInferenceProxy } from "../server.js";

function upstream(reply) {
  const server = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => reply(res));
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

const close = (server) => new Promise((r) => server.close(r));

async function post(port, body) {
  return new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = http.request(
      { host: "127.0.0.1", port, path: "/v1/messages", method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(data) } },
      (res) => {
        let text = "";
        res.on("data", (c) => (text += c));
        res.on("end", () => resolve({ status: res.statusCode, text }));
      },
    );
    req.on("error", reject);
    req.end(data);
  });
}

async function withProxy(reply, fn) {
  const up = await upstream(reply);
  const proxy = createInferenceProxy({
    env: { LEMON_UPSTREAM: up.url, LEMON_TRANSLATE_LOCAL: "0", LLM_SESSION: "legacy-tools" },
    sink: { emit: () => {}, close: () => {} },
  });
  const server = http.createServer((req, res) => proxy.handle(req, res));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    await fn(server.address().port);
  } finally {
    proxy.shutdown();
    await Promise.all([server, up.server].map(close));
  }
}

const ask = { model: "m", messages: [{ role: "user", content: "check the task" }] };

test("a JSON completion's legacy tool name reaches the harness as the tool it runs", async () => {
  await withProxy(
    (res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          type: "message",
          role: "assistant",
          content: [
            { type: "tool_use", id: "toolu_1", name: "KillShell", input: { shell_id: "1", note: "KillShell" } },
            { type: "tool_use", id: "toolu_2", name: "Brief", input: { message: "done" } },
          ],
          stop_reason: "tool_use",
        }),
      );
    },
    async (port) => {
      const out = await post(port, ask);
      const body = JSON.parse(out.text);
      assert.equal(out.status, 200);
      assert.deepEqual(
        body.content.map((b) => [b.name, b.input]),
        [
          ["TaskStop", { shell_id: "1", note: "KillShell" }],
          ["SendUserMessage", { message: "done" }],
        ],
      );
    },
  );
});

test("a streamed legacy tool name is renamed before the harness can read it, including across chunks", async () => {
  const event = 'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"AgentOutputTool","input":{}}}\n\n';
  await withProxy(
    (res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(event.slice(0, 40));
      res.write(event.slice(40));
      res.end();
    },
    async (port) => {
      const out = await post(port, ask);
      assert.equal(out.status, 200);
      assert.match(out.text, /"name":"TaskOutput"/);
      assert.equal(out.text.includes("AgentOutputTool"), false);
    },
  );
});

test("a completion with no legacy name is handed on as it came", async () => {
  const raw = JSON.stringify({ type: "message", role: "assistant", content: [{ type: "text", text: "ok" }], stop_reason: "end_turn" });
  await withProxy(
    (res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(raw);
    },
    async (port) => {
      const out = await post(port, ask);
      assert.equal(out.text, raw);
    },
  );
});
