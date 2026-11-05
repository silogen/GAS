// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { startFakeAnthropic } from "./fake_anthropic.js";

const TOOLS = [{ name: "mcp__axis__run", input_schema: { type: "object" } }];

async function post(api, path, body) {
  const res = await fetch(`${api.url}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return (res.headers.get("content-type") ?? "").includes("event-stream") ? res.text() : res.json();
}

/** n messages: a prompt, then tool_use and tool_result turns. */
function history(n) {
  const out = [{ role: "user", content: "run the tests" }];
  for (let i = 1; out.length < n; i += 1) {
    out.push({ role: "assistant", content: [{ type: "tool_use", id: `toolu_${i}`, name: "mcp__axis__run", input: { command: "echo" } }] });
    if (out.length < n) out.push({ role: "user", content: [{ type: "tool_result", tool_use_id: `toolu_${i}`, content: "ok" }] });
  }
  return out;
}

test("by default every answer reports the same small input, and the log has no shape", async () => {
  const api = await startFakeAnthropic({ commands: ["echo hi"] });
  try {
    const r = await post(api, "/v1/messages", { model: "m", tools: TOOLS, messages: history(1) });
    assert.equal(r.usage.input_tokens, 12);
    assert.equal((await post(api, "/v1/messages/count_tokens", { messages: history(5) })).input_tokens, 12);
    assert.equal("messages" in api.requests[0], false);
  } finally {
    await api.close();
  }
});

test("inputTokens is reported for requests with inputTokensFrom messages or more", async () => {
  const api = await startFakeAnthropic({ commands: ["echo a", "echo b"], inputTokens: 190000, inputTokensFrom: 3 });
  try {
    assert.equal((await post(api, "/v1/messages", { model: "m", tools: TOOLS, messages: history(1) })).usage.input_tokens, 12);
    const sse = await post(api, "/v1/messages", { model: "m", tools: TOOLS, messages: history(3), stream: true });
    const start = sse.split("\n").find((line) => line.startsWith("data:") && line.includes('"message_start"'));
    assert.equal(JSON.parse(start.slice(5)).message.usage.input_tokens, 190000);
    assert.equal((await post(api, "/v1/messages/count_tokens", { messages: history(3) })).input_tokens, 190000);
    assert.equal((await post(api, "/v1/messages/count_tokens", { messages: history(2) })).input_tokens, 12);
  } finally {
    await api.close();
  }
});

test("logShape logs each request's shape and the answer it got", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fake-anthropic-"));
  const log = join(dir, "requests.jsonl");
  const api = await startFakeAnthropic({ commands: ["echo a"], requestsLog: log, logShape: true });
  try {
    await post(api, "/v1/messages", { model: "m", tools: TOOLS, max_tokens: 64, messages: [{ role: "user", content: "x".repeat(500) }] });
    await post(api, "/v1/messages", { model: "m", messages: history(3) });
    const [first, second] = (await readFile(log, "utf8")).trim().split("\n").map((line) => JSON.parse(line));
    assert.deepEqual(first.answer, { type: "tool_use", id: api.toolUseIds[0], name: "mcp__axis__run" });
    assert.equal(first.messages, 1);
    assert.deepEqual(first.last, { role: "user", blocks: ["text"] });
    assert.equal(first.first_text.length, 200);
    assert.equal(first.max_tokens, 64);
    assert.equal(first.input_tokens, 12);
    assert.deepEqual(second.offered, []);
    assert.deepEqual(second.answer, { type: "text" });
    assert.deepEqual(second.last, { role: "user", blocks: ["tool_result"] });
    assert.equal(second.first_text, "run the tests");
    assert.equal(second.last_text, "");
  } finally {
    await api.close();
    await rm(dir, { recursive: true, force: true });
  }
});
