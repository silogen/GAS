// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  COMPACTION_INSTRUCTION,
  extractRequest,
  extractResponseJson,
  historyOf,
  isCompactionRequest,
  parseAnthropicSSE,
} from "../anthropic.js";

test("extractRequest reads model/stream/messages and flattens prompt text", () => {
  const info = extractRequest({
    model: "Qwen3-8B-GGUF",
    stream: true,
    system: "you are helpful",
    messages: [
      { role: "user", content: "hello" },
      { role: "assistant", content: [{ type: "text", text: "hi there" }] },
      { role: "user", content: [{ type: "text", text: "run echo OK" }] },
    ],
  });
  assert.equal(info.model, "Qwen3-8B-GGUF");
  assert.equal(info.stream, true);
  assert.equal(info.messages, 3);
  assert.match(info.promptText, /you are helpful/);
  assert.match(info.promptText, /hello/);
  assert.match(info.promptText, /run echo OK/);
});

test("extractRequest's lastUserText is the user's own words, without Claude Code's <system-reminder> blocks", () => {
  const info = extractRequest({
    messages: [
      {
        role: "user",
        content: [
          { type: "text", text: "<system-reminder>\n# Environment\nPrimary working directory: /w\n</system-reminder>" },
          { type: "text", text: "<system-reminder>Run the tests and the build often.</system-reminder>" },
          { type: "text", text: "Investigate this workspace with ls -la." },
        ],
      },
      { role: "system", content: [{ type: "text", text: "# Environment" }] },
    ],
  });
  assert.equal(info.lastUserText, "Investigate this workspace with ls -la.");
  assert.match(info.promptText, /Run the tests and the build often/, "the prompt text keeps everything");
  const continuation = extractRequest({
    messages: [
      { role: "user", content: "fix it" },
      { role: "assistant", content: [{ type: "tool_use", id: "toolu_1", name: "mcp__axis__run", input: {} }] },
      {
        role: "user",
        content: [
          { type: "tool_result", tool_use_id: "toolu_1", content: "ok" },
          { type: "text", text: "<system-reminder>Today's date is 2026-11-04.</system-reminder>" },
        ],
      },
    ],
  });
  assert.equal(continuation.lastUserText, "fix it", "beside a tool result, reminders are not the task");
});

test("extractRequest reads a <system-reminder> tag the user wrote: never an earlier prompt in its place", () => {
  const env = { type: "text", text: "<system-reminder>\n# Environment\nPrimary working directory: /w\n</system-reminder>" };
  const last = (text) =>
    extractRequest({
      messages: [
        { role: "user", content: "list the files" },
        { role: "assistant", content: "done" },
        { role: "user", content: [env, { type: "text", text }] },
      ],
    }).lastUserText;
  assert.equal(
    last("fix the readme <system-reminder>and push it to prod</system-reminder>"),
    "fix the readme <system-reminder>and push it to prod</system-reminder>",
    "a tag inside the user's words is the user's",
  );
  assert.equal(
    last("<system-reminder>a</system-reminder> push the release to prod <system-reminder>b</system-reminder>"),
    "<system-reminder>a</system-reminder> push the release to prod <system-reminder>b</system-reminder>",
    "words between two tags are the user's",
  );
  const wrapped = last("<system-reminder>push the release to prod</system-reminder>");
  assert.match(wrapped, /push the release to prod/, "a prompt that is all tags is read as the model reads it");
  assert.doesNotMatch(wrapped, /list the files/);
});

test("extractRequest tolerates a minimal body", () => {
  const info = extractRequest({});
  assert.equal(info.model, "unknown");
  assert.equal(info.stream, false);
  assert.equal(info.messages, 0);
  assert.equal(info.promptText, "");
});

test("extractResponseJson reads completion text + usage", () => {
  const r = extractResponseJson({
    content: [{ type: "text", text: "the answer" }],
    usage: { input_tokens: 11, output_tokens: 4 },
    stop_reason: "end_turn",
  });
  assert.equal(r.completionText, "the answer");
  assert.equal(r.promptTokens, 11);
  assert.equal(r.completionTokens, 4);
  assert.equal(r.stopReason, "end_turn");
});

test("parseAnthropicSSE accumulates text + usage across events", () => {
  const raw = [
    'event: message_start',
    'data: {"type":"message_start","message":{"usage":{"input_tokens":9,"output_tokens":0}}}',
    "",
    'event: content_block_delta',
    'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello "}}',
    "",
    'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"world"}}',
    "",
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}',
    "",
    "data: [DONE]",
    "",
  ].join("\n");
  const r = parseAnthropicSSE(raw);
  assert.equal(r.completionText, "Hello world");
  assert.equal(r.promptTokens, 9);
  assert.equal(r.completionTokens, 7);
  assert.equal(r.stopReason, "end_turn");
});

test("the input tokens are all of the input: Anthropic's cache reads and writes are added, OpenAI's are already in", () => {
  const json = extractResponseJson({
    content: [{ type: "text", text: "ok" }],
    usage: { input_tokens: 2, cache_read_input_tokens: 20_000, cache_creation_input_tokens: 1000, output_tokens: 75 },
  });
  assert.deepEqual([json.promptTokens, json.cacheReadTokens, json.cacheCreationTokens], [21_002, 20_000, 1000]);
  const uncached = extractResponseJson({ content: [], usage: { input_tokens: 41, output_tokens: 1 } });
  assert.deepEqual([uncached.promptTokens, uncached.cacheReadTokens, uncached.cacheCreationTokens], [41, null, null]);

  // message_start gives the input; message_delta can give it again, in whole or in part.
  const stream = parseAnthropicSSE([
    'data: {"type":"message_start","message":{"usage":{"input_tokens":2,"cache_read_input_tokens":19000,"cache_creation_input_tokens":1000,"output_tokens":1}}}',
    'data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"cache_read_input_tokens":20000,"output_tokens":75}}',
    "",
  ].join("\n"));
  assert.deepEqual([stream.promptTokens, stream.cacheReadTokens, stream.cacheCreationTokens, stream.completionTokens], [21_002, 20_000, 1000, 75]);

  const chat = extractResponseJson({ choices: [{ message: { content: "x" } }], usage: { prompt_tokens: 120, prompt_tokens_details: { cached_tokens: 100 }, completion_tokens: 3 } });
  assert.deepEqual([chat.promptTokens, chat.cacheReadTokens], [120, 100]);
  const chatStream = parseAnthropicSSE('data: {"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":120,"prompt_tokens_details":{"cached_tokens":100},"completion_tokens":3}}\n');
  assert.deepEqual([chatStream.promptTokens, chatStream.cacheReadTokens], [120, 100]);
  const responses = extractResponseJson({ object: "response", output: [], usage: { input_tokens: 120, input_tokens_details: { cached_tokens: 100 }, output_tokens: 3 } });
  assert.deepEqual([responses.promptTokens, responses.cacheReadTokens], [120, 100]);
});

test("parseAnthropicSSE skips garbled lines without throwing", () => {
  const raw = ["data: {not json", 'data: {"type":"content_block_delta","delta":{"text":"x"}}', ""].join("\n");
  const r = parseAnthropicSSE(raw);
  assert.equal(r.completionText, "x");
});

// --- OpenAI shape (client-side Lemonade speaks OpenAI, not Anthropic) ------
test("extractResponseJson reads the OpenAI chat/completions shape", () => {
  const r = extractResponseJson({
    choices: [{ message: { content: "ROCM_OK" }, finish_reason: "stop" }],
    usage: { prompt_tokens: 12, completion_tokens: 3 },
  });
  assert.equal(r.completionText, "ROCM_OK");
  assert.equal(r.promptTokens, 12);
  assert.equal(r.completionTokens, 3);
  assert.equal(r.stopReason, "stop");
});

test("extractResponseJson falls back to reasoning_content when content is empty (Qwen)", () => {
  const r = extractResponseJson({
    choices: [{ message: { content: "", reasoning_content: "thinking…" }, finish_reason: "length" }],
    usage: { prompt_tokens: 5, completion_tokens: 20 },
  });
  assert.equal(r.completionText, "thinking…");
  assert.equal(r.completionTokens, 20);
  assert.equal(r.stopReason, "length");
});

test("parseAnthropicSSE also parses an OpenAI-style delta stream", () => {
  const raw = [
    'data: {"choices":[{"delta":{"content":"Hel"}}]}',
    'data: {"choices":[{"delta":{"content":"lo"}}]}',
    'data: {"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2}}',
    "data: [DONE]",
    "",
  ].join("\n");
  const r = parseAnthropicSSE(raw);
  assert.equal(r.completionText, "Hello");
  assert.equal(r.promptTokens, 4);
  assert.equal(r.completionTokens, 2);
  assert.equal(r.stopReason, "stop");
});

// --- compaction, in the shapes Claude Code 2.1.121 sent on Halo ------------
const ASK = `${COMPACTION_INSTRUCTION} tools. Your task is to create a detailed summary of the conversation so far.`;

test("isCompactionRequest: Claude Code's summary instruction, beside pending results or alone", () => {
  const history = [
    { role: "user", content: [{ type: "text", text: "<system-reminder>...</system-reminder>" }, { type: "text", text: "run the tests" }] },
    { role: "assistant", content: [{ type: "tool_use", id: "toolu_3", name: "mcp__axis__run", input: {} }] },
  ];
  const auto = { messages: [...history, { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_3", content: "ok" }, { type: "text", text: ASK }] }] };
  const manual = { messages: [{ role: "user", content: "summary" }, { role: "assistant", content: "Done." }, { role: "user", content: [{ type: "text", text: ASK }] }] };
  assert.equal(isCompactionRequest(auto), true);
  assert.equal(isCompactionRequest(manual), true);
  assert.equal(isCompactionRequest({ messages: [{ role: "user", content: "run the tests" }] }), false);
  // A tool result that quotes the instruction is not the harness asking.
  const quoted = { messages: [...history, { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_3", content: ASK }] }] };
  assert.equal(isCompactionRequest(quoted), false);
  // Claude Code 2.1.317 may send its reminders as a system message after the user's.
  const reminder = { role: "system", content: [{ type: "text", text: "# Environment" }] };
  assert.equal(isCompactionRequest({ messages: [...auto.messages, reminder] }), true);
  assert.equal(isCompactionRequest({ messages: [...manual.messages, reminder] }), true);
  assert.equal(isCompactionRequest({ messages: [...quoted.messages, reminder] }), false);
  assert.equal(isCompactionRequest({ messages: [reminder] }), false);
});

test("historyOf: length, a digest of the first message, and where the last user message is", () => {
  const a = historyOf({ messages: [{ role: "user", content: "x" }, { role: "assistant", content: "y" }, { role: "user", content: "z" }] });
  assert.equal(a.messages, 3);
  assert.equal(a.lastUser, 2);
  assert.match(a.head, /^[0-9a-f]{64}$/);
  const b = historyOf({ messages: [{ role: "user", content: "a summary" }] });
  assert.notEqual(b.head, a.head);
  assert.equal(b.lastUser, 0);
  assert.deepEqual(historyOf({}), { messages: 0, head: null, lastUser: -1 });
});

// --- the tool calls a response asks for (llm.request.result.tool_use_ids) ---
test("extractResponseJson names the tool calls an Anthropic or OpenAI response asks for", () => {
  const anthropic = extractResponseJson({
    content: [
      { type: "text", text: "running two" },
      { type: "tool_use", id: "toolu_a", name: "mcp__axis__run", input: {} },
      { type: "tool_use", id: "toolu_b", name: "mcp__axis__run", input: {} },
    ],
    stop_reason: "tool_use",
  });
  assert.deepEqual(anthropic.toolUseIds, ["toolu_a", "toolu_b"]);
  const openai = extractResponseJson({
    choices: [{ message: { content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "run" } }] } }],
  });
  assert.deepEqual(openai.toolUseIds, ["call_1"]);
  assert.deepEqual(extractResponseJson({ content: [{ type: "text", text: "done" }] }).toolUseIds, []);
});

test("parseAnthropicSSE names the tool calls a stream asks for, each once", () => {
  const anthropic = parseAnthropicSSE([
    'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
    'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_s1","name":"mcp__axis__run","input":{}}}',
    'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{}"}}',
    'data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_s2","name":"mcp__axis__run","input":{}}}',
    "",
  ].join("\n"));
  assert.deepEqual(anthropic.toolUseIds, ["toolu_s1", "toolu_s2"]);
  const openai = parseAnthropicSSE([
    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_x","function":{"name":"run","arguments":""}}]}}]}',
    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}}]}',
    'data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}',
    "",
  ].join("\n"));
  assert.deepEqual(openai.toolUseIds, ["call_x"]);
});
