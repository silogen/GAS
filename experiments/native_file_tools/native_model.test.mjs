// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { answer, startNativeModel } from "./native_model.mjs";

const user = (text) => ({ role: "user", content: [{ type: "text", text }] });
const use = (id, name, input) => ({ role: "assistant", content: [{ type: "tool_use", id, name, input }] });
const result = (id, text, isError = false) => ({
  role: "user",
  content: [{ type: "tool_result", tool_use_id: id, content: text, ...(isError ? { is_error: true } : {}) }],
});

test("an EDIT directive is a Read, then an Edit, then a reply", () => {
  const start = [user("<system-reminder>x</system-reminder>\nEDIT /w/f.txt|original line|changed line")];
  const read = answer(start);
  assert.equal(read.stop, "tool_use");
  assert.equal(read.blocks[0].name, "Read");
  assert.deepEqual(read.blocks[0].input, { file_path: "/w/f.txt" });

  const afterRead = [...start, use("r1", "Read", { file_path: "/w/f.txt" }), result("r1", "1\toriginal line")];
  const edit = answer(afterRead);
  assert.equal(edit.blocks[0].name, "Edit");
  assert.deepEqual(edit.blocks[0].input, { file_path: "/w/f.txt", old_string: "original line", new_string: "changed line" });

  const done = answer([...afterRead, use("e1", "Edit", edit.blocks[0].input), result("e1", "ok")]);
  assert.deepEqual(done, { blocks: [{ type: "text", text: "Edited." }], stop: "end_turn" });
});

test("a system message after the user's (2.1.317) does not hide the turn", () => {
  const system = { role: "system", content: [{ type: "text", text: "context" }] };
  const read = answer([user("EDIT /w/f.txt|a|b"), system]);
  assert.equal(read.blocks[0].name, "Read");
  const edit = answer([user("EDIT /w/f.txt|a|b"), use("r1", "Read", { file_path: "/w/f.txt" }), result("r1", "1\ta"), system]);
  assert.equal(edit.blocks[0].name, "Edit");
});

test("a failed tool result ends the exchange and says why", () => {
  const msgs = [user("EDIT /w/f.txt|a|b"), use("r1", "Read", { file_path: "/w/f.txt" }), result("r1", "no such file", true)];
  const reply = answer(msgs);
  assert.equal(reply.stop, "end_turn");
  assert.match(reply.blocks[0].text, /^Failed: no such file/);
});

test("WRITE keeps a | in the content, and other text gets Hello", () => {
  const write = answer([user("WRITE /w/new.txt|a|b")]);
  assert.deepEqual(write.blocks[0].input, { file_path: "/w/new.txt", content: "a|b" });
  assert.equal(answer([user("HELLO one")]).blocks[0].text, "Hello.");
});

test("CASE reads the case's file first unless told not to, then makes its call", () => {
  const cases = {
    quotes: { tool: "Edit", input: { file_path: "/w/q.py", old_string: "'a'", new_string: "'b'" } },
    fresh: { tool: "Write", read: false, input: { file_path: "/w/new/f.txt", content: "x\n" } },
  };
  const read = answer([user("CASE quotes")], { cases });
  assert.deepEqual(read.blocks[0].input, { file_path: "/w/q.py" });
  const edit = answer([user("CASE quotes"), use("r1", "Read", { file_path: "/w/q.py" }), result("r1", "1\t'a'")], { cases });
  assert.deepEqual(edit.blocks[0].input, cases.quotes.input);
  assert.equal(answer([user("CASE fresh")], { cases }).blocks[0].name, "Write");
  assert.match(answer([user("CASE nope")], { cases }).blocks[0].text, /no case nope/);
});

test("MIX answers a Read with an Edit and the MCP sleep in one response, in the order asked", () => {
  const start = [user("MIX /w/f|a|b|sleep-first"), use("r1", "Read", { file_path: "/w/f" }), result("r1", "1\ta")];
  const both = answer(start);
  assert.deepEqual(both.blocks.map((b) => b.name), ["mcp__probe__sleep", "Edit"]);
  assert.deepEqual(answer([user("MIX /w/f|a|b|edit-first"), ...start.slice(1)]).blocks.map((b) => b.name), ["Edit", "mcp__probe__sleep"]);
});

test("GREP, GLOB and HOLD", () => {
  assert.deepEqual(answer([user("GREP needle|/w/tree")]).blocks[0].input, { pattern: "needle", path: "/w/tree" });
  assert.equal(answer([user("GLOB **/*.txt|/w/tree")]).blocks[0].name, "Glob");
  assert.deepEqual(answer([user("HOLD 150|ping")]).hold, { seconds: 150, ping: true });
});

test("the MCP server lists sleep and native_denied, and logs each call", async () => {
  const { mkdtempSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const log = join(mkdtempSync(join(tmpdir(), "native-mcp-")), "model.jsonl");
  const api = await startNativeModel({ log });
  try {
    const rpc = (body) =>
      fetch(`${api.url}/mcp`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify(body) });
    const init = await (await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } })).json();
    assert.equal(init.result.serverInfo.name, "probe");
    assert.equal((await rpc({ jsonrpc: "2.0", method: "notifications/initialized" })).status, 202);
    const list = await (await rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" })).json();
    assert.deepEqual(list.result.tools.map((t) => t.name), ["sleep", "native_denied"]);
    const called = await (await rpc({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "sleep", arguments: { ms: 20 } } })).json();
    assert.equal(called.result.content[0].text, "slept 20 ms");
    const line = JSON.parse(readFileSync(log, "utf8").trim().split("\n").at(-1));
    assert.equal(line.mcp, "sleep");
    assert.ok(line.end - line.start >= 15);
    const denied = await (await rpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "native_denied", arguments: { tool: "Write", reason: "No." } } })).json();
    assert.deepEqual(denied.result, { isError: true, content: [{ type: "text", text: "Write was not run. No." }] });
  } finally {
    await api.close();
  }
});

test("a rewound conversation is answered from what it now holds", () => {
  // After a rewind to before the EDIT, the history starts again at a new prompt.
  assert.equal(answer([user("HELLO two")]).blocks[0].text, "Hello.");
});

test("the server streams tool calls and logs what each request offered", async () => {
  const { mkdtempSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const dir = mkdtempSync(join(tmpdir(), "native-model-"));
  const log = join(dir, "model.jsonl");
  const api = await startNativeModel({ log, dumpDir: join(dir, "requests") });
  try {
    const post = (body) =>
      fetch(`${api.url}/v1/messages?beta=true`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const sse = await (await post({ stream: true, tools: [{ name: "Read" }, { name: "Edit" }], messages: [user("EDIT /w/f.txt|a|b")] })).text();
    assert.match(sse, /event: content_block_start\ndata: .*"name":"Read"/);
    assert.match(sse, /"stop_reason":"tool_use"/);
    const side = await (await post({ messages: [user("EDIT /w/f.txt|a|b")] })).json();
    assert.equal(side.content[0].text, "ok", "a request offering no tools is never given a tool call");
    const lines = readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(lines.map((l) => l.tools), [["Read", "Edit"], []]);
    assert.equal(lines[0].dump, "001.json");
    assert.equal(lines[1].dump, undefined);
  } finally {
    await api.close();
  }
});
