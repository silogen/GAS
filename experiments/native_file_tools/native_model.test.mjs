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
