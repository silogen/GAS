// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { claudeForm, createNativeHold, SseParser } from "./native_hold.js";

const DENIED = "mcp__gas__native_denied";
const isGasCall = (name) => name.startsWith("mcp__gas__");

/** A streamed message: one event per line of Anthropic's protocol. */
function sse(blocks, { cut = false } = {}) {
  const ev = (type, json) => `event: ${type}\ndata: ${JSON.stringify({ type, ...json })}\n\n`;
  let out = ev("message_start", { message: { id: "msg_1", role: "assistant", content: [], usage: { input_tokens: 10 } } });
  blocks.forEach((b, index) => {
    if (b.type === "text") {
      out += ev("content_block_start", { index, content_block: { type: "text", text: "" } });
      out += ev("content_block_delta", { index, delta: { type: "text_delta", text: b.text } });
    } else {
      out += ev("content_block_start", { index, content_block: { type: "tool_use", id: b.id, name: b.name, input: {} } });
      const json = JSON.stringify(b.input);
      const half = Math.floor(json.length / 2);
      out += ev("content_block_delta", { index, delta: { type: "input_json_delta", partial_json: json.slice(0, half) } });
      if (cut) return;
      out += ev("content_block_delta", { index, delta: { type: "input_json_delta", partial_json: json.slice(half) } });
    }
    out += ev("content_block_stop", { index });
  });
  if (!cut) out += ev("message_delta", { delta: { stop_reason: "tool_use" } }) + ev("message_stop", {});
  return out;
}

/** What Claude Code makes of a stream: its blocks, inputs joined. */
function blocksOf(text) {
  const blocks = [];
  for (const e of new SseParser().push(text)) {
    const j = e.json;
    if (j?.type === "content_block_start") blocks[j.index] = { ...j.content_block, json: "" };
    if (j?.type === "content_block_delta" && j.delta.type === "input_json_delta") blocks[j.index].json += j.delta.partial_json;
    if (j?.type === "content_block_delta" && j.delta.type === "text_delta") blocks[j.index].text += j.delta.text;
  }
  return blocks.map((b) => (b.type === "tool_use" ? { id: b.id, name: b.name, input: JSON.parse(b.json || "{}") } : { text: b.text }));
}

async function* inChunks(text, size = 7) {
  for (let i = 0; i < text.length; i += size) {
    await new Promise((resolve) => setImmediate(resolve));
    yield Buffer.from(text.slice(i, i + size));
  }
}

const hold = (judge, options = {}) => createNativeHold({ deniedTool: DENIED, isGasCall, judge, ...options });
const allow = async () => ({ allow: true });
const EDIT = { type: "tool_use", id: "toolu_e", name: "Edit", input: { file_path: "/work/project/a.py", old_string: "x", new_string: "y" } };
const WRITE = { type: "tool_use", id: "toolu_w", name: "Write", input: { file_path: "/work/project/.envrc", content: "export X=1\n" } };
const READ = { type: "tool_use", id: "toolu_r", name: "Read", input: { file_path: "/work/project/a.py" } };
const RUN = { type: "tool_use", id: "toolu_g", name: "mcp__gas__run", input: { command: "pytest" } };

test("text streams through as it comes, and a response with no tool call is untouched", async () => {
  const text = sse([{ type: "text", text: "Looking." }, EDIT]);
  const writes = [];
  let ended = false;
  const source = (async function* () {
    yield* inChunks(text);
    ended = true;
  })();
  const seenBeforeEnd = [];
  const out = await hold(allow).relaySse(source, (t) => {
    writes.push(t);
    if (!ended) seenBeforeEnd.push(t);
  });
  assert.ok(seenBeforeEnd.join("").includes("Looking."), "the text reached Claude Code before the response ended");
  assert.ok(!seenBeforeEnd.join("").includes('"tool_use"'), "the tool call did not: it is held");
  assert.equal(out.raw, text, "an allowed call is released exactly as it came");
  const plain = sse([{ type: "text", text: "Done." }]);
  assert.equal((await hold(allow).relaySse(inChunks(plain), () => {})).raw, plain);
});

test("a refused Write reaches Claude Code as native_denied with the reason, and comes back in Claude Code's form", async () => {
  const h = hold(async (call) => (call.name === "Write" ? { allow: false, reason: ".envrc is a path GAS never syncs." } : { allow: true }));
  const out = await h.relaySse(inChunks(sse([EDIT, WRITE])), () => {});
  const [edit, write] = blocksOf(out.raw);
  assert.deepEqual(edit, { id: EDIT.id, name: "Edit", input: EDIT.input });
  assert.deepEqual(write, { id: WRITE.id, name: DENIED, input: { tool: "Write", reason: ".envrc is a path GAS never syncs." } });
  assert.ok(!out.raw.includes("export X=1"), "the refused call's own input never reaches Claude Code");
  assert.deepEqual(out.calls, [
    { id: EDIT.id, name: "Edit", file_path: "/work/project/a.py", input: EDIT.input, allow: true },
    { id: WRITE.id, name: "Write", file_path: "/work/project/.envrc", input: WRITE.input, allow: false, reason: ".envrc is a path GAS never syncs." },
  ]);

  const body = {
    tools: [{ name: "Read" }, { name: "Edit" }, { name: DENIED }, { name: "mcp__gas__run" }],
    messages: [
      { role: "user", content: "fix it" },
      { role: "assistant", content: [{ type: "thinking", thinking: "t", signature: "s" }, { type: "tool_use", id: EDIT.id, name: "Edit", input: { replace_all: false, ...EDIT.input } }, { type: "tool_use", id: WRITE.id, name: DENIED, input: write.input }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: WRITE.id, is_error: true, content: "Write was not run: ..." }] },
    ],
  };
  const prepared = h.prepareRequest(body);
  assert.deepEqual(prepared, { changed: true, removed: 1, restored: 1 });
  assert.deepEqual(body.tools.map((t) => t.name), ["Read", "Edit", "mcp__gas__run"], "native_denied is never offered to the model");
  assert.deepEqual(body.messages[1].content[2], { type: "tool_use", id: WRITE.id, name: "Write", input: WRITE.input });
  assert.deepEqual(body.messages[1].content[0], { type: "thinking", thinking: "t", signature: "s" }, "thinking is never touched");
  assert.deepEqual(h.prepareRequest(body), { changed: false, removed: 0, restored: 0 }, "a second pass finds nothing to change");
});

test("a refused Edit comes back with replace_all filled in first, as Claude Code sends it", async () => {
  const h = hold(async () => ({ allow: false, reason: "no" }));
  await h.relaySse(inChunks(sse([EDIT])), () => {});
  const restored = h.denied.get(EDIT.id);
  assert.deepEqual(Object.keys(restored.input), ["replace_all", "file_path", "old_string", "new_string"]);
  assert.deepEqual(claudeForm({ id: "x", name: "Edit", input: { replace_all: true, file_path: "f" } }).input, { replace_all: true, file_path: "f" });
});

test("a GAS call beside a released native write is refused, and beside a Read or a refused write it is not", async () => {
  const split = await hold(allow).relaySse(inChunks(sse([RUN, EDIT])), () => {});
  const [run, edit] = blocksOf(split.raw);
  assert.equal(run.name, DENIED, "the GAS call that came first is split off too");
  assert.match(run.input.reason, /same response as file edits/);
  assert.equal(edit.name, "Edit");
  assert.deepEqual(split.calls.find((c) => c.id === RUN.id), { id: RUN.id, name: "mcp__gas__run", allow: false, reason: run.input.reason, split: true });

  const read = await hold(allow).relaySse(inChunks(sse([READ, RUN])), () => {});
  assert.deepEqual(blocksOf(read.raw).map((b) => b.name), ["Read", "mcp__gas__run"]);
  const refusedWrite = await hold(async () => ({ allow: false, reason: "no" })).relaySse(inChunks(sse([EDIT, RUN])), () => {});
  assert.deepEqual(blocksOf(refusedWrite.raw).map((b) => b.name), [DENIED, "mcp__gas__run"], "no write is released, so the GAS call runs");
});

test("pings keep a slow verdict's stream alive, and a verdict not in by the ceiling refuses", async () => {
  const writes = [];
  const slow = hold(() => new Promise((resolve) => setTimeout(() => resolve({ allow: true }), 120)), { pingEveryMs: 25 });
  const out = await slow.relaySse(inChunks(sse([EDIT])), (t) => writes.push(t));
  const pings = writes.filter((t) => t.startsWith("event: ping")).length;
  assert.ok(pings >= 2, `${pings} pings`);
  assert.equal(blocksOf(out.raw)[0].name, "Edit");

  const never = hold(() => new Promise(() => {}), { ceilingMs: 60, pingEveryMs: 1000, expired: (call) => `${call.name} waited for the approver` });
  const expired = await never.relaySse(inChunks(sse([EDIT])), () => {});
  assert.deepEqual(blocksOf(expired.raw)[0].input, { tool: "Edit", reason: "Edit waited for the approver" });
  assert.equal(expired.calls[0].expired, true);
});

test("a judge that fails refuses, and so does a call cut off mid-stream", async () => {
  const broken = await hold(async () => {
    throw new Error("engine down");
  }).relaySse(inChunks(sse([EDIT])), () => {});
  assert.match(blocksOf(broken.raw)[0].input.reason, /could not judge this call \(engine down\)/);
  const cut = await hold(allow).relaySse(inChunks(sse([EDIT], { cut: true })), () => {});
  assert.equal(cut.calls[0].allow, false);
  assert.match(cut.calls[0].reason, /cut off/);
});

test("events split anywhere, with CRLF line ends, parse the same", async () => {
  const text = sse([{ type: "text", text: "a\nb" }, WRITE]).replace(/\n/g, "\r\n");
  const out = await hold(async () => ({ allow: false, reason: "r" })).relaySse(inChunks(text, 1), () => {});
  assert.deepEqual(blocksOf(out.raw).map((b) => b.name ?? b.text), ["a\nb", DENIED]);
});

test("a whole message is judged the same way", async () => {
  const message = { id: "msg_1", role: "assistant", content: [{ type: "text", text: "ok" }, EDIT, WRITE, RUN], stop_reason: "tool_use" };
  const h = hold(async (call) => ({ allow: call.name !== "Write", reason: "refused" }));
  const out = await h.relayJson(message);
  assert.deepEqual(out.message.content.map((b) => b.name ?? b.type), ["text", "Edit", DENIED, DENIED]);
  assert.deepEqual(out.message.content[2].input, { tool: "Write", reason: "refused" });
  assert.equal(h.denied.get(RUN.id).name, "mcp__gas__run");
  assert.deepEqual((await h.relayJson({ content: [{ type: "text", text: "x" }] })).calls, []);
});

test("two calls on one id, or one with none, are none of them judged or run", async () => {
  const judged = [];
  const ran = [];
  const h = hold(async (call) => (judged.push(call.id), { allow: call.name !== "Write" }), {
    bashTool: "mcp__gas__native_bash",
    runBash: async (call) => (ran.push(call.id), { allow: true, ran: true }),
  });
  const twin = { ...WRITE, id: EDIT.id };
  const out = await h.relaySse(inChunks(sse([EDIT, twin])), () => {});
  assert.deepEqual(blocksOf(out.raw).map((b) => [b.name, b.input.reason]), [
    [DENIED, "This call was not run: another call in the same response had its id. Make the calls again."],
    [DENIED, "This call was not run: another call in the same response had its id. Make the calls again."],
  ]);
  assert.ok(out.calls.every((c) => c.allow === false));
  const bash = { type: "tool_use", id: "toolu_b", name: "Bash", input: { command: "ls" } };
  const json = await h.relayJson({ content: [bash, { ...RUN, id: "toolu_b" }, { ...READ, id: "" }] });
  assert.deepEqual(json.message.content.map((b) => b.name), [DENIED, DENIED, DENIED]);
  assert.deepEqual([judged, ran], [[], []], "no verdict asked, no Bash run");
});
