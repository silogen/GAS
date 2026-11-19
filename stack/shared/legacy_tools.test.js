// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { CLAUDE_CODE_LEGACY_TOOL_NAMES, legacyToolNamesFor, legacyToolRewriter, pinnedRelease, renameLegacyJson, renameLegacyToolUses } from "./legacy_tools.js";

const message = () => ({
  type: "message",
  role: "assistant",
  content: [
    { type: "text", text: "calling KillShell" },
    { type: "tool_use", id: "toolu_1", name: "KillShell", input: { shell_id: "1", note: "KillShell" } },
    { type: "tool_use", id: "toolu_2", name: "mcp__axis__run", input: { command: "pytest" } },
  ],
});

test("a legacy tool_use is renamed to the tool it runs, and its input is not", () => {
  const body = message();
  assert.deepEqual(renameLegacyToolUses(body), ["KillShell"]);
  assert.equal(body.content[1].name, "TaskStop");
  assert.deepEqual(body.content[1].input, { shell_id: "1", note: "KillShell" });
  assert.equal(body.content[0].text, "calling KillShell");
  assert.equal(body.content[2].name, "mcp__axis__run");
});

test("each of 2.1.121's legacy names renames, and a second pass leaves the current name", () => {
  const body = {
    content: [
      { type: "tool_use", name: "Task", input: {} },
      { type: "tool_use", name: "AgentOutputTool", input: { task_id: "1" } },
      { type: "tool_use", name: "BashOutputTool", input: { task_id: "2" } },
      { type: "tool_use", name: "Brief", input: {} },
    ],
  };
  renameLegacyToolUses(body);
  assert.deepEqual(
    body.content.map((b) => b.name),
    ["Agent", "TaskOutput", "TaskOutput", "SendUserMessage"],
  );
  assert.deepEqual(renameLegacyToolUses(body), []);
});

test("a JSON body with no legacy name is handed on as it came, and one with a name is renamed", () => {
  const plain = '{"type":"message","content":[{"type":"text","text":"ok"}]}';
  assert.equal(renameLegacyJson(plain), plain);
  assert.equal(renameLegacyJson("not json"), "not json");
  const renamed = JSON.parse(renameLegacyJson(JSON.stringify(message())));
  assert.equal(renamed.content[1].name, "TaskStop");
  assert.equal(renamed.content[1].input.note, "KillShell");
});

test("an SSE stream renames the tool in content_block_start, including when the name arrives split", () => {
  const start = 'event: content_block_start\ndata: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"Kill';
  const rest = 'Shell","input":{}}}\n\n';
  const delta = 'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"note\\":\\"KillShell\\"}"}}\n\n';
  const rewriter = legacyToolRewriter({ sse: true });
  assert.equal(rewriter.push(start), "");
  const out = rewriter.push(rest + delta) + rewriter.end();
  const named = JSON.parse(out.split("\n").find((line) => line.startsWith("data:") && line.includes("content_block_start")).slice(5));
  assert.equal(named.content_block.name, "TaskStop");
  assert.deepEqual(named.content_block.input, {});
  assert.match(out, /KillShell/);
  assert.equal(out.includes('"name":"KillShell"'), false);
});

test("a JSON rewriter holds the body until it ends, and leaves a body with no legacy name unchanged", () => {
  const raw = '{"type":"message","content":[{"type":"text","text":"ok"}]}';
  const rewriter = legacyToolRewriter({ sse: false });
  assert.equal(rewriter.push(raw.slice(0, 8)), "");
  assert.equal(rewriter.push(raw.slice(8)) + rewriter.end(), raw);
});

test("only Claude Code 2.1.121 renames: the pin unless GAS_HARNESS_RELEASE names another, and no other harness", () => {
  assert.equal(legacyToolNamesFor({}), null, "claude-code at the release harness/releases.json pins, which has no legacy name");
  assert.equal(legacyToolNamesFor({ GAS_HARNESS: " claude-code ", GAS_HARNESS_RELEASE: " 2.1.121 " }), CLAUDE_CODE_LEGACY_TOOL_NAMES);
  assert.equal(legacyToolNamesFor({ GAS_HARNESS_RELEASE: "2.1.317" }), null, "a newer Claude Code");
  assert.equal(legacyToolNamesFor({ GAS_HARNESS: "codex" }), null);
  assert.equal(legacyToolNamesFor({ GAS_HARNESS: "codex", GAS_HARNESS_RELEASE: "2.1.121" }), null, "the release is the harness's own");
  assert.equal(legacyToolNamesFor({ GAS_HARNESS: "constructor" }), null);
});

test("the pin is harness/releases.json's: a file that pins 2.1.121 renames, an unreadable one does not", () => {
  const dir = mkdtempSync(join(tmpdir(), "legacy-tools-"));
  try {
    const file = join(dir, "releases.json");
    writeFileSync(file, JSON.stringify({ version: 1, harnesses: { "claude-code": { pinned: "2.1.121", qualified: [] } } }));
    assert.equal(pinnedRelease({ GAS_HARNESS_QUALIFICATION_FILE: file }), "2.1.121");
    assert.equal(legacyToolNamesFor({ GAS_HARNESS_QUALIFICATION_FILE: file }), CLAUDE_CODE_LEGACY_TOOL_NAMES);
    assert.equal(legacyToolNamesFor({ GAS_HARNESS_QUALIFICATION_FILE: file, GAS_HARNESS_RELEASE: "2.1.317" }), null);
    assert.equal(legacyToolNamesFor({ GAS_HARNESS_QUALIFICATION_FILE: join(dir, "missing.json") }), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("with no names, no rewriter: a Task or Brief another release serves is never renamed", () => {
  assert.equal(legacyToolRewriter({ sse: true, names: null }), null);
  assert.equal(legacyToolRewriter({ sse: false, names: null }), null);
  const body = { content: [{ type: "tool_use", name: "Task", input: {} }, { type: "tool_use", name: "Brief", input: {} }] };
  assert.deepEqual(renameLegacyToolUses(body, [], {}), []);
  assert.deepEqual(
    body.content.map((b) => b.name),
    ["Task", "Brief"],
  );
  assert.deepEqual(renameLegacyToolUses({ type: "tool_use", name: "toString", input: {} }), [], "a name on Object's prototype is no legacy name");
});
