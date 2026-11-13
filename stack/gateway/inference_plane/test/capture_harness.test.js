// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// scripts/capture_harness.mjs against a harness in miniature
// (shared/testing/fake_harness.mjs): the gateway's real /mcp, the stand-in
// model, one call to run and its result, and what the capture keeps.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { findRun, redact } from "../../../scripts/capture_harness.mjs";

const STACK = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const SCRIPT = join(STACK, "scripts/capture_harness.mjs");
const FAKE = join(STACK, "shared/testing/fake_harness.mjs");

async function captureOf(wire) {
  const dir = await mkdtemp(join(tmpdir(), "capture-test-"));
  try {
    const out = join(dir, "capture.json");
    const r = spawnSync(process.execPath, [SCRIPT, "--harness", `fake-${wire}`, "--out", out, "--version", "1.0", "--", process.execPath, FAKE, wire], {
      cwd: STACK,
      encoding: "utf8",
      timeout: 60_000,
    });
    assert.equal(r.status, 0, r.stderr);
    const text = readFileSync(out, "utf8");
    return { text, capture: JSON.parse(text), stderr: r.stderr };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("a Messages harness: GAS's tools as it names them, one call to run and its result, the text emptied", async () => {
  const { text, capture, stderr } = await captureOf("messages");
  assert.match(stderr, /2 model call\(s\) on anthropic-messages; run called; a result came back/);
  assert.equal(capture.harness, "fake-messages");
  assert.equal(capture.version, "1.0");
  assert.ok(capture.served.includes("run") && capture.served.includes("session_info"));
  assert.equal(capture.run_called, true);
  assert.equal(capture.result_returned, true);
  assert.equal(capture.harness_exit.exit, 0);

  const [first, second] = capture.requests.filter((r) => r.method === "POST");
  assert.equal(first.wire, "anthropic-messages");
  assert.equal(first.user_agent, "fake-harness/1.0 (messages)");
  assert.ok(first.headers.includes("x-fake-session"));
  assert.deepEqual(first.answered, { call: { name: "mcp__axis__run", namespace: null } });
  const names = first.body.tools.map((t) => t.name);
  assert.ok(names.includes("Bash") && names.includes("mcp__axis__run"));
  assert.equal(first.body.tools.some((t) => "description" in t || "input_schema" in t), false);
  assert.equal(first.body.system, "");
  assert.equal(first.body.messages[0].content, "");

  const [, call, result] = second.body.messages;
  assert.deepEqual(call.content[0], { type: "tool_use", id: call.content[0].id, name: "mcp__axis__run", input: {} });
  assert.equal(result.content[0].content, "");
  assert.equal(second.answered, "text");
  assert.doesNotMatch(text, /Bearer|echo gas-capture/, "no credential and no argument in the capture");
});

test("a Responses harness: GAS's tools in its namespace, the call answered in it, the text emptied", async () => {
  const { capture, stderr } = await captureOf("responses");
  assert.match(stderr, /2 model call\(s\) on openai-responses; run called; a result came back/);
  const [first, second] = capture.requests.filter((r) => r.method === "POST");
  assert.equal(first.wire, "openai-responses");
  assert.deepEqual(first.answered, { call: { name: "run", namespace: "mcp__axis" } });
  const ns = first.body.tools.find((t) => t.type === "namespace");
  assert.equal(ns.name, "mcp__axis");
  assert.ok(ns.tools.some((t) => t.name === "run"));
  assert.equal(ns.tools.some((t) => "description" in t || "parameters" in t), false);
  assert.deepEqual(first.body.tools.map((t) => t.type), ["function", "web_search", "namespace"]);
  assert.equal(first.body.instructions, "");
  assert.equal(first.body.input[0].content[0].text, "");

  const call = second.body.input.find((i) => i.type === "function_call");
  const output = second.body.input.find((i) => i.type === "function_call_output");
  assert.deepEqual([call.name, call.namespace, call.arguments], ["run", "mcp__axis", ""]);
  assert.equal(output.output, "");
  assert.equal(output.call_id, call.call_id);
});

test("redact keeps the shape and empties the text; findRun finds GAS's run by its description", () => {
  assert.deepEqual(
    redact({ model: "m", metadata: { user_id: "u_123" }, tools: [{ name: "x", description: "d", input_schema: {} }], messages: [{ role: "user", content: [{ type: "text", text: "hi" }] }] }),
    { model: "m", metadata: {}, tools: [{ name: "x" }], messages: [{ role: "user", content: [{ type: "text", text: "" }] }] },
  );
  assert.deepEqual(
    redact({
      prompt_cache_key: "01a1",
      client_metadata: { "x-codex-installation-id": "33ed" },
      input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "<environment_context>\n  <cwd>/home/me</cwd>" }] }],
      messages: [{ role: "user", content: [{ type: "text", text: "<system-reminder>\nkeep it short" }, { type: "text", text: "fix <b>it</b>" }] }],
    }),
    {
      prompt_cache_key: "",
      client_metadata: {},
      input: [{ type: "message", role: "user", content: [{ type: "input_text", text: "<environment_context>..." }] }],
      messages: [{ role: "user", content: [{ type: "text", text: "<system-reminder>..." }, { type: "text", text: "" }] }],
    },
    "who is asking goes; a text keeps only the tag it opens with",
  );
  const run = { name: "axis_run", description: "Run a shell command inside an AXIS sandbox under the current turn's envelope policy." };
  assert.deepEqual(findRun({ tools: [{ name: "Bash", description: "x" }, run] }), { name: "axis_run", namespace: null });
  assert.deepEqual(findRun({ tools: [{ type: "function", function: run }] }), { name: "axis_run", namespace: null });
  assert.deepEqual(findRun({ tools: [{ type: "namespace", name: "mcp__axis", tools: [{ ...run, name: "run" }] }] }), { name: "run", namespace: "mcp__axis" });
  assert.equal(findRun({ tools: [{ name: "Bash", description: "Run a command." }] }), null);
});
