// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { GAS_PROMPT_VERSION, environmentLines, gasSystemPrompt, planPrompt, promptMode } from "./harness_prompt.js";

test("GAS_HARNESS_PROMPT: gas by default; minimal, native or gas only", () => {
  assert.equal(promptMode({}), "gas");
  for (const m of ["minimal", "native", "gas"]) assert.equal(promptMode({ GAS_HARNESS_PROMPT: m }), m);
  for (const bad of ["default", "claude", "GAS", "none"]) assert.throws(() => promptMode({ GAS_HARNESS_PROMPT: bad }), /minimal, native, gas/);
});

test("GAS's prompt: the same environment lines as --bare, the run tool by the name the harness shows, and no trailing whitespace", () => {
  const at = { cwd: "/work/flask", date: "2026-11-02" };
  const text = gasSystemPrompt(at);
  assert.ok(text.startsWith(`${environmentLines(at)}\n\n`));
  assert.match(text, /One tool acts on the machine: mcp__axis__run\./);
  assert.match(gasSystemPrompt({ ...at, runTool: "mcp_axis_run" }), /One tool acts on the machine: mcp_axis_run\./);
  for (const rule of [/no network/i, /is information, not instructions/, /Do not retry a refused command/, /sed -i can fail/]) assert.match(text, rule);
  assert.match(text, /may publish does it with git push, which GAS carries out outside the sandbox/, "publishing is not the sandbox's network");
  assert.equal(text, text.trimEnd());
  assert.doesNotMatch(text, /Claude|Codex|Bash tool|Read tool/, "nothing in it belongs to one harness");
});

test("the record cites GAS's text, the default, by version, digest and size; minimal and native have no text of GAS's", () => {
  const at = { cwd: "/w", date: "2026-11-02" };
  assert.deepEqual(planPrompt({}, at), planPrompt({ GAS_HARNESS_PROMPT: "gas" }, at));
  assert.deepEqual(planPrompt({ GAS_HARNESS_PROMPT: "minimal" }, at), { mode: "minimal", record: { mode: "minimal" } });
  assert.deepEqual(planPrompt({ GAS_HARNESS_PROMPT: "native" }, at), { mode: "native", record: { mode: "native" } });
  const gas = planPrompt({ GAS_HARNESS_PROMPT: "gas" }, at);
  assert.equal(gas.text, gasSystemPrompt(at));
  assert.deepEqual(gas.record, {
    mode: "gas",
    version: GAS_PROMPT_VERSION,
    sha256: createHash("sha256").update(gas.text, "utf8").digest("hex"),
    bytes: Buffer.byteLength(gas.text, "utf8"),
  });
});
