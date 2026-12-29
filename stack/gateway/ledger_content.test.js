// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { contentText, lastMessageText, ledgerContentConfig, toolContent } from "./ledger_content.js";

test("GAS_LEDGER_CONTENT is off unless set to on; any other value or a bad cut is refused", () => {
  assert.equal(ledgerContentConfig({}), null);
  assert.equal(ledgerContentConfig({ GAS_LEDGER_CONTENT: "off" }), null);
  assert.deepEqual(ledgerContentConfig({ GAS_LEDGER_CONTENT: "on" }), { maxChars: 16_384 });
  assert.deepEqual(ledgerContentConfig({ GAS_LEDGER_CONTENT: "on", GAS_LEDGER_CONTENT_MAX_CHARS: "100" }), { maxChars: 100 });
  assert.throws(() => ledgerContentConfig({ GAS_LEDGER_CONTENT: "yes" }), /must be on or off/);
  assert.throws(() => ledgerContentConfig({ GAS_LEDGER_CONTENT: "on", GAS_LEDGER_CONTENT_MAX_CHARS: "0" }), /above 0/);
});

test("the text is redacted before it is cut, so a secret across the cut is not kept in part", () => {
  const key = "sk-ant-api03-" + "a".repeat(80);
  const got = contentText(`export ANTHROPIC_API_KEY=${key}`, { maxChars: 30 });
  assert.ok(!got.text.includes("aaaa"), got.text);
  assert.equal(got.chars, 25 + key.length);
  assert.equal(got.truncated, true);
  assert.deepEqual(contentText("hello", { maxChars: 40 }), { text: "hello", chars: 5 });
  assert.equal(contentText("", { maxChars: 40 }), null);
});

test("the last message's text: the prompt on a new turn, the tool results on a continuation; never the system prompt", () => {
  assert.equal(lastMessageText({ system: "be terse", messages: [{ role: "user", content: "fix the bug" }] }), "fix the bug");
  assert.equal(lastMessageText({
    messages: [
      { role: "user", content: "fix the bug" },
      { role: "assistant", content: [{ type: "tool_use", name: "run", input: { command: "ls" } }] },
      { role: "user", content: [{ type: "tool_result", content: [{ type: "text", text: "a.js b.js" }] }] },
    ],
  }), "a.js b.js");
  assert.equal(lastMessageText({ input: [{ role: "user", content: [{ type: "input_text", text: "hi" }] }] }), "hi");
  assert.equal(lastMessageText(null), "");
});

test("a command's stdout and stderr, only when capture is on", () => {
  assert.equal(toolContent({ stdout: "x" }, null), null);
  assert.deepEqual(toolContent({ stdout: "ok\n", stderr: "" }, { maxChars: 10 }), { stdout: { text: "ok\n", chars: 3 }, stderr: null });
});
