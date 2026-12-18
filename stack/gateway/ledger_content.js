// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the ledger holds of the text itself, when a desk asks for it
// (GAS_LEDGER_CONTENT=on; off by default): the model's input and answer on
// llm.request, the prompt on llm.turn_classified, and a tool's stdout and
// stderr on axis.toolcall, each as { text, chars, truncated? }. The text goes
// through the same redaction as argv (tool_plane/axis.js redactCommand) before
// it is cut to GAS_LEDGER_CONTENT_MAX_CHARS (16384 by default), so a secret is
// never split across the cut; `chars` is the length before both.

import { redactCommand } from "./tool_plane/axis.js";

export const DEFAULT_MAX_CHARS = 16_384;

/** The capture settings, or null when the ledger holds no text. Throws on any other value. */
export function ledgerContentConfig(env = process.env) {
  const on = String(env.GAS_LEDGER_CONTENT ?? "").trim().toLowerCase();
  if (on === "" || on === "off") return null;
  if (on !== "on") throw new Error(`GAS_LEDGER_CONTENT must be on or off, got ${env.GAS_LEDGER_CONTENT}`);
  const raw = String(env.GAS_LEDGER_CONTENT_MAX_CHARS ?? "").trim();
  const maxChars = raw === "" ? DEFAULT_MAX_CHARS : Number(raw);
  if (!Number.isInteger(maxChars) || maxChars < 1) {
    throw new Error(`GAS_LEDGER_CONTENT_MAX_CHARS must be a whole number of chars above 0, got ${raw}`);
  }
  return { maxChars };
}

/** One text as the ledger holds it, or null when there is none. */
export function contentText(text, { maxChars = DEFAULT_MAX_CHARS } = {}) {
  if (typeof text !== "string" || text === "") return null;
  const redacted = redactCommand(text);
  return {
    text: redacted.length > maxChars ? redacted.slice(0, maxChars) : redacted,
    chars: text.length,
    ...(redacted.length > maxChars ? { truncated: true } : {}),
  };
}

/** A command's output as axis.toolcall holds it, or null when capture is off. */
export function toolContent(result, capture) {
  if (!capture || !result) return null;
  return {
    stdout: contentText(result.stdout ?? result.stdoutRaw, capture),
    stderr: contentText(result.stderr ?? result.stderrRaw, capture),
  };
}

function blockText(block) {
  if (typeof block === "string") return block;
  if (!block || typeof block !== "object") return "";
  if (typeof block.text === "string") return block.text;
  if (block.type === "tool_result" || block.type === "function_call_output") return flatten(block.content ?? block.output);
  if (block.type === "tool_use") return `[tool_use ${block.name ?? ""} ${JSON.stringify(block.input ?? {})}]`;
  return "";
}

function flatten(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map(blockText).filter(Boolean).join("\n");
  return blockText(content);
}

/** The text of the last message a request sends (a Messages body's `messages`,
 *  a Responses body's `input`): the prompt on a new turn, the tool results it
 *  carries on a continuation. Not the system prompt or earlier messages. */
export function lastMessageText(body) {
  const list = Array.isArray(body?.messages) ? body.messages : Array.isArray(body?.input) ? body.input : null;
  if (!list) return typeof body?.input === "string" ? body.input : "";
  const last = list.findLast((m) => m?.role !== "system" && m?.role !== "developer");
  return last ? flatten(last.content ?? last) : "";
}
