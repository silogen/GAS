// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Read an OpenAI Responses API request (POST /v1/responses) for the inference
// plane, as anthropic.js reads a Messages one: the model, the prompt, whether
// it opens a turn, and its history. `input` is a string, or a list of items:
// messages (role user, assistant, developer or system, with text parts), the
// model's calls and their outputs. `instructions` is the system prompt.

import { createHash } from "node:crypto";

const isMessage = (item) => item?.type === "message" || (item?.type === undefined && typeof item?.role === "string");

function textOf(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((p) => (typeof p === "string" ? p : p && typeof p.text === "string" ? p.text : ""))
    .filter(Boolean)
    .join("\n");
}

const itemsOf = (body) => (typeof body?.input === "string" ? [{ type: "message", role: "user", content: body.input }] : Array.isArray(body?.input) ? body.input : []);

/** model, stream, messages (input items), promptText (instructions and every
 *  message's text) and lastUserText (the last user message's). */
export function readResponsesRequest(body) {
  const items = itemsOf(body);
  const parts = [];
  if (typeof body?.instructions === "string" && body.instructions) parts.push(body.instructions);
  let lastUserText = "";
  for (const item of items) {
    if (!isMessage(item)) continue;
    const t = textOf(item.content);
    if (t) parts.push(t);
    if (item.role === "user" && t) lastUserText = t;
  }
  const promptText = parts.join("\n");
  return {
    model: typeof body?.model === "string" ? body.model : "unknown",
    stream: Boolean(body?.stream),
    messages: items.length,
    promptText,
    lastUserText: lastUserText || promptText,
  };
}

/** A new user turn: the last item is a user message, not a call's output
 *  the harness is handing back. No input at all opens one too. */
export function isNewResponsesTurn(body) {
  const items = itemsOf(body);
  if (!items.length) return true;
  const last = items[items.length - 1];
  return isMessage(last) && last.role === "user";
}

/** Its length, a digest of the first item, and where the last user message is. */
export function responsesHistory(body) {
  const items = itemsOf(body);
  let lastUser = -1;
  for (let i = items.length - 1; i >= 0; i--) {
    if (isMessage(items[i]) && items[i].role === "user") {
      lastUser = i;
      break;
    }
  }
  return {
    messages: items.length,
    head: items.length ? createHash("sha256").update(JSON.stringify(items[0])).digest("hex") : null,
    lastUser,
  };
}

/** The first message's text. */
export function firstResponsesText(body) {
  const first = itemsOf(body).find(isMessage);
  return first ? textOf(first.content) : "";
}

/** The harness asking for a compaction summary: its last user message starts
 *  with the profile's marker. */
export function isResponsesCompaction(body, marker = null) {
  if (!marker) return false;
  const items = itemsOf(body);
  const last = items[items.length - 1];
  return isMessage(last) && last.role === "user" && textOf(last.content).trimStart().startsWith(marker);
}
