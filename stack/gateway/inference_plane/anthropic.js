// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Parse the Anthropic Messages API request/response so the proxy can build a
// meaningful llm.request event WITHOUT altering the bytes it forwards.
//
// We only READ the payloads (for model/prompt/usage). The proxy always forwards
// the original request body and streams the original response bytes back
// verbatim — parsing is best-effort telemetry, never on the data path.

import { createHash } from "node:crypto";

import { HARNESS_PROFILES } from "../../shared/harness_profile.js";
import { visiblePrompt } from "../../shared/visible_prompt.js";

/** Flatten Anthropic content (string | array of blocks) to plain text. */
function contentToText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((b) => {
        if (typeof b === "string") return b;
        if (b && typeof b.text === "string") return b.text;
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

// Claude Code sends each of its reminders as a text block of its own beside
// the user's words. A block that is nothing but <system-reminder> elements is
// the harness's; a tag inside the user's own text is the user's, and is read.
const REMINDER_BLOCK = /^\s*(?:<system-reminder>(?:(?!<\/?system-reminder>)[\s\S])*<\/system-reminder>\s*)+$/;

/** A user message's own words: its text without the blocks that are only reminders. */
function ownWords(content) {
  if (!Array.isArray(content)) return contentToText(content).trim();
  return content
    .map((b) => (typeof b === "string" ? b : typeof b?.text === "string" ? b.text : ""))
    .filter((t) => t && !REMINDER_BLOCK.test(t))
    .join("\n")
    .trim();
}

const carriesToolResult = (content) => Array.isArray(content) && content.some((b) => b?.type === "tool_result");

// Destination evidence is narrower than classification. Never search back
// for a nonempty prompt, or substitute instructions, reminders or results.
export function userContentWords(content) {
  if (carriesToolResult(content)) return "";
  const parts = (Array.isArray(content) ? content : [content])
    .filter((p) => typeof p === "string" || p?.type === "text" || p?.type === "input_text");
  return visiblePrompt(ownWords(parts)).text;
}

export function messageUserWords(body) {
  const messages = body?.messages;
  if (!Array.isArray(messages)) return "";
  const last = messages.findLast((m) => m?.role !== "system" && m?.role !== "developer");
  return last?.role === "user" ? userContentWords(last.content) : "";
}

/** Pull model/stream/message-count/prompt text out of a Messages request body.
 *  `promptText` is the whole flattened prompt (for telemetry char counts).
 *  `lastUserText` is just the final user turn's own words — the task the agent
 *  is actually asking about, without the harness's reminders — which is what
 *  the semantic router and the turn classifier should read. Classifying the
 *  full prompt would embed the agent's huge (~35KB) system harness on every
 *  call, which is slow (CPU embedding) and drowns the signal. */
export function extractRequest(body) {
  const out = {
    model: typeof body?.model === "string" ? body.model : "unknown",
    stream: Boolean(body?.stream),
    messages: Array.isArray(body?.messages) ? body.messages.length : 0,
    promptText: "",
    lastUserText: "",
  };
  const parts = [];
  if (body?.system) parts.push(contentToText(body.system));
  if (Array.isArray(body?.messages)) {
    for (const m of body.messages) parts.push(contentToText(m?.content));
    for (let i = body.messages.length - 1; i >= 0; i--) {
      const m = body.messages[i];
      if (m?.role !== "user") continue;
      const own = ownWords(m.content);
      if (own) { out.lastUserText = own; break; }
      // Text that is all reminders: beside a tool result, the task is in an
      // earlier message; as a prompt, GAS cannot tell it from the harness's,
      // so it is read as the model reads it, never an earlier prompt instead.
      const all = contentToText(m.content).trim();
      if (all && !carriesToolResult(m.content)) { out.lastUserText = all; break; }
    }
  }
  out.promptText = parts.filter(Boolean).join("\n");
  if (!out.lastUserText) out.lastUserText = out.promptText;
  return out;
}

/** Decide whether a Messages request represents a genuinely NEW user turn (a
 *  fresh human prompt) vs. an agent-loop continuation (the model being called
 *  again after a tool call, where the last message carries tool_result blocks).
 *
 *  The trace model groups one user prompt with all the LLM/tool calls it
 *  triggers until the next user prompt. The proxy uses this to mint a new trace
 *  only on a real user turn. Heuristic on the Anthropic Messages shape:
 *    - the last message that is not a system one must have role "user" (on
 *      some models Claude Code 2.1.317 sends its harness reminders as a
 *      system message after the user's);
 *    - and it must NOT be a tool_result continuation (content contains a
 *      tool_result block), which is how Claude Code feeds a tool's output back.
 *  Robust to string content (always a human turn) and missing/garbled bodies
 *  (treated as a new turn so a trace always exists). Messages that are all
 *  system ones are the harness's alone, with no user's, so they open no turn. */
export function isNewUserTurn(body) {
  const msgs = body?.messages;
  if (!Array.isArray(msgs) || msgs.length === 0) return true;
  let i = msgs.length - 1;
  while (i >= 0 && (msgs[i]?.role === "system" || msgs[i]?.role === "developer")) i -= 1;
  if (i < 0) return false;
  const last = msgs[i];
  if (!last || last.role !== "user") return false;
  const content = last.content;
  if (typeof content === "string") return true;
  if (Array.isArray(content)) {
    const hasToolResult = content.some(
      (b) => b && typeof b === "object" && b.type === "tool_result",
    );
    return !hasToolResult;
  }
  return true;
}

/** Does this request offer the model any tool? Claude Code offers its tools on
 *  every request of the conversation; its background requests on the small
 *  model (a title, a topic check) offer none, so they can call none. */
export function offersTools(body) {
  return Array.isArray(body?.tools) && body.tools.length > 0;
}

/** The start of Claude Code's instruction when it asks the model to summarize
 *  the conversation for a compaction (2.1.121): a text block of the last user
 *  message, beside the pending tool results when Claude Code compacts on its
 *  own, alone after /compact. */
export const COMPACTION_INSTRUCTION = HARNESS_PROFILES["claude-code"].compactionMarker;

/** Is this request the harness asking for a compaction summary? Reads only
 *  the text blocks the harness wrote, never a tool result, in the last message
 *  that is not a system one (as isNewUserTurn). `marker` is the harness
 *  profile's; a harness with none never asks for one this way. */
export function isCompactionRequest(body, marker = COMPACTION_INSTRUCTION) {
  if (!marker) return false;
  const msgs = Array.isArray(body?.messages) ? body.messages : [];
  let i = msgs.length - 1;
  while (i >= 0 && (msgs[i]?.role === "system" || msgs[i]?.role === "developer")) i -= 1;
  const last = msgs[i];
  if (!last || last.role !== "user") return false;
  const blocks = typeof last.content === "string" ? [{ type: "text", text: last.content }] : Array.isArray(last.content) ? last.content : [];
  return blocks.some((b) => b?.type === "text" && typeof b.text === "string" && b.text.trimStart().startsWith(marker));
}

/** What a request's history looks like, to tell when the harness replaced it:
 *  its length, a digest of its first message, and where its last user message is. */
export function historyOf(body) {
  const msgs = Array.isArray(body?.messages) ? body.messages : [];
  let lastUser = -1;
  for (let i = msgs.length - 1; i >= 0; i--) {
    if (msgs[i]?.role === "user") { lastUser = i; break; }
  }
  return {
    messages: msgs.length,
    head: msgs.length ? createHash("sha256").update(JSON.stringify(msgs[0])).digest("hex") : null,
    lastUser,
  };
}

/** A digest of the conversation a request carries: its system prompt and its
 *  whole message list (Messages: `system` and `messages`; Chat: `messages`;
 *  Responses: `instructions` and `input`, with the history the provider keeps,
 *  `previous_response_id` and `conversation`), not how it asks (model, stream,
 *  max_tokens, metadata, prompt_cache_key). null with no messages or input. */
export function conversationDigest(body) {
  const msgs = body?.messages;
  const input = body?.input;
  const hasMessages = Array.isArray(msgs) && msgs.length > 0;
  const hasInput = (typeof input === "string" || Array.isArray(input)) && input.length > 0;
  if (!hasMessages && !hasInput) return null;
  const conversation = [body.system ?? null, hasMessages ? msgs : null];
  if (hasInput) conversation.push(body.instructions ?? null, input, body.previous_response_id ?? null, body.conversation ?? null);
  return createHash("sha256").update(JSON.stringify(conversation)).digest("hex");
}

/** The text blocks of a request's first message: after a compaction, the summary. */
export function firstMessageText(body) {
  const content = Array.isArray(body?.messages) ? body.messages[0]?.content : null;
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.filter((b) => b?.type === "text" && typeof b.text === "string").map((b) => b.text).join("\n");
}

/** Pull completion text + token usage out of a non-streaming response body.
 *  Handles BOTH the Anthropic Messages shape (`content[]`, `usage.input_tokens`,
 *  `stop_reason`) AND the OpenAI Chat Completions shape (`choices[].message`,
 *  `usage.prompt_tokens`, `choices[].finish_reason`). The client-side Lemonade
 *  server speaks OpenAI; a frontier Anthropic gateway speaks Anthropic — the
 *  proxy forwards either verbatim, so telemetry parsing must read both.
 *  `toolUseIds` are the ids of the tool calls the response asks for. */
export function extractResponseJson(body) {
  // OpenAI Responses shape: `output` items, `usage.input_tokens`.
  if (body?.object === "response" && Array.isArray(body.output)) return responsesOutput(body);
  // OpenAI chat/completions shape.
  if (Array.isArray(body?.choices)) {
    const choice = body.choices[0] || {};
    const msg = choice.message || choice.delta || {};
    let text = typeof msg.content === "string" ? msg.content : contentToText(msg.content);
    // Lemonade/Qwen may return only reasoning_content when the answer is empty.
    if (!text && typeof msg.reasoning_content === "string") text = msg.reasoning_content;
    if (!text && typeof choice.text === "string") text = choice.text; // legacy completions
    return {
      completionText: text || "",
      promptTokens: numOrNull(body?.usage?.prompt_tokens),
      cacheReadTokens: numOrNull(body?.usage?.prompt_tokens_details?.cached_tokens),
      cacheCreationTokens: null,
      completionTokens: numOrNull(body?.usage?.completion_tokens),
      stopReason: typeof choice.finish_reason === "string" ? choice.finish_reason : null,
      toolUseIds: idsOf(Array.isArray(msg.tool_calls) ? msg.tool_calls : []),
    };
  }
  // Anthropic Messages shape.
  return {
    completionText: contentToText(body?.content),
    ...anthropicInput(inputParts(body?.usage)),
    completionTokens: numOrNull(body?.usage?.output_tokens),
    stopReason: typeof body?.stop_reason === "string" ? body.stop_reason : null,
    toolUseIds: idsOf(Array.isArray(body?.content) ? body.content.filter((b) => b?.type === "tool_use") : []),
  };
}

/** Accumulate completion text + token usage from a raw Anthropic SSE stream.
 *  Robust to partial/garbled lines: anything that doesn't parse is skipped. */
export function parseAnthropicSSE(raw) {
  const out = {
    completionText: "",
    promptTokens: null,
    cacheReadTokens: null,
    cacheCreationTokens: null,
    completionTokens: null,
    stopReason: null,
    toolUseIds: [],
  };
  // An Anthropic stream's input, as message_start gives it and message_delta
  // may give it again.
  let input = null;
  const addId = (id) => {
    if (typeof id === "string" && id && !out.toolUseIds.includes(id)) out.toolUseIds.push(id);
  };
  const texts = [];
  for (const line of String(raw).split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("data:")) continue;
    const payload = trimmed.slice(5).trim();
    if (!payload || payload === "[DONE]") continue;
    let evt;
    try {
      evt = JSON.parse(payload);
    } catch {
      continue;
    }
    // OpenAI stream chunk: { choices:[{ delta:{content}, finish_reason }], usage }
    if (Array.isArray(evt.choices)) {
      const ch = evt.choices[0] || {};
      const d = ch.delta || {};
      if (typeof d.content === "string") texts.push(d.content);
      else if (typeof d.reasoning_content === "string") texts.push(d.reasoning_content);
      // A tool call's id comes with its first delta only.
      for (const tc of Array.isArray(d.tool_calls) ? d.tool_calls : []) addId(tc?.id);
      if (ch.finish_reason) out.stopReason = ch.finish_reason;
      if (evt.usage) {
        out.promptTokens = numOrNull(evt.usage.prompt_tokens) ?? out.promptTokens;
        out.cacheReadTokens = numOrNull(evt.usage.prompt_tokens_details?.cached_tokens) ?? out.cacheReadTokens;
        out.completionTokens = numOrNull(evt.usage.completion_tokens) ?? out.completionTokens;
      }
      continue;
    }
    // OpenAI Responses stream events: text deltas, each finished call, and the
    // whole response with its usage at the end.
    if (typeof evt.type === "string" && evt.type.startsWith("response.")) {
      if (evt.type === "response.output_text.delta" && typeof evt.delta === "string") texts.push(evt.delta);
      if (evt.type === "response.output_item.done" && String(evt.item?.type ?? "").endsWith("_call")) addId(evt.item.call_id ?? evt.item.id);
      if ((evt.type === "response.completed" || evt.type === "response.incomplete") && evt.response) {
        const done = responsesOutput(evt.response);
        out.promptTokens = done.promptTokens ?? out.promptTokens;
        out.cacheReadTokens = done.cacheReadTokens ?? out.cacheReadTokens;
        out.completionTokens = done.completionTokens ?? out.completionTokens;
        out.stopReason = done.stopReason;
        for (const id of done.toolUseIds) addId(id);
      }
      continue;
    }
    // Anthropic stream events.
    switch (evt.type) {
      case "message_start": {
        const u = evt.message?.usage;
        if (u) {
          input = inputParts(u, input);
          out.completionTokens = numOrNull(u.output_tokens) ?? out.completionTokens;
        }
        break;
      }
      case "content_block_start": {
        if (evt.content_block?.type === "tool_use") addId(evt.content_block.id);
        break;
      }
      case "content_block_delta": {
        const t = evt.delta?.text;
        if (typeof t === "string") texts.push(t);
        break;
      }
      case "message_delta": {
        if (evt.usage) {
          input = inputParts(evt.usage, input);
          out.completionTokens = numOrNull(evt.usage.output_tokens) ?? out.completionTokens;
        }
        if (evt.delta?.stop_reason) out.stopReason = evt.delta.stop_reason;
        break;
      }
      default:
        break;
    }
  }
  if (input) Object.assign(out, anthropicInput(input));
  out.completionText = texts.join("");
  return out;
}

function numOrNull(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

/** An Anthropic usage block's input counts, over those already seen. */
function inputParts(u, seen = null) {
  return {
    input: numOrNull(u?.input_tokens) ?? seen?.input ?? null,
    read: numOrNull(u?.cache_read_input_tokens) ?? seen?.read ?? null,
    creation: numOrNull(u?.cache_creation_input_tokens) ?? seen?.creation ?? null,
  };
}

/** Anthropic's `input_tokens` leaves out what was read from or written to the
 *  prompt cache; `promptTokens` is the whole input, as OpenTelemetry's
 *  gen_ai.usage.input_tokens counts it, with the cached parts beside it. */
function anthropicInput({ input, read, creation }) {
  const parts = [input, read, creation].filter((n) => n != null);
  return {
    promptTokens: parts.length ? parts.reduce((a, b) => a + b, 0) : null,
    cacheReadTokens: read,
    cacheCreationTokens: creation,
  };
}

/** A Responses API response object: its output text, usage, status, and the
 *  ids of the calls it asks for. */
function responsesOutput(r) {
  const output = Array.isArray(r?.output) ? r.output : [];
  const text = output
    .filter((i) => i?.type === "message")
    .flatMap((i) => (Array.isArray(i.content) ? i.content : []))
    .map((p) => (typeof p?.text === "string" ? p.text : ""))
    .join("");
  return {
    completionText: text,
    promptTokens: numOrNull(r?.usage?.input_tokens),
    cacheReadTokens: numOrNull(r?.usage?.input_tokens_details?.cached_tokens),
    cacheCreationTokens: null,
    completionTokens: numOrNull(r?.usage?.output_tokens),
    stopReason: typeof r?.status === "string" ? r.status : null,
    toolUseIds: idsOf(output.filter((i) => String(i?.type ?? "").endsWith("_call")).map((i) => ({ id: i.call_id ?? i.id }))),
  };
}

function idsOf(calls) {
  return [...new Set(calls.map((c) => c?.id).filter((id) => typeof id === "string" && id))];
}
