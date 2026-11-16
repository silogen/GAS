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

// ---- namespaces, for an upstream that takes none (GAS_RESPONSES_NAMESPACES=expand) ----
//
// Codex sends each MCP server's tools as one `type: "namespace"` tool and
// expects its calls back with their `namespace`; llama.cpp's server (Lemonade)
// drops such a tool without a word. Expanded, the upstream sees plain
// functions named as Codex joins them (mcp__axis + run is mcp__axis__run), and
// a call to one of those names comes back in its namespace. Only the names a
// request's expansion made are mapped back; a name that would collide with
// another tool stays in its namespace.

const CALL_TYPES = new Set(["function_call", "custom_tool_call"]);
const joined = (namespace, name) => `${String(namespace).replace(/_+$/, "")}__${String(name ?? "").replace(/^_+/, "")}`;

/** Expand, in place, the namespaces in a request bound upstream. Returns the
 *  map from each flat name it made to its { namespace, name }. */
export function expandNamespaces(body) {
  const aliases = new Map();
  if (!body || typeof body !== "object" || !Array.isArray(body.tools)) return aliases;
  const taken = new Set(body.tools.filter((t) => t?.type !== "namespace").map((t) => String(t?.name ?? "")));
  const tools = [];
  for (const t of body.tools) {
    if (t?.type !== "namespace" || !Array.isArray(t.tools)) {
      tools.push(t);
      continue;
    }
    const kept = [];
    for (const inner of t.tools) {
      const flat = joined(t.name, inner?.name);
      if (taken.has(flat) || aliases.has(flat) || typeof inner?.name !== "string") {
        kept.push(inner);
        continue;
      }
      aliases.set(flat, { namespace: String(t.name), name: inner.name });
      tools.push({ ...inner, name: flat });
    }
    if (kept.length) tools.push({ ...t, tools: kept });
  }
  body.tools = tools;
  const flatten = (item) => {
    if (!item || typeof item !== "object" || item.namespace == null) return item;
    const flat = joined(item.namespace, item.name);
    if (!aliases.has(flat)) return item;
    const { namespace: _, ...rest } = item;
    return { ...rest, name: flat };
  };
  if (Array.isArray(body.input)) body.input = body.input.map((i) => (CALL_TYPES.has(i?.type) ? flatten(i) : i));
  if (body.tool_choice && typeof body.tool_choice === "object") body.tool_choice = flatten(body.tool_choice);
  return aliases;
}

/** A call item the upstream answered with, back in its namespace when its
 *  name is one the expansion made. */
function restoreItem(item, aliases) {
  if (!item || typeof item !== "object" || !CALL_TYPES.has(item.type) || item.namespace != null) return item;
  const a = aliases.get(String(item.name ?? ""));
  return a ? { ...item, name: a.name, namespace: a.namespace } : item;
}

/** A Responses body or stream event with its calls back in their namespaces. */
export function restoreNamespaces(value, aliases) {
  if (!aliases?.size || !value || typeof value !== "object") return value;
  const out = { ...value };
  if (out.item) out.item = restoreItem(out.item, aliases);
  if (Array.isArray(out.output)) out.output = out.output.map((i) => restoreItem(i, aliases));
  if (out.response && Array.isArray(out.response.output)) out.response = { ...out.response, output: out.response.output.map((i) => restoreItem(i, aliases)) };
  return out;
}

/** An SSE stream rewriter: feed it the upstream's text as it comes; it hands
 *  back whole events, each data line's calls back in their namespaces. */
export function namespaceRestorer(aliases) {
  let pending = "";
  const rewrite = (block) =>
    block
      .split("\n")
      .map((line) => {
        if (!line.startsWith("data:")) return line;
        const payload = line.slice(5).trim();
        if (!payload || payload === "[DONE]") return line;
        try {
          return `data: ${JSON.stringify(restoreNamespaces(JSON.parse(payload), aliases))}`;
        } catch {
          return line;
        }
      })
      .join("\n");
  return {
    push(text) {
      pending += String(text).replace(/\r\n/g, "\n");
      const cut = pending.lastIndexOf("\n\n");
      if (cut < 0) return "";
      const whole = pending.slice(0, cut + 2);
      pending = pending.slice(cut + 2);
      return whole
        .split("\n\n")
        .map((b) => (b ? rewrite(b) : b))
        .join("\n\n");
    },
    end() {
      const rest = pending;
      pending = "";
      return rest ? rewrite(rest) : "";
    },
  };
}
