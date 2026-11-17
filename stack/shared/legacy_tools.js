// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code 2.1.121 keeps a table of old tool names. When the model calls
// one, Claude Code runs the current tool, and it does that after --bare,
// --tools and --disallowedTools have already been applied. Those checks do
// hold for the current name: TaskStop called by name is "not enabled", while
// KillShell called by name reaches TaskStop's own handler ("No task found").
// The proxy renames the call to the current tool before the harness sees the
// response, so the check runs. The arguments are left as the model sent them.
//
//   Task                         -> Agent
//   KillShell                    -> TaskStop
//   AgentOutputTool, BashOutputTool -> TaskOutput
//   Brief                        -> SendUserMessage

export const CLAUDE_CODE_LEGACY_TOOL_NAMES = Object.freeze({
  Task: "Agent",
  KillShell: "TaskStop",
  AgentOutputTool: "TaskOutput",
  BashOutputTool: "TaskOutput",
  Brief: "SendUserMessage",
});

/** Rename legacy tool_use names in a Messages response or one SSE event.
 *  Mutates `node` and appends each legacy name to `renamed`. `input` is not
 *  walked: an argument that mentions a tool name is the model's, not a call. */
export function renameLegacyToolUses(node, renamed = []) {
  if (!node || typeof node !== "object") return renamed;
  if (Array.isArray(node)) {
    for (const item of node) renameLegacyToolUses(item, renamed);
    return renamed;
  }
  const blocks = [];
  if (node.type === "tool_use") blocks.push(node);
  if (node.content_block?.type === "tool_use") blocks.push(node.content_block);
  for (const block of blocks) {
    const current = CLAUDE_CODE_LEGACY_TOOL_NAMES[block.name];
    if (!current) continue;
    renamed.push(block.name);
    block.name = current;
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "input" || key === "content_block") continue;
    if (value && typeof value === "object") renameLegacyToolUses(value, renamed);
  }
  return renamed;
}

function rewriteDataLine(line) {
  if (!line.startsWith("data:")) return line;
  const payload = line.slice(5).trim();
  if (!payload || payload === "[DONE]") return line;
  try {
    const event = JSON.parse(payload);
    if (!renameLegacyToolUses(event).length) return line;
    return `data: ${JSON.stringify(event)}`;
  } catch {
    return line;
  }
}

function rewriteSse(block) {
  return block.split("\n").map(rewriteDataLine).join("\n");
}

/** A whole JSON body. No legacy name, or not JSON: the bytes as they came. */
export function renameLegacyJson(raw) {
  const text = String(raw ?? "");
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return text;
  }
  if (!renameLegacyToolUses(body).length) return text;
  return JSON.stringify(body);
}

/** Stream rewriter ({ push, end }). `sse` rewrites each event as it completes;
 *  a JSON body is renamed once, at the end. A body with no legacy name is
 *  handed on unchanged. */
export function legacyToolRewriter({ sse = false } = {}) {
  let pending = "";
  if (!sse) {
    return {
      push(text) {
        pending += String(text);
        return "";
      },
      end() {
        const raw = pending;
        pending = "";
        return renameLegacyJson(raw);
      },
    };
  }
  return {
    push(text) {
      pending += String(text).replace(/\r\n/g, "\n");
      const cut = pending.lastIndexOf("\n\n");
      if (cut < 0) return "";
      const whole = pending.slice(0, cut + 2);
      pending = pending.slice(cut + 2);
      return whole
        .split("\n\n")
        .map((block) => (block ? rewriteSse(block) : block))
        .join("\n\n");
    },
    end() {
      const rest = pending;
      pending = "";
      return rest ? rewriteSse(rest) : "";
    },
  };
}

/** Run `first`, then `second`, on the text each hands on. Either may be null. */
export function chainRewriters(first, second) {
  if (!first) return second;
  if (!second) return first;
  return {
    push(text) {
      return second.push(first.push(text));
    },
    end() {
      return second.push(first.end()) + second.end();
    },
  };
}
