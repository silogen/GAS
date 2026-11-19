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
//
// Only that release has this table. Another harness, or another release of
// Claude Code, may have a tool by one of these names, so the proxy renames
// only for the harness and release the operator runs: GAS_HARNESS (claude-code
// unless set) at GAS_HARNESS_RELEASE (unless set, the release
// harness/releases.json pins for it). What the harness says about itself
// picks nothing.

import { loadReleases, releasesPath } from "./harness_release.js";
import { DEFAULT_HARNESS } from "./work_conversation.js";

export const CLAUDE_CODE_LEGACY_TOOL_NAMES = Object.freeze({
  Task: "Agent",
  KillShell: "TaskStop",
  AgentOutputTool: "TaskOutput",
  BashOutputTool: "TaskOutput",
  Brief: "SendUserMessage",
});

/** Each harness and release that runs a legacy tool name, as harness@release. */
export const LEGACY_TOOL_NAMES = Object.freeze({ "claude-code@2.1.121": CLAUDE_CODE_LEGACY_TOOL_NAMES });

/** The release harness/releases.json (GAS_HARNESS_QUALIFICATION_FILE) pins for
 *  `harness`, or "" when it cannot be read or pins none. */
export function pinnedRelease(env = {}, harness = DEFAULT_HARNESS) {
  const releases = loadReleases(releasesPath(env));
  return (releases.ok && releases.harnesses.get(harness)?.pinned) || "";
}

/** The legacy names to rename for the harness and release `env` names, or null
 *  when that release runs no legacy name. */
export function legacyToolNamesFor(env = {}) {
  const harness = String(env.GAS_HARNESS ?? "").trim() || DEFAULT_HARNESS;
  const release = String(env.GAS_HARNESS_RELEASE ?? "").trim() || pinnedRelease(env, harness);
  return Object.hasOwn(LEGACY_TOOL_NAMES, `${harness}@${release}`) ? LEGACY_TOOL_NAMES[`${harness}@${release}`] : null;
}

/** Rename legacy tool_use names in a Messages response or one SSE event.
 *  Mutates `node` and appends each legacy name to `renamed`. `input` is not
 *  walked: an argument that mentions a tool name is the model's, not a call. */
export function renameLegacyToolUses(node, renamed = [], names = CLAUDE_CODE_LEGACY_TOOL_NAMES) {
  if (!node || typeof node !== "object") return renamed;
  if (Array.isArray(node)) {
    for (const item of node) renameLegacyToolUses(item, renamed, names);
    return renamed;
  }
  const blocks = [];
  if (node.type === "tool_use") blocks.push(node);
  if (node.content_block?.type === "tool_use") blocks.push(node.content_block);
  for (const block of blocks) {
    const current = Object.hasOwn(names, block.name) ? names[block.name] : null;
    if (!current) continue;
    renamed.push(block.name);
    block.name = current;
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "input" || key === "content_block") continue;
    if (value && typeof value === "object") renameLegacyToolUses(value, renamed, names);
  }
  return renamed;
}

function rewriteDataLine(line, names) {
  if (!line.startsWith("data:")) return line;
  const payload = line.slice(5).trim();
  if (!payload || payload === "[DONE]") return line;
  try {
    const event = JSON.parse(payload);
    if (!renameLegacyToolUses(event, [], names).length) return line;
    return `data: ${JSON.stringify(event)}`;
  } catch {
    return line;
  }
}

function rewriteSse(block, names) {
  return block
    .split("\n")
    .map((line) => rewriteDataLine(line, names))
    .join("\n");
}

/** A whole JSON body. No legacy name, or not JSON: the bytes as they came. */
export function renameLegacyJson(raw, names = CLAUDE_CODE_LEGACY_TOOL_NAMES) {
  const text = String(raw ?? "");
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return text;
  }
  if (!renameLegacyToolUses(body, [], names).length) return text;
  return JSON.stringify(body);
}

/** Stream rewriter ({ push, end }). `sse` rewrites each event as it completes;
 *  a JSON body is renamed once, at the end. A body with no legacy name is
 *  handed on unchanged. No `names` (a release with no legacy name): null, so
 *  the body is not buffered or parsed at all. */
export function legacyToolRewriter({ sse = false, names = CLAUDE_CODE_LEGACY_TOOL_NAMES } = {}) {
  if (!names) return null;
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
        return renameLegacyJson(raw, names);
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
        .map((block) => (block ? rewriteSse(block, names) : block))
        .join("\n\n");
    },
    end() {
      const rest = pending;
      pending = "";
      return rest ? rewriteSse(rest, names) : "";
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
