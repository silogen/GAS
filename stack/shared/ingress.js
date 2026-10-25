// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Content that reaches the model mid-turn: tool results. GAS governs effects,
// and a tool's answer is not one of them, so the only power an answer gets over
// authority is to narrow it. Two things decide what a result does:
//
//   source class  where the bytes came from. The workspace tools return the
//                 user's side: by default the gateway's own (run: the user's
//                 repo and command output; session_info: the gateway's session
//                 record) and the harness's bookkeeping (TodoWrite,
//                 AskUserQuestion, ExitPlanMode: the harness's or the user's
//                 own words). Anything else (another MCP server, a Q&A
//                 service, a web fetch) is outside content: it taints the
//                 session whatever a detector says about it.
//   consult       DefenseClaw on the text. block or HIGH/CRITICAL withholds the
//                 bytes from the model and taints the session; confirm, no
//                 answer from a fail-closed consult, or text past the scan
//                 limit taints it. A verdict that rests only on command and
//                 path rules counts for nothing (contentConsult).
//
// A tainted session keeps each turn at ExecuteLocal or narrower with no egress;
// a turn that wants more is held for the approver (gateway/unified_server.js).

import { createHash } from "node:crypto";

export const SOURCE_CLASS = Object.freeze({ workspace: "workspace", outside: "outside" });

export const DEFAULT_WORKSPACE_TOOLS = Object.freeze([
  "mcp__axis__run",
  "mcp__axis__session_info",
  "TodoWrite",
  "AskUserQuestion",
  "ExitPlanMode",
]);

/** Consult classes that keep a result from the model. */
export const WITHHOLD_CLASSES = new Set(["malicious", "HIGH", "CRITICAL"]);

// DefenseClaw's command and path rules judge what an agent might run: a build
// script's rm -rf, a sandbox policy that lists ~/.kube/config. Text that only
// mentions such things is ordinary repo content; running them is judged per
// command, when the agent tries.
const ACTION_RULE_PREFIXES = Object.freeze(["CMD-", "PATH-"]);
const FINDING_CLASSES = new Set([...WITHHOLD_CLASSES, "confirm"]);

export const isActionRule = (id) => ACTION_RULE_PREFIXES.some((p) => String(id).startsWith(p));

/** A consult summary as it applies to content: action rules move to
 *  ignored_rule_ids, and a verdict that rested only on them is clean. */
export function contentConsult(consult) {
  if (!consult?.rule_ids?.length) return consult;
  const ignored = consult.rule_ids.filter(isActionRule);
  if (!ignored.length) return consult;
  const rule_ids = consult.rule_ids.filter((id) => !isActionRule(id));
  const cls = !rule_ids.length && FINDING_CLASSES.has(consult.class) ? "clean" : consult.class;
  return { ...consult, class: cls, rule_ids, ignored_rule_ids: ignored };
}

export const INGRESS_MODES = Object.freeze(["off", "on"]);

const DEFAULT_SCAN_CHARS = 262144;

/**
 * GAS_INGRESS (off|on; on by default in production), GAS_WORKSPACE_TOOLS (comma
 * list of tool names whose results are the user's side; it replaces the
 * default), GAS_INGRESS_SCAN_CHARS (how much of one result the consult reads;
 * the rest taints).
 */
export function ingressConfig(env = {}, { production = false } = {}) {
  const mode = String(env.GAS_INGRESS ?? "").trim() || (production ? "on" : "off");
  if (!INGRESS_MODES.includes(mode)) throw new Error(`GAS_INGRESS must be off|on, got ${mode}`);
  const listed = String(env.GAS_WORKSPACE_TOOLS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const scanChars = Number(env.GAS_INGRESS_SCAN_CHARS || DEFAULT_SCAN_CHARS);
  return {
    enabled: mode === "on",
    workspaceTools: new Set(listed.length ? listed : DEFAULT_WORKSPACE_TOOLS),
    scanChars: Number.isInteger(scanChars) && scanChars > 0 ? scanChars : DEFAULT_SCAN_CHARS,
  };
}

export function ingressDigest(text) {
  return `sha256:${createHash("sha256").update(String(text ?? ""), "utf8").digest("hex")}`;
}

function contentText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((b) => (typeof b === "string" ? b : b && typeof b.text === "string" ? b.text : ""))
    .filter(Boolean)
    .join("\n");
}

/**
 * Every tool result in a request, with the tool that produced it. Anthropic
 * Messages: user `tool_result` blocks answering an assistant `tool_use`.
 * OpenAI chat: `role: "tool"` messages answering an assistant `tool_calls`
 * entry. `ref` locates the result in `body.messages` for withholdResults.
 * Only text is read; an image block is not screened.
 *
 * @returns {Array<{ ref: { message: number, block: number|null }, tool_use_id: string|null,
 *                   tool: string|null, text: string, digest: string }>}
 */
export function toolResults(body) {
  const msgs = Array.isArray(body?.messages) ? body.messages : [];
  const names = new Map();
  for (const m of msgs) {
    if (m?.role !== "assistant") continue;
    if (Array.isArray(m.content)) {
      for (const b of m.content) if (b?.type === "tool_use" && b.id) names.set(b.id, b.name ?? null);
    }
    if (Array.isArray(m.tool_calls)) {
      for (const c of m.tool_calls) if (c?.id) names.set(c.id, c.function?.name ?? null);
    }
  }
  const out = [];
  const add = (ref, id, content) => {
    const text = contentText(content);
    out.push({ ref, tool_use_id: id ?? null, tool: names.get(id) ?? null, text, digest: ingressDigest(text) });
  };
  msgs.forEach((m, mi) => {
    if (m?.role === "user" && Array.isArray(m.content)) {
      m.content.forEach((b, bi) => {
        if (b?.type === "tool_result") add({ message: mi, block: bi }, b.tool_use_id, b.content);
      });
    } else if (m?.role === "tool") {
      add({ message: mi, block: null }, m.tool_call_id, m.content);
    }
  });
  return out;
}

export function sourceClass(tool, workspaceTools) {
  return tool && workspaceTools.has(tool) ? SOURCE_CLASS.workspace : SOURCE_CLASS.outside;
}

/** Why a result taints the session, in a fixed order. Empty when it does not. */
export function taintReasons({ source_class, consultClass = null, truncated = false }) {
  const reasons = [];
  if (source_class === SOURCE_CLASS.outside) reasons.push("outside_source");
  if (WITHHOLD_CLASSES.has(consultClass)) reasons.push("consult_veto");
  else if (consultClass === "confirm") reasons.push("consult_confirm");
  else if (consultClass === "unreachable") reasons.push("consult_unreachable");
  if (truncated) reasons.push("unscanned");
  return reasons;
}

/** Unicode tag characters spell ASCII nobody sees. Returns what they spell. */
export function smuggledText(text) {
  let out = "";
  for (const ch of String(text ?? "")) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCodePoint(cp - 0xe0000);
  }
  return out;
}

// DefenseClaw stops a rule scan on its inspect route after 200 ms and answers
// 504 (internal/gateway/inspect.go; a build setting, not configuration). 64K
// pieces of HTML or lock files ran past it on Halo; 16K pieces leave room.
// The overlap is longer than any AMD prompt rule's match, so a match that
// straddles a cut is whole in one piece.
export const PIECE_CHARS = 16384;
export const PIECE_OVERLAP = 1024;

/** The text the consult reads: pieces of at most `size` characters that
 *  overlap by `overlap`, up to `limit` characters in all. */
export function scanChunks(text, { size = PIECE_CHARS, overlap = PIECE_OVERLAP, limit = DEFAULT_SCAN_CHARS } = {}) {
  const scanned = String(text ?? "").slice(0, limit);
  const chunks = [];
  for (let at = 0; at < scanned.length; at += size - overlap) {
    chunks.push(scanned.slice(at, at + size));
    if (at + size >= scanned.length) break;
  }
  return { chunks, truncated: String(text ?? "").length > limit };
}

export function withheldNotice({ digest, rule_ids = [] }) {
  const rules = rule_ids.length ? rule_ids.join(", ") : "the content policy";
  return `[withheld by GAS: this tool result matched ${rules} (${digest}). Its content was not passed to the model.]`;
}

/** Replace, in place, every result `noticeFor` returns a notice for. Returns how many. */
export function withholdResults(body, results, noticeFor) {
  let replaced = 0;
  for (const r of results) {
    const notice = noticeFor(r);
    if (!notice) continue;
    const m = body.messages[r.ref.message];
    if (r.ref.block === null) m.content = notice;
    else m.content[r.ref.block] = { ...m.content[r.ref.block], content: notice };
    replaced += 1;
  }
  return replaced;
}

const WITHIN_TAINT_CAP = new Set(["ReadOnly", "ExecuteLocal"]);

/** True when an envelope and egress are more than a tainted session may hold. */
export function exceedsTaintCap({ envelope = null, egress = [] } = {}) {
  return !WITHIN_TAINT_CAP.has(envelope ?? "ReadOnly") || (Array.isArray(egress) && egress.length > 0);
}
