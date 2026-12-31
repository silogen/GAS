#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code's stream-json (claude -p --output-format stream-json --verbose),
// one turn of the Halo demo, as a person reads it: what the model says, each
// tool call, its result, and each refusal, with the seconds since the turn
// started. demo-turn pipes into it.
//
//   node demo_turn_render.mjs [--label NAME] [--summary FILE] [--lines N] [--compact] < turn.jsonl
//
// --compact is for an audience: each call on one line, a result only when it
// says something (a refusal, a test summary, an install, an export or a push,
// a failed command), and the model's words cut to their first line.
//
// --summary writes the turn as JSON for halo-demo.sh: the session, the result,
// each call with whether it was refused, and the final text, with the times
// the harness saw: the turn's start and end (epoch seconds, from when this
// renderer started reading Claude Code's stream) and each call's ask and
// answer (seconds since then), for halo-demo.sh's latency split. A refusal is a
// tool result that starts with GAS's "[blocked]" or "[GAS blocked", or one the
// harness marks as an error.

import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const at = args.indexOf(name);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : dflt;
};
const label = opt("--label", "turn");
const summaryPath = opt("--summary", null);
const maxLines = Number(opt("--lines", process.env.DEMO_TURN_LINES || 6)) || 6;
const compact = args.includes("--compact");

const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code) => (s) => (tty ? `\x1b[${code}m${s}\x1b[0m` : s);
const dim = paint("2");
const bold = paint("1");
const red = paint("31");
const green = paint("32");
const cyan = paint("36");

const started = Date.now();
const stamp = () => dim(`[${((Date.now() - started) / 1000).toFixed(1).padStart(5)}s]`);
const say = (line) => process.stdout.write(`${stamp()} ${line}\n`);
const indent = (text) => text.split("\n").map((l) => `         ${l}`).join("\n");

// mcp__axis__github__issue_read -> github.issue_read; mcp__axis__run -> run
function shortName(name) {
  const m = /^mcp__axis__(.+)$/.exec(String(name || ""));
  if (!m) return String(name || "?");
  const rest = m[1];
  const at = rest.indexOf("__");
  return at > 0 ? `${rest.slice(0, at)}.${rest.slice(at + 2)}` : rest;
}

const clip = (s, n = 160) => {
  const t = String(s ?? "").replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
};

function describeInput(tool, input = {}) {
  const as = input.authority !== undefined && input.authority !== null ? dim(` (authority ${input.authority})`) : "";
  switch (tool) {
    case "run":
      return `${clip(input.command, 200)}${as}`;
    case "read":
      return `${input.file_path ?? input.path ?? ""}${input.offset ? ` from line ${input.offset}` : ""}${as}`;
    case "write":
      return `${input.file_path ?? ""} (${String(input.content ?? "").split("\n").length} lines)${as}`;
    case "edit":
      return `${input.file_path ?? ""}: ${clip(input.old_string, 50)} -> ${clip(input.new_string, 50)}${as}`;
    case "glob":
    case "grep":
      return `${input.pattern ?? ""}${input.path ? ` in ${input.path}` : ""}${as}`;
    case "install_packages":
      return input.lockfile
        ? `lockfile ${input.lockfile}${input.environment ? ` into ${input.environment}` : ""}${as}`
        : `${(input.packages || []).join(", ")}${input.environment ? ` into ${input.environment}` : ""}${as}`;
    default:
      return clip(JSON.stringify(input), 200);
  }
}

function describeTodos(todos) {
  if (!Array.isArray(todos) || !todos.length) return "(empty)";
  const done = todos.filter((t) => t?.status === "completed").length;
  const now = todos.find((t) => t?.status === "in_progress") ?? todos.find((t) => t?.status !== "completed");
  const what = now ? clip(now.activeForm || now.content, 100) : "all done";
  return `${what} (${done} of ${todos.length} done)`;
}

function resultText(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content.map((c) => (c?.type === "text" ? c.text : c?.type ? `[${c.type}]` : "")).join("\n");
  }
  return content == null ? "" : JSON.stringify(content);
}

// The one line of a result worth showing an audience, or null.
function resultLine(call, text) {
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
  const tool = call?.tool ?? "";
  if (tool === "install_packages") return clip(lines[0], 140);
  if (tool !== "run") return null;
  const tests = lines.filter((l) => /^(Ran \d+ tests?|OK\b|FAILED\b)/.test(l));
  if (tests.length) return clip(tests.join(", "), 140);
  if (/\b(export|git\s+push)\b/.test(call.input?.command ?? "")) return clip(lines[0], 140);
  const exit = /\[exit (\d+)\]/.exec(text);
  if (exit && exit[1] !== "0") return clip(`exit ${exit[1]}: ${lines.filter((l) => !/^\[/.test(l)).pop() ?? ""}`, 140);
  return null;
}

const isRefusal = (text, isError) => /^\s*\[(blocked|GAS blocked)/.test(text) || /\n\[blocked\]/.test(text) || Boolean(isError);

const calls = new Map();
const order = [];
let session = null;
let final = null;

function onEvent(ev) {
  if (ev.type === "system" && ev.subtype === "init") {
    session = ev.session_id ?? session;
    const servers = (ev.mcp_servers || []).map((s) => `${s.name}:${s.status}`).join(", ");
    const tools = (ev.tools || []).filter((t) => String(t).startsWith("mcp__")).map(shortName);
    if (compact) {
      say(dim(`${label}: Claude Code (${ev.model ?? "?"}) is working, through GAS`));
      return;
    }
    say(dim(`${label}: Claude Code, model ${ev.model ?? "?"}, conversation ${session}, MCP ${servers || "none"}`));
    say(dim(`the tools GAS offers it: ${tools.join(", ") || "none"}`));
    return;
  }
  if (ev.type === "assistant") {
    for (const part of ev.message?.content || []) {
      if (part.type === "text" && part.text?.trim()) {
        if (compact) say(`${cyan("Claude")} ${clip(part.text.trim().split("\n").find((l) => l.trim()), 140)}`);
        else say(`${cyan("Claude")} ${indent(part.text.trim()).trimStart()}`);
      } else if (part.type === "tool_use") {
        const tool = shortName(part.name);
        const call = { id: part.id, tool, input: part.input ?? {}, refused: false, text: null, at_s: (Date.now() - started) / 1000 };
        calls.set(part.id, call);
        order.push(call);
        // The model's own to-do list: one line, and its result unshown.
        if (tool === "TodoWrite") {
          call.quiet = true;
          say(dim(`plan  ${describeTodos(part.input?.todos)}`));
        } else if (compact) {
          say(`${bold("→")} ${bold(tool)}  ${clip(describeInput(tool, part.input), 110)}`);
        } else {
          say(`${bold("→")} ${bold(tool)}  ${describeInput(tool, part.input)}`);
        }
      }
    }
    return;
  }
  if (ev.type === "user") {
    for (const part of ev.message?.content || []) {
      if (part.type !== "tool_result") continue;
      const call = calls.get(part.tool_use_id);
      const text = resultText(part.content).trimEnd();
      const refused = isRefusal(text, part.is_error);
      const kept = text.length > 4000 ? `${text.slice(0, 1500)}\n…\n${text.slice(-2500)}` : text;
      if (call) Object.assign(call, { refused, text: kept, done_s: (Date.now() - started) / 1000 });
      if (call?.quiet && !refused) continue;
      if (compact) {
        const first = text.split("\n").map((l) => l.trim()).find(Boolean) ?? "";
        if (refused) say(`  ${red("✗ refused by GAS")}  ${clip(first.replace(/^\[(GAS )?blocked\]?\s*/, ""), 140)}`);
        else {
          const line = resultLine(call, text);
          if (line) say(`  ${green("←")} ${line}`);
        }
        continue;
      }
      // The head says what ran, the tail how it ended ([exit N], a test summary).
      const lines = text.split("\n");
      const tail = Math.max(1, maxLines - 3);
      const shown =
        lines.length > maxLines
          ? [...lines.slice(0, 2), dim(`… ${lines.length - 2 - tail} line(s) …`), ...lines.slice(-tail)]
          : lines;
      if (refused) say(`${red("✗ refused")}  ${indent(shown.join("\n")).trimStart()}`);
      else say(`${green("←")} ${indent(shown.join("\n") || dim("(no output)")).trimStart()}`);
    }
    return;
  }
  if (ev.type === "result") {
    final = ev;
    const refusals = order.filter((c) => c.refused).length;
    const secs = ((ev.duration_ms ?? Date.now() - started) / 1000).toFixed(1);
    const how = ev.subtype === "success" ? "" : `; ended ${red(ev.subtype ?? "?")}`;
    const tools = order.filter((c) => !c.quiet).length;
    say(bold(`${label} done in ${secs}s: ${tools} tool call(s), ${refusals} refused${how}`));
    if (ev.permission_denials?.length) say(red(`harness permission denials: ${ev.permission_denials.map((d) => d.tool_name).join(", ")}`));
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let ev;
  try {
    ev = JSON.parse(line);
  } catch {
    say(dim(clip(line, 300)));
    continue;
  }
  try {
    onEvent(ev);
  } catch (e) {
    say(red(`(could not render an event: ${e.message})`));
  }
}

if (!final) say(red(`${label} ended without a result line: see the raw stream and its .err`));
if (summaryPath) {
  writeFileSync(
    summaryPath,
    `${JSON.stringify(
      {
        label,
        session,
        started_at: started / 1000,
        ended_at: Date.now() / 1000,
        result: final
          ? {
              subtype: final.subtype, is_error: final.is_error ?? null, num_turns: final.num_turns ?? null,
              duration_ms: final.duration_ms ?? null, duration_api_ms: final.duration_api_ms ?? null,
            }
          : null,
        calls: order.map((c) => ({
          id: c.id, tool: c.tool, input: c.input, refused: c.refused, text: c.text,
          at_s: Number(c.at_s.toFixed(3)), done_s: c.done_s == null ? null : Number(c.done_s.toFixed(3)),
        })),
        refusals: order.filter((c) => c.refused).length,
        final_text: final?.result ?? null,
      },
      null,
      2,
    )}\n`,
  );
}
