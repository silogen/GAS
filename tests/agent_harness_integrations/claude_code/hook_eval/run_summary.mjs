#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Summarises one launch_modes.sh run as a single JSON line: which hooks ran,
// whether the planted MCP server started or CLAUDE.md reached the model,
// whether the built-in Bash call was refused, whether the gateway hook's
// tool_use_ids join the canonical axis.toolcall records, where the launcher's
// own project memory reached the model, how each other tool call ended, and
// what the permission prompt tool was asked.
//
//   node run_summary.mjs --mode NAME --dir RUNDIR --exit CODE

import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { SqliteAuditReader } from "../../../../stack/shared/audit_reader.js";

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, "")] = process.argv[i + 1];
const dir = args.dir;

const lines = (f) => (existsSync(join(dir, f)) ? readFileSync(join(dir, f), "utf8").split("\n").filter((l) => l.trim()) : []);
const jsonl = (f) =>
  lines(f)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);

const ours = jsonl("our_hook.jsonl");
const stream = jsonl("claude.out");
const init = stream.find((e) => e.type === "system" && e.subtype === "init") ?? {};
const result = stream.find((e) => e.type === "result") ?? {};
const requests = jsonl("requests.jsonl");
const agentTurn = requests.find((r) => (r.offered ?? []).includes("mcp__axis__run"));
const firstWithTools = requests.find((r) => (r.offered ?? []).length > 0);

let toolcalls = [];
if (existsSync(join(dir, "audit.db"))) {
  const reader = new SqliteAuditReader({ dbPath: join(dir, "audit.db") });
  toolcalls = await reader.query({ event: "axis.toolcall" });
  reader.close?.();
}
const canonicalIds = new Set(toolcalls.map((e) => e.harness?.tool_use_id).filter(Boolean));
const hookIds = ours.map((p) => p.tool_use_id).filter(Boolean);

// How each call to a tool other than the gateway's ended: ok, or refused.
const callNames = new Map();
const calls = {};
for (const ev of stream) {
  for (const b of ev?.message?.content ?? []) {
    if (b?.type === "tool_use") callNames.set(b.id, b.name);
    const name = b?.type === "tool_result" ? callNames.get(b.tool_use_id) : null;
    if (name && !name.startsWith("mcp__")) calls[name] = b.is_error ? "refused" : "ok";
  }
}

// The system prompt and first message with this run's work directory taken
// out, so runs in different directories compare equal when the prompt is.
const workDir = existsSync(join(dir, "work")) ? realpathSync(join(dir, "work")) : null;
const promptSha = (value) => {
  if (value === undefined || value === null) return null;
  let text = JSON.stringify(value);
  if (workDir) text = text.split(workDir).join("<work>");
  return createHash("sha256").update(text).digest("hex").slice(0, 16);
};

console.log(
  JSON.stringify({
    mode: args.mode,
    exit: Number(args.exit),
    result: result.subtype ?? null,
    our_hook: ours.length,
    user_hook: lines("user_hook.jsonl").length,
    project_hook: lines("project_hook.jsonl").length,
    local_hook: lines("local_hook.jsonl").length,
    rogue_mcp_started: existsSync(join(dir, "rogue_mcp.log")),
    mcp_servers: (init.mcp_servers ?? []).map((s) => `${s.name}:${s.status}`),
    claude_md_reached_model: requests.some((r) => r.canary === true),
    memory_in_system: requests.some((r) => r.located?.memory?.system === true),
    memory_in_messages: requests.some((r) => r.located?.memory?.messages === true),
    calls,
    // The prompts the launch's permission prompt tool answered (permission_tool.mjs).
    permission_prompts: jsonl("permission.jsonl").map((p) => `${p.tool_name}:${p.behavior}`),
    bash_ran: existsSync(join(dir, "bash_ran")),
    builtins_offered: (agentTurn?.offered ?? []).filter((t) => !t.startsWith("mcp__")),
    // A release that defers MCP tools offers run only after a tool search, or
    // never, or offers it marked defer_loading: a real model then sees no run.
    run_offered_first_request: (firstWithTools?.offered ?? []).includes("mcp__axis__run"),
    run_deferred_first_request: Boolean(firstWithTools?.tools?.find((t) => t.name === "mcp__axis__run")?.deferred),
    builtin_tools: Object.fromEntries((agentTurn?.tools ?? []).filter((t) => !t.name.startsWith("mcp__")).map((t) => [t.name, t.description ?? ""])),
    user_agent: requests.find((r) => r.user_agent)?.user_agent ?? null,
    system_prompt_chars: agentTurn?.system?.chars ?? null,
    system_prompt_sha: promptSha(agentTurn?.system?.text),
    first_message_sha: promptSha(agentTurn?.system?.first_message),
    toolcalls: toolcalls.length,
    toolcalls_with_tool_use_id: toolcalls.filter((e) => e.harness?.tool_use_id).length,
    hook_ids_joined: hookIds.filter((id) => canonicalIds.has(id)).length,
    client_version: toolcalls[0]?.harness?.client_version ?? null,
  }),
);
