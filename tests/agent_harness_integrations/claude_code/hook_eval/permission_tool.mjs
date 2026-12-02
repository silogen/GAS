#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The axis MCP server for launch_modes.sh's launches that name a permission
// prompt tool (GAS_HARNESS_TOOLS=planning: --permission-prompt-tool
// mcp__axis__permission). Claude Code stops at its first tool call when the
// tool it names is not served, and the tool plane's server does not serve it:
// the unified gateway does, with planning on. So this runs the tool plane's
// server and adds permission, answered by the gateway's own answerPermission
// with no approver to reach: a plan is not approved, a question goes
// unanswered. Each prompt is appended to LOG as one JSON line.
//
//   node permission_tool.mjs LOG SERVER_JS

import { spawn } from "node:child_process";
import { appendFileSync } from "node:fs";
import { createInterface } from "node:readline";

import { answerPermission } from "../../../../stack/gateway/planning.js";

const [log, server] = process.argv.slice(2);
if (!log || !server) {
  console.error("usage: permission_tool.mjs LOG SERVER_JS");
  process.exit(2);
}

const PERMISSION = {
  name: "permission",
  description: "For the harness, not the model: answers the harness's own plan approval and questions through GAS, and denies every other prompt.",
  inputSchema: {
    type: "object",
    properties: { tool_name: { type: "string" }, input: { type: "object" }, tool_use_id: { type: "string" } },
    required: ["tool_name"],
  },
};
const noApprover = {
  submit: async () => ({ outcome: "unavailable", plan_digest: null }),
  ask: async () => ({ decision: "unavailable" }),
};

const send = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
const child = spawn(process.execPath, [server], { stdio: ["pipe", "pipe", "inherit"] });
child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
const lists = new Set();

createInterface({ input: process.stdin }).on("line", async (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    child.stdin.write(`${line}\n`);
    return;
  }
  if (msg.method === "tools/call" && msg.params?.name === "permission") {
    const args = msg.params.arguments ?? {};
    const answer = await answerPermission(args, noApprover);
    appendFileSync(log, `${JSON.stringify({ tool_name: args.tool_name ?? null, behavior: answer.behavior })}\n`);
    send({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: JSON.stringify(answer) }] } });
    return;
  }
  if (msg.method === "tools/list" && msg.id !== undefined) lists.add(msg.id);
  child.stdin.write(`${line}\n`);
}).on("close", () => child.stdin.end());

createInterface({ input: child.stdout }).on("line", (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    process.stdout.write(`${line}\n`);
    return;
  }
  if (lists.delete(msg.id) && Array.isArray(msg.result?.tools)) msg.result.tools.push(PERMISSION);
  send(msg);
});
