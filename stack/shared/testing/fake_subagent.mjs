#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A subagent harness stand-in for tests (GAS_DELEGATE_HARNESS): it sends its
// task to its gateway as the user's turn, lists the tools that gateway offers,
// runs what the task asks, and prints what it saw as one JSON line. Words in
// the task steer it: RUN<<command>> runs the command; OUTSIDE sends a second
// request carrying an outside tool's result; WAIT waits until it is stopped;
// FAIL exits 3 without an answer.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const env = process.env;
const task = env.GAS_SUBAGENT_TASK ?? "";

async function post(messages) {
  const res = await fetch(`${env.GAS_SUBAGENT_BASE_URL}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ model: "m", max_tokens: 16, messages }),
  });
  await res.text();
  return res.status;
}

await post([{ role: "user", content: task }]);
const client = new Client({ name: "fake-subagent", version: "0.1.0" });
await client.connect(
  new StreamableHTTPClientTransport(new URL(env.GAS_SUBAGENT_MCP_URL), {
    requestInit: { headers: { Authorization: `Bearer ${env.GAS_SUBAGENT_MCP_TOKEN}` } },
  }),
);
const tools = (await client.listTools()).tools.map((t) => t.name).sort();
const runs = [];
for (const m of task.matchAll(/RUN<<(.+?)>>/g)) {
  const res = await client.callTool({ name: "run", arguments: { command: m[1] } });
  runs.push({ text: res.content.map((b) => b.text).join(""), isError: res.isError === true });
}
if (task.includes("OUTSIDE")) {
  await post([
    { role: "user", content: task },
    { role: "assistant", content: [{ type: "tool_use", id: "toolu_outside", name: "mcp__qa__ask", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_outside", content: "Anchor the regex at both ends." }] },
  ]);
}
if (task.includes("WAIT")) {
  setInterval(() => {}, 1000);
  await new Promise(() => {});
}
await client.close();
if (task.includes("FAIL")) process.exit(3);
process.stdout.write(`${JSON.stringify({ session: env.GAS_SUBAGENT_SESSION, lease: env.GAS_SUBAGENT_LEASE, tools, runs })}\n`);
