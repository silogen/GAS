#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A harness in miniature, for scripts/capture_harness.mjs's test: it lists
// the gateway's /mcp, offers those tools and one built-in to the model in
// one wire's shape and one harness's naming, runs the call the model asks
// for through /mcp, and sends the result back. Reads GAS_CAPTURE_BASE_URL,
// GAS_CAPTURE_MCP_URL and GAS_CAPTURE_MCP_TOKEN.
//
//   node fake_harness.mjs messages      (Claude Code's: mcp__axis__<tool>)
//   node fake_harness.mjs responses     (Codex's: the mcp__axis namespace)

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const wire = process.argv[2];
const base = process.env.GAS_CAPTURE_BASE_URL;
const PROMPT = "run echo, then say done";

function events(text) {
  return String(text)
    .split("\n")
    .filter((l) => l.startsWith("data:"))
    .map((l) => l.slice(5).trim())
    .filter((d) => d && d !== "[DONE]")
    .map((d) => JSON.parse(d));
}

async function post(path, body) {
  const res = await fetch(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": `fake-harness/1.0 (${wire})`, "x-fake-session": "s1" },
    body: JSON.stringify(body),
  });
  return events(await res.text());
}

const mcp = new Client({ name: "fake-harness", version: "1.0.0" });
await mcp.connect(
  new StreamableHTTPClientTransport(new URL(process.env.GAS_CAPTURE_MCP_URL), {
    requestInit: { headers: { Authorization: `Bearer ${process.env.GAS_CAPTURE_MCP_TOKEN}` } },
  }),
);
const listed = (await mcp.listTools()).tools;

if (wire === "messages") {
  const tools = [
    { name: "Bash", description: "Run a command.", input_schema: { type: "object" } },
    ...listed.map((t) => ({ name: `mcp__axis__${t.name}`, description: t.description, input_schema: t.inputSchema })),
  ];
  const first = [{ role: "user", content: PROMPT }];
  const answer = await post("/v1/messages", { model: "m", max_tokens: 64, stream: true, system: "be brief", tools, messages: first });
  const start = answer.find((e) => e.type === "content_block_start" && e.content_block?.type === "tool_use")?.content_block;
  const args = JSON.parse(answer.find((e) => e.delta?.type === "input_json_delta")?.delta.partial_json ?? "{}");
  const result = await mcp.callTool({ name: start.name.replace("mcp__axis__", ""), arguments: args });
  await post("/v1/messages", {
    model: "m",
    max_tokens: 64,
    stream: true,
    system: "be brief",
    tools,
    messages: [
      ...first,
      { role: "assistant", content: [{ type: "tool_use", id: start.id, name: start.name, input: args }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: start.id, content: result.content.map((c) => c.text).join("") }] },
    ],
  });
} else if (wire === "responses") {
  const tools = [
    { type: "function", name: "shell", description: "Run a command.", parameters: { type: "object" } },
    { type: "web_search" },
    { type: "namespace", name: "mcp__axis", description: "GAS", tools: listed.map((t) => ({ type: "function", name: t.name, description: t.description, parameters: t.inputSchema })) },
  ];
  const first = [{ type: "message", role: "user", content: [{ type: "input_text", text: PROMPT }] }];
  const answer = await post("/v1/responses", { model: "m", instructions: "be brief", stream: true, store: false, tools, input: first });
  const call = answer.find((e) => e.type === "response.output_item.done" && e.item?.type === "function_call")?.item;
  const result = await mcp.callTool({ name: call.name, arguments: JSON.parse(call.arguments) });
  await post("/v1/responses", {
    model: "m",
    instructions: "be brief",
    stream: true,
    store: false,
    tools,
    input: [
      ...first,
      { type: "function_call", call_id: call.call_id, name: call.name, namespace: call.namespace, arguments: call.arguments },
      { type: "function_call_output", call_id: call.call_id, output: result.content.map((c) => c.text).join("") },
    ],
  });
} else {
  throw new Error(`unknown wire ${wire}`);
}
await mcp.close();
