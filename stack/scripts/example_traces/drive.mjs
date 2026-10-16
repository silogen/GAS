// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Scripted agent for the example traces: the prompts and tool calls are fixed,
// the gateway, the models and AXIS are real. Each turn sends one user prompt to
// /v1/messages, makes the turn's tool calls over /mcp, then sends the
// tool_result continuation, which stays in the same trace.
//
//   DRIVE_MCP_TOKEN=T node drive.mjs --port P --turns turns.json
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { readFileSync } from "node:fs";

const arg = (k) => process.argv[process.argv.indexOf(`--${k}`) + 1];
const base = `http://127.0.0.1:${arg("port")}`;
const turns = JSON.parse(readFileSync(arg("turns"), "utf8"));

async function complete(messages) {
  const r = await fetch(`${base}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "anthropic-version": "2023-06-01", "x-api-key": "local" },
    body: JSON.stringify({ model: "agent-model", max_tokens: 200, messages }),
    signal: AbortSignal.timeout(240_000),
  });
  await r.text();
  if (!r.ok) process.exitCode = 1;
  return r.status;
}

const client = new Client({ name: "example-agent", version: "1.0.0" });
await client.connect(
  new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
    requestInit: { headers: { Authorization: `Bearer ${process.env.DRIVE_MCP_TOKEN}` } },
  }),
);

for (const [i, t] of turns.entries()) {
  const user = { role: "user", content: t.prompt };
  console.log(`turn ${i + 1}: "${t.prompt.slice(0, 60)}" -> HTTP ${await complete([user])}`);
  const uses = [];
  const results = [];
  for (const [j, cmd] of (t.tools || []).entries()) {
    const id = `toolu_${i + 1}_${j + 1}`;
    let out;
    try {
      const res = await client.callTool({ name: "run", arguments: { command: cmd } });
      out = (res.content || []).map((c) => c.text || "").join("\n");
    } catch (e) {
      out = `error: ${e.message || e}`;
    }
    console.log(`  run ${JSON.stringify(cmd)} -> ${out.split("\n")[0].slice(0, 100)}`);
    uses.push({ type: "tool_use", id, name: "mcp__axis__run", input: { command: cmd } });
    results.push({ type: "tool_result", tool_use_id: id, content: out.slice(0, 2000) });
  }
  if (uses.length) {
    const status = await complete([user, { role: "assistant", content: uses }, { role: "user", content: results }]);
    console.log(`  continuation -> HTTP ${status}`);
  }
}
await client.close();
