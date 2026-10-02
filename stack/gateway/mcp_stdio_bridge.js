#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// stdio -> HTTP MCP bridge. Lets a STDIO-ONLY MCP host (e.g. gaia, whose
// MCPClient spawns a command and speaks stdio) use the UNIFIED gateway, whose
// tool plane is MCP-over-HTTP. The host spawns `node mcp_stdio_bridge.js`; the
// bridge connects to the unified gateway's /mcp over HTTP, mirrors its tools,
// and forwards every tool call. Governance, lease minting, AXIS enforcement, and
// the audit trail all happen in the unified gateway exactly as for an HTTP host.
//
// Env: GATEWAY_MCP_URL (default http://127.0.0.1:13400/mcp).

import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const url = process.env.GATEWAY_MCP_URL || "http://127.0.0.1:13400/mcp";
const log = (...a) => console.error("[mcp-bridge]", ...a);

/** Minimal JSON-Schema -> Zod raw shape for tool input schemas. */
function zodShape(schema) {
  const shape = {};
  const props = schema?.properties || {};
  const required = new Set(schema?.required || []);
  for (const [k, v] of Object.entries(props)) {
    let zt;
    switch (v?.type) {
      case "string": zt = z.string(); break;
      case "number":
      case "integer": zt = z.number(); break;
      case "boolean": zt = z.boolean(); break;
      default: zt = z.any();
    }
    if (v?.description) zt = zt.describe(v.description);
    if (!required.has(k)) zt = zt.optional();
    shape[k] = zt;
  }
  return shape;
}

async function main() {
  const token = String(process.env.GATEWAY_MCP_TOKEN || "").trim();
  const opts = token ? { requestInit: { headers: { Authorization: `Bearer ${token}` } } } : undefined;
  const client = new Client({ name: "axis-stdio-bridge", version: "0.1.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), opts));
  const upstreamTools = (await client.listTools()).tools;
  log(`connected to ${url}; mirroring tools: ${upstreamTools.map((t) => t.name).join(", ")}`);

  const server = new McpServer({ name: "axis-bridge", version: "0.1.0" });
  for (const t of upstreamTools) {
    server.tool(t.name, t.description || "", zodShape(t.inputSchema), async (args) => {
      const res = await client.callTool({ name: t.name, arguments: args });
      return { content: res.content, isError: res.isError };
    });
  }

  const stdio = new StdioServerTransport();
  await server.connect(stdio);
  log("serving over stdio");

  const shutdown = async () => {
    try { await client.close(); } catch { /* best-effort */ }
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
  process.stdin.on("close", shutdown);
}

main().catch((e) => {
  log("fatal:", e.message || e);
  process.exit(1);
});
