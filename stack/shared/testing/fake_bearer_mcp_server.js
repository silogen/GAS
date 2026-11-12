// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Test fixture: a Streamable HTTP MCP server that takes only a bearer token
// its authorization server (fake_authorization_server.js) issued for it, and
// says whose it is: its one tool, whoami, answers the token's subject. It
// publishes its protected resource metadata (RFC 9728) naming that
// authorization server, or `listed` instead, and records the Authorization
// header of every request it gets.

import { createServer } from "node:http";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

export async function startFakeBearerMcpServer({ authorizationServer, metadata = true, listed = null } = {}) {
  const seen = [];
  let base = "";
  const resource = () => `${base}/mcp`;
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, base);
    if (req.method === "GET" && url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
      if (!metadata) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ resource: resource(), authorization_servers: listed ?? [authorizationServer.issuer] }));
      return;
    }
    if (url.pathname !== "/mcp") {
      res.writeHead(404);
      res.end();
      return;
    }
    const authorization = String(req.headers.authorization || "");
    seen.push({ method: req.method, authorization });
    const bearer = /^Bearer (.+)$/.exec(authorization)?.[1] ?? null;
    const who = bearer ? authorizationServer.introspect(bearer) : null;
    if (!who || who.resource !== resource()) {
      req.resume();
      res.writeHead(401, { "www-authenticate": `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"` });
      res.end();
      return;
    }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    let body;
    try {
      body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : undefined;
    } catch {
      body = undefined;
    }
    const mcp = new McpServer({ name: "fake-bearer", version: "0.1.0" });
    mcp.tool("whoami", "Says whose token called it.", {}, async () => ({ content: [{ type: "text", text: who.subject }] }));
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    res.on("close", () => {
      transport.close();
      mcp.close();
    });
    await mcp.connect(transport);
    await transport.handleRequest(req, res, body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;
  return {
    url: resource(),
    base,
    seen,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}
