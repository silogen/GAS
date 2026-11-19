// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway's tool plane is standard MCP-over-HTTP, so it is HOST-
// AGNOSTIC — any MCP host that speaks streamable HTTP drives the governed `run`
// tool, not just Claude Code. This is exactly what the gaia integration proves
// for the stdio connector ("a second MCP host governs through the same tool").
// Here a generic MCP SDK client (standing in for gaia) connects to the unified
// gateway over HTTP, lists the tools, runs a command, and the call is audited.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway } from "./unified_server.js";

const echoExec = async (cmd) => ({
  code: 0, stdout: `ran: ${cmd}`, stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

test("a generic MCP-over-HTTP host (gaia-class) drives the unified gateway's run tool, governed + audited", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mcp-host-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gaia-like-host",
    AXIS_USER: "test",
    LEMON_CLASSIFY: "off",
    GATEWAY_MCP_TOKEN: "test-token-abc",
  };
  const gw = createUnifiedGateway({ env, exec: echoExec });
  await new Promise((res) => gw.httpServer.listen(0, res));
  const port = gw.httpServer.address().port;

  const client = new Client({ name: "gaia-like-host", version: "1.0.0" });
  const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
    requestInit: { headers: { Authorization: "Bearer test-token-abc" } },
  });
  try {
    await client.connect(transport);

    // The host sees the governed tools.
    const listed = (await client.listTools()).tools;
    const tools = listed.map((t) => t.name);
    assert.ok(tools.includes("run"), `host sees run tool (got ${tools.join(",")})`);
    assert.ok(tools.includes("session_info"), "host sees session_info");
    assert.match(
      listed.find((t) => t.name === "run").description,
      /`export <path> \.\.\.` is GAS's own command, not the shell's/,
      "the host is told that export hands files to a push",
    );
    assert.match(
      listed.find((t) => t.name === "run").description,
      /A push is a command on its own, `git push`, `git push <remote>` or `git push <remote> <ref>`, with no options and nothing before or after it/,
      "the host is told the one form a push takes",
    );

    // The host runs a command; it flows through the connector -> (fake) AXIS.
    const res = await client.callTool({ name: "run", arguments: { command: "echo HOST_OK" } });
    const text = res.content.map((c) => c.text).join("\n");
    assert.match(text, /ran: echo HOST_OK/, "tool returned the governed command output");

    // And it was audited: an axis.toolcall landed under this host's session.
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const n = db.prepare(
      "SELECT COUNT(*) n FROM events WHERE event='axis.toolcall' AND session='gaia-like-host' AND json_extract(data,'$.decision')='allow'",
    ).get().n;
    db.close();
    assert.ok(n >= 1, "the host's tool call was recorded as a governed axis.toolcall");
  } finally {
    await client.close().catch(() => {});
    await new Promise((res) => gw.httpServer.close(res));
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("the /mcp tool endpoint rejects a missing/wrong bearer token (401) and bad Origin (403)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mcp-auth-"));
  const env = { GAS_POLICY_ENGINES: "none", AUDIT_DB: join(dir, "audit.db"), AXIS_STATE_ROOT: join(dir, "state"), AXIS_SESSION: "auth-test", LEMON_CLASSIFY: "off", GATEWAY_MCP_TOKEN: "right-token" };
  const gw = createUnifiedGateway({ env, exec: echoExec });
  await new Promise((res) => gw.httpServer.listen(0, res));
  const port = gw.httpServer.address().port;
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "x", version: "0" } } });
  const hdr = { "content-type": "application/json", accept: "application/json, text/event-stream" };
  try {
    const noTok = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: hdr, body });
    assert.equal(noTok.status, 401, "no token -> 401");
    const wrongTok = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: { ...hdr, Authorization: "Bearer nope" }, body });
    assert.equal(wrongTok.status, 401, "wrong token -> 401");
    const badOrigin = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: { ...hdr, Origin: "http://evil.example.com", Authorization: "Bearer right-token" }, body });
    assert.equal(badOrigin.status, 403, "non-loopback Origin -> 403");
    const good = await fetch(`http://127.0.0.1:${port}/mcp`, { method: "POST", headers: { ...hdr, Authorization: "Bearer right-token" }, body });
    assert.ok(good.status >= 200 && good.status < 300, `right token -> ok (${good.status})`);
  } finally {
    await new Promise((res) => gw.httpServer.close(res));
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
