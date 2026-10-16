// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gaia's MCP client is stdio-only. The stdio->HTTP bridge lets it drive the
// UNIFIED gateway (HTTP tool plane). Here a stdio MCP client (gaia's transport
// shape) spawns the bridge, which forwards to an in-process unified gateway; the
// governed run tool executes and is audited — proving gaia can use the unified
// gateway via the bridge.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import { createUnifiedGateway } from "./unified_server.js";

const echoExec = async (cmd) => ({
  code: 0, stdout: `ran: ${cmd}`, stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const BRIDGE = fileURLToPath(new URL("./mcp_stdio_bridge.js", import.meta.url));

test("a stdio MCP host (gaia-class) drives the unified gateway via the stdio->HTTP bridge", async () => {
  const dir = await mkdtemp(join(tmpdir(), "mcp-bridge-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_AUTHORITY: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gaia-via-bridge",
    AXIS_USER: "test",
    LEMON_CLASSIFY: "off",
    GATEWAY_MCP_TOKEN: "bridge-token-xyz",
  };
  const gw = createUnifiedGateway({ env, exec: echoExec });
  await new Promise((res) => gw.httpServer.listen(0, res));
  const port = gw.httpServer.address().port;

  // gaia-style stdio host spawns the bridge; the bridge targets the gateway and
  // presents the bearer token from its env.
  const transport = new StdioClientTransport({
    command: "node",
    args: [BRIDGE],
    env: { ...process.env, GATEWAY_MCP_URL: `http://127.0.0.1:${port}/mcp`, GATEWAY_MCP_TOKEN: "bridge-token-xyz" },
    stderr: "ignore",
  });
  const client = new Client({ name: "gaia-stdio-host", version: "1.0.0" });
  try {
    await client.connect(transport);
    const tools = (await client.listTools()).tools.map((t) => t.name);
    assert.ok(tools.includes("run"), `stdio host sees run via bridge (got ${tools.join(",")})`);

    const res = await client.callTool({ name: "run", arguments: { command: "echo GAIA_OK" } });
    const text = res.content.map((c) => c.text).join("\n");
    assert.match(text, /\[exit 0\]/, "bridge forwarded a governed run result");
    assert.match(text, /stdout_sha256 /, "tool result is hashes, not command output");
    assert.equal(text.includes("GAIA_OK"), false);

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const n = db.prepare(
      "SELECT COUNT(*) n FROM events WHERE event='axis.toolcall' AND session='gaia-via-bridge' AND json_extract(data,'$.decision')='allow'",
    ).get().n;
    db.close();
    assert.ok(n >= 1, "the stdio host's tool call (via bridge) was audited in the unified gateway");
  } finally {
    await client.close().catch(() => {});
    await new Promise((res) => gw.httpServer.close(res));
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
