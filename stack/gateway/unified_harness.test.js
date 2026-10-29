// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway records what the harness said about each run call, so
// the optional Claude Code hook's record joins the canonical one on
// harness.tool_use_id, as it does with the standalone tool plane. A fresh MCP
// server answers each /mcp request; the harness's name and version still
// reach the calls it makes after it introduced itself.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway } from "./unified_server.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

test("unified gateway: axis.toolcall carries the harness's tool_use_id, nulls when it sent none", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-harness-"));
  const gw = createUnifiedGateway({
    env: {
      AUDIT_DB: join(dir, "audit.db"),
      GAS_POLICY_AUTHORITY: "none",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-harness",
      AXIS_USER: "alice",
    },
    exec: okExec,
  });
  try {
    const joined = await gw.runTool("ls", undefined, {
      client: { name: "claude-code", version: "2.1.121" },
      toolUseId: "toolu_unified0001",
    });
    assert.deepEqual(joined.event.harness, {
      client: "claude-code",
      client_version: "2.1.121",
      tool_use_id: "toolu_unified0001",
    });
    const bare = await gw.runTool("ls");
    assert.deepEqual(bare.event.harness, { client: null, client_version: null, tool_use_id: null });
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a harness that introduced itself in one /mcp request is named on the calls it makes in others", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-harness-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_AUTHORITY: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-harness-mcp",
    AXIS_USER: "alice",
    GATEWAY_MCP_TOKEN: "test-token",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const client = new Client({ name: "claude-code", version: "2.1.121" });
  try {
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
        requestInit: { headers: { Authorization: "Bearer test-token" } },
      }),
    );
    await client.callTool({ name: "run", arguments: { command: "echo hi" }, _meta: { "claudecode/toolUseId": "toolu_mcp0001" } });
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const [call] = db.prepare("SELECT data FROM events WHERE event = 'axis.toolcall'").all().map((r) => JSON.parse(r.data));
    db.close();
    assert.deepEqual(call.harness, { client: "claude-code", client_version: "2.1.121", tool_use_id: "toolu_mcp0001" });
  } finally {
    await client.close();
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
