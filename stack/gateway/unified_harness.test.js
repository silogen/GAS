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
      GAS_POLICY_ENGINES: "none",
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
    const { agent_id: agentId, ...said } = joined.event.harness;
    assert.deepEqual(said, {
      client: "claude-code",
      client_version: "2.1.121",
      tool_use_id: "toolu_unified0001",
      conversation_id: null,
    });
    assert.match(agentId, /^agt-[0-9a-f-]{36}$/, "the session's agent id, minted beside the ledger");
    const bare = await gw.runTool("ls");
    assert.deepEqual(bare.event.harness, { client: null, client_version: null, tool_use_id: null, agent_id: agentId, conversation_id: null });
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a harness that introduced itself in one /mcp request is named on the calls it makes in others", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-harness-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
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
    assert.deepEqual([call.harness.client, call.harness.client_version, call.harness.tool_use_id], ["claude-code", "2.1.121", "toolu_mcp0001"]);
  } finally {
    await client.close();
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("each call and model request names the session's agent and the conversation the launcher bound", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-harness-"));
  const agent = "agt-0f8fad5b-d9cb-469f-a165-70867728950e";
  const conversation = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-harness-ids",
    AXIS_USER: "alice",
    GAS_AGENT_ID: agent,
    GAS_HARNESS_CONVERSATION_ID: conversation,
    LEMON_UPSTREAM: "http://127.0.0.1:9",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  try {
    const out = await gw.runTool("ls", undefined, { client: { name: "claude-code", version: "2.1.121" }, toolUseId: "toolu_ids" });
    assert.deepEqual([out.event.harness.agent_id, out.event.harness.conversation_id], [agent, conversation]);
    await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", max_tokens: 8, messages: [{ role: "user", content: "hi" }] }),
    }).then((r) => r.text());
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const [request] = db.prepare("SELECT data FROM events WHERE event = 'llm.request'").all().map((r) => JSON.parse(r.data));
    db.close();
    assert.deepEqual(request.harness, {
      client: "claude-code",
      client_version: "2.1.121",
      agent_id: agent,
      conversation_id: conversation,
      release: { status: "unidentified", harness: null, version: null },
    });
  } finally {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
