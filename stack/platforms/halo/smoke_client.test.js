// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import Database from "better-sqlite3";

const script = fileURLToPath(new URL("./smoke_client.mjs", import.meta.url));

async function fixture(t, { requests, messageStatus = 200, allowedRun = true }) {
  const dir = mkdtempSync(join(tmpdir(), "gas-smoke-client-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const dbPath = join(dir, "audit.db");
  const db = new Database(dbPath);
  try {
    db.exec("CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT, session TEXT, data TEXT)");
    const insert = db.prepare("INSERT INTO events (event, session, data) VALUES (?, ?, ?)");
    insert.run("llm.request", "unrelated", "{}");
    for (const data of requests) insert.run("llm.request", "smoke-test", JSON.stringify(data));
    if (allowedRun) insert.run("axis.toolcall", "smoke-test", '{"decision":"allow"}');
  } finally {
    db.close();
  }

  const calls = [];
  const messages = [];
  const server = createServer(async (req, res) => {
    if (req.method !== "POST") {
      res.writeHead(405).end();
      return;
    }
    let text = "";
    for await (const chunk of req) text += chunk;
    const body = JSON.parse(text);
    if (req.url === "/v1/messages") {
      messages.push(body);
      res.writeHead(messageStatus).end(messageStatus === 200 ? "{}" : "test rate limit");
    } else if (req.url === "/mcp" && body.method === "initialize") {
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: {
          protocolVersion: body.params.protocolVersion,
          capabilities: { tools: {} },
          serverInfo: { name: "test gateway", version: "1.0.0" },
        },
      }));
    } else if (req.url === "/mcp" && body.method === "tools/call") {
      calls.push({ token: req.headers.authorization, ...body.params });
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({
        jsonrpc: "2.0",
        id: body.id,
        result: { content: [{ type: "text", text: "SMOKE_OK" }] },
      }));
    } else {
      res.writeHead(req.url === "/mcp" && body.method === "notifications/initialized" ? 202 : 404).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));

  function run(expect, ...options) {
    const args = [
      script, "--port", String(server.address().port), "--db", dbPath, "--session", "smoke-test",
      "--model", "test-model", "--expect", expect, ...options,
    ];
    const env = { ...process.env, SMOKE_MCP_TOKEN: "test-token" };
    return new Promise((resolve, reject) => {
      execFile(process.execPath, args, { env, timeout: 10_000 }, (error, stdout, stderr) => {
        if (error && typeof error.code !== "number") reject(error);
        else resolve({ status: error?.code ?? 0, stdout, stderr });
      });
    });
  }
  return { calls, messages, run };
}

test("smoke_client accepts the expected easy and hard router decisions", async (t) => {
  const { calls, messages, run } = await fixture(t, { requests: [
    { trace_id: "easy", routing: { enabled: true, reachable: true, tier: "local", selected_model: "test-model" } },
    { trace_id: "hard", routing: { enabled: true, reachable: true, tier: "frontier", selected_model: "claude-test" } },
  ] });

  const { status, stdout, stderr } = await run("router", "--frontier-ready", "1");
  assert.equal(status, 0, stdout + stderr);
  assert.match(stdout, /easy\s+http=200 tier=local/);
  assert.match(stdout, /hard\s+http=200 tier=frontier/);
  assert.match(stdout, /^\s*PASS$/m);
  assert.deepEqual(calls, [{ token: "Bearer test-token", name: "run", arguments: { command: "echo SMOKE_OK" } }]);
  assert.equal(messages.length, 2);
  assert.ok(messages.every((message) => message.model === "test-model"));
  assert.notEqual(messages[0].messages[0].content, messages[1].messages[0].content);
});

test("smoke_client reports both the inference failure and the missing audit evidence", async (t) => {
  const { run } = await fixture(t, {
    requests: [{ routing: { tier: "local", enabled: false } }],
    messageStatus: 429,
    allowedRun: false,
  });

  const { status, stdout, stderr } = await run("local");
  assert.equal(status, 1, stdout + stderr);
  assert.match(stdout, /FAIL one prompt: HTTP 429 test rate limit/);
  assert.match(stdout, /FAIL no allowed axis\.toolcall in the ledger/);
  assert.match(stdout, /FAIL one: llm\.request has no trace_id/);
  assert.doesNotMatch(stdout, /^\s*PASS$/m);
});
