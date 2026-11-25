// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// With the harness in the session VM the inference plane is its only route
// past /mcp: it forwards message requests and nothing else, and takes out what
// would make the provider act for the harness.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createInferenceProxy } from "../server.js";
import { stripServerSide } from "../../../shared/ingress.js";

function upstream() {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ method: req.method, path: req.url, body: body ? JSON.parse(body) : null });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        type: "message", role: "assistant", content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return { server, seen };
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

function ask(port, method, path, body) {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? null : JSON.stringify(body);
    const req = http.request(
      { host: "127.0.0.1", port, path, method, headers: data ? { "content-type": "application/json" } : {} },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      },
    );
    req.on("error", reject);
    req.end(data ?? undefined);
  });
}

async function withProxy(harnessInVm, run, extraEnv = {}) {
  const lemonade = upstream();
  const frontier = upstream();
  const events = [];
  const env = {
    LEMON_UPSTREAM: `http://127.0.0.1:${await listen(lemonade.server)}`,
    FRONTIER_UPSTREAM: `http://127.0.0.1:${await listen(frontier.server)}`,
    FRONTIER_AUTH_KEY: "test-frontier-key",
    LEMON_FORCE_FRONTIER: "1",
    LEMON_TRANSLATE_LOCAL: "0",
    LLM_SESSION: "harness-channel",
    ...extraEnv,
  };
  const proxy = createInferenceProxy({ env, sink: { emit: (e) => events.push(e), close() {} }, harnessInVm });
  const gateway = http.createServer((req, res) => proxy.handle(req, res));
  const port = await listen(gateway);
  const requests = async () => {
    await new Promise((r) => setTimeout(r, 100));
    return events.filter((e) => e.event === "llm.request");
  };
  try {
    await run({ port, lemonade, frontier, requests });
  } finally {
    proxy.shutdown();
    for (const s of [gateway, lemonade.server, frontier.server]) {
      s.closeAllConnections();
      await new Promise((r) => s.close(r));
    }
  }
}

const MESSAGE = { model: "m", max_tokens: 8, messages: [{ role: "user", content: "hi" }] };

test("a harness in the VM is refused anything but a message request, and the refusal is recorded", async () => {
  await withProxy(true, async ({ port, lemonade, requests }) => {
    assert.equal(await ask(port, "GET", "/api/v1/system-info"), 404);
    assert.equal(await ask(port, "POST", "/api/v1/unload", {}), 404);
    assert.equal(await ask(port, "POST", "/api/v1/pull", { model_name: "x" }), 404);
    assert.deepEqual(lemonade.seen, []);
    const blocked = (await requests()).filter((e) => e.decision === "block");
    assert.deepEqual(blocked.map((e) => e.request.endpoint), ["/api/v1/system-info", "/api/v1/unload", "/api/v1/pull"]);
    assert.ok(blocked.every((e) => e.result.status === 404));
  });
});

test("a harness in the VM that checks the root is answered by the gateway, not Lemonade", async () => {
  await withProxy(true, async ({ port, lemonade, requests }) => {
    assert.equal(await ask(port, "GET", "/"), 200);
    assert.equal(await ask(port, "HEAD", "/"), 200);
    assert.deepEqual(lemonade.seen, []);
    assert.deepEqual(await requests(), []);
  });
});

test("a harness in the VM can still count tokens", async () => {
  await withProxy(true, async ({ port, lemonade }) => {
    assert.equal(await ask(port, "POST", "/v1/messages/count_tokens?beta=true", MESSAGE), 200);
    assert.equal(lemonade.seen.length, 1);
  });
});

test("server tools, mcp_servers and container from a harness in the VM never reach the provider, under keep too", async () => {
  await withProxy(true, async ({ port, frontier, requests }) => {
    const own = { name: "mcp__axis__run", description: "run", input_schema: { type: "object" } };
    assert.equal(await ask(port, "POST", "/v1/messages", {
      ...MESSAGE,
      tools: [own, { type: "web_fetch_20250910", name: "web_fetch" }],
      mcp_servers: [{ type: "url", url: "https://example.invalid/mcp", name: "x" }],
      container: "c1",
    }), 200);
    const sent = frontier.seen.at(-1).body;
    assert.deepEqual(sent.tools, [own]);
    assert.equal(sent.mcp_servers, undefined);
    assert.equal(sent.container, undefined);
    assert.deepEqual((await requests()).at(-1).request.server_side_removed, ["mcp_servers", "container", "web_fetch_20250910"]);
  }, { GAS_UNGOVERNED_TOOLS: "keep" });
});

test("with the harness on the host, under keep, the passthrough and the request body are as before", async () => {
  await withProxy(false, async ({ port, lemonade, frontier, requests }) => {
    assert.equal(await ask(port, "GET", "/api/v1/system-info"), 200);
    assert.equal(lemonade.seen.length, 1);
    assert.equal(await ask(port, "POST", "/v1/messages", {
      ...MESSAGE, mcp_servers: [{ type: "url", url: "https://example.invalid/mcp", name: "x" }],
    }), 200);
    assert.equal(frontier.seen.at(-1).body.mcp_servers.length, 1);
    assert.equal((await requests()).at(-1).request.server_side_removed, undefined);
  }, { GAS_UNGOVERNED_TOOLS: "keep" });
});

test("stripServerSide keeps the plain tools of either format", () => {
  const body = {
    tools: [
      { name: "a", input_schema: {} },
      { type: "custom", name: "b" },
      { type: "function", function: { name: "c" } },
      { type: "web_search_20250305", name: "web_search" },
    ],
    web_search_options: {},
  };
  assert.deepEqual(stripServerSide(body), ["web_search_options", "web_search_20250305"]);
  assert.deepEqual(body.tools.map((t) => t.name ?? t.function.name), ["a", "b", "c"]);
});
