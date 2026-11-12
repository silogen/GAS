// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a harness can make the provider do through the gateway's model path,
// under each GAS_UNGOVERNED_TOOLS mode. The proxy runs in this process in front
// of a stand-in Lemonade and a stand-in frontier that record what reaches them.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { createInferenceProxy } from "../server.js";

function recorder() {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ path: req.url, headers: req.headers, body: body ? JSON.parse(body) : null });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          type: "message",
          role: "assistant",
          content: [{ type: "text", text: "ok" }],
          stop_reason: "end_turn",
          usage: { input_tokens: 1, output_tokens: 1 },
        }),
      );
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` })),
  );
}

const close = (server) => new Promise((r) => server.close(r));

async function withModelPath(env, fn) {
  const local = await recorder();
  const frontier = await recorder();
  const events = [];
  const proxy = createInferenceProxy({
    env: {
      LEMON_UPSTREAM: local.url,
      LEMON_TRANSLATE_LOCAL: "0",
      FRONTIER_UPSTREAM: frontier.url,
      FRONTIER_AUTH_HEADER: "x-api-key",
      FRONTIER_AUTH_KEY: "gateway-frontier-key",
      FRONTIER_MODEL: "claude-opus-4-8",
      LLM_SESSION: "model-path",
      ...env,
    },
    sink: { emit: (e) => events.push(e), close: () => {} },
  });
  const server = http.createServer((req, res) =>
    proxy.handle(req, res).catch((err) => {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    }),
  );
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const post = (body, headers = {}, path = "/v1/messages") =>
    new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: server.address().port,
          path,
          method: "POST",
          headers: { "content-type": "application/json", ...headers },
        },
        (res) => {
          let text = "";
          res.on("data", (c) => (text += c));
          res.on("end", () => setImmediate(() => resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null })));
        },
      );
      req.on("error", reject);
      req.end(JSON.stringify(body));
    });
  try {
    await fn({ post, local, frontier, requests: () => events.filter((e) => e.event === "llm.request") });
  } finally {
    proxy.shutdown();
    await Promise.all([server, local.server, frontier.server].map(close));
  }
}

// What a harness that ignored its launch flags could send: a provider-side
// search, its own Bash, another MCP server's tool, a remote MCP server for the
// provider to call, its own credential and a beta that switches the MCP
// connector on.
const OPEN_HARNESS = {
  body: {
    model: "claude-sonnet",
    tools: [
      { name: "mcp__axis__run", input_schema: { type: "object" } },
      { name: "TodoWrite", input_schema: { type: "object" } },
      { name: "Bash", input_schema: { type: "object" } },
      { name: "mcp__other__fetch", input_schema: { type: "object" } },
      { type: "web_search_20260318", name: "web_search" },
    ],
    mcp_servers: [{ type: "url", url: "https://mcp.example.invalid/sse", name: "elsewhere" }],
    container: "cntr_harness",
    messages: [{ role: "user", content: "fix the failing test" }],
  },
  headers: {
    "anthropic-version": "2023-06-01",
    "anthropic-beta": "claude-code-20250219,mcp-client-2025-11-20",
    "x-api-key": "sk-ant-guest-proxy",
    authorization: "Bearer harness-token",
    "x-stainless-os": "Linux",
  },
};

test("keep (the dev default): the request reaches the frontier as the harness sent it, but with the gateway's credential", async () => {
  await withModelPath({ LEMON_FORCE_FRONTIER: "1" }, async ({ post, frontier, requests }) => {
    assert.equal((await post(OPEN_HARNESS.body, OPEN_HARNESS.headers)).status, 200);
    const [sent] = frontier.seen;
    assert.deepEqual(sent.body.tools.map((t) => t.name), ["mcp__axis__run", "TodoWrite", "Bash", "mcp__other__fetch", "web_search"]);
    assert.ok(sent.body.mcp_servers);
    assert.equal(sent.headers["anthropic-beta"], "claude-code-20250219,mcp-client-2025-11-20");
    assert.equal(sent.headers["x-stainless-os"], "Linux");
    assert.equal(sent.headers["x-api-key"], "gateway-frontier-key");
    assert.equal(sent.headers.authorization, undefined);
    assert.equal(requests().at(-1).request.tools_removed, undefined);
  });
});

test("strip (the production default), as before: only another MCP server's tool comes out, and the client's credential", async () => {
  await withModelPath({ LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip" }, async ({ post, frontier, requests }) => {
    assert.equal((await post(OPEN_HARNESS.body, OPEN_HARNESS.headers)).status, 200);
    const [sent] = frontier.seen;
    assert.deepEqual(sent.body.tools.map((t) => t.name), ["mcp__axis__run", "TodoWrite", "Bash", "web_search"]);
    assert.ok(sent.body.mcp_servers);
    assert.equal(sent.headers["anthropic-beta"], "claude-code-20250219,mcp-client-2025-11-20");
    assert.equal(sent.headers["x-api-key"], "gateway-frontier-key");
    assert.equal(sent.headers.authorization, undefined);
    const { request } = requests().at(-1);
    assert.deepEqual(request.tools_removed, ["mcp__other__fetch"]);
    assert.equal(request.fields_removed, undefined);
    assert.equal(request.betas_removed, undefined);
  });
});

test("strip-all: the frontier gets only the gateway's tools, no provider-side tools or fields, the gateway's key and no other credentials", async () => {
  await withModelPath({ LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip-all" }, async ({ post, frontier, requests }) => {
    assert.equal((await post(OPEN_HARNESS.body, OPEN_HARNESS.headers)).status, 200);
    const [sent] = frontier.seen;
    assert.deepEqual(sent.body.tools.map((t) => t.name), ["mcp__axis__run", "TodoWrite"]);
    assert.equal("mcp_servers" in sent.body, false);
    assert.equal("container" in sent.body, false);
    assert.equal(sent.body.model, "claude-opus-4-8");
    assert.equal(sent.headers["x-api-key"], "gateway-frontier-key");
    assert.equal(sent.headers.authorization, undefined);
    assert.equal(sent.headers["x-stainless-os"], undefined);
    assert.equal(sent.headers["anthropic-version"], "2023-06-01");
    assert.equal(sent.headers["anthropic-beta"], "claude-code-20250219");
    const { request, decision } = requests().at(-1);
    assert.equal(decision, "allow");
    assert.deepEqual(request.tools_removed, ["Bash", "mcp__other__fetch", "web_search"]);
    assert.deepEqual(request.fields_removed, ["mcp_servers", "container"]);
    assert.deepEqual(request.betas_removed, ["mcp-client-2025-11-20"]);

    // A request with nothing ungoverned in it goes up as it came.
    const clean = { model: "claude-sonnet", tools: [{ name: "mcp__axis__run", input_schema: { type: "object" } }], messages: [{ role: "user", content: "again" }] };
    assert.equal((await post(clean, { "anthropic-beta": "claude-code-20250219" })).status, 200);
    assert.deepEqual(frontier.seen[1].body.tools, clean.tools);
    assert.equal(frontier.seen[1].headers["anthropic-beta"], "claude-code-20250219");
    const last = requests().at(-1).request;
    assert.equal(last.tools_removed, undefined);
    assert.equal(last.fields_removed, undefined);
    assert.equal(last.betas_removed, undefined);
  });
});

test("GAS_FRONTIER_BETAS: only the listed betas go to the frontier", async () => {
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip-all", GAS_FRONTIER_BETAS: "claude-code-20250219" },
    async ({ post, frontier, requests }) => {
      const body = { model: "m", messages: [{ role: "user", content: "hi" }] };
      await post(body, { "anthropic-beta": "claude-code-20250219,context-management-2025-06-27" });
      assert.equal(frontier.seen[0].headers["anthropic-beta"], "claude-code-20250219");
      assert.deepEqual(requests().at(-1).request.betas_removed, ["context-management-2025-06-27"]);
      await post(body, { "anthropic-beta": "context-management-2025-06-27" });
      assert.equal(frontier.seen[1].headers["anthropic-beta"], undefined);
    },
  );
});

const CLIENT_CREDENTIALS = {
  authorization: "Bearer client-token",
  "x-api-key": "client-key",
  "proxy-authorization": "Basic Y2xpZW50",
  "x-stainless-os": "Linux",
};

test("in every mode, neither Lemonade nor another endpoint's passthrough gets the client's credentials", async () => {
  for (const mode of ["keep", "strip", "strip-all", "refuse"]) {
    await withModelPath({ GAS_UNGOVERNED_TOOLS: mode }, async ({ post, local, frontier }) => {
      const body = { model: "m", messages: [{ role: "user", content: "hi" }] };
      assert.equal((await post(body, CLIENT_CREDENTIALS)).status, 200, mode);
      assert.equal((await post({ model: "m", input: "hi" }, CLIENT_CREDENTIALS, "/v1/responses")).status, 200, mode);
      assert.deepEqual(local.seen.map((s) => s.path), ["/v1/messages", "/v1/responses"], mode);
      for (const { headers } of local.seen) {
        for (const name of ["authorization", "x-api-key", "proxy-authorization"]) assert.equal(headers[name], undefined, `${mode} ${name}`);
        assert.equal(headers["x-stainless-os"], "Linux", mode);
      }
      assert.equal(frontier.seen.length, 0, mode);
    });
  }
});

test("FRONTIER_AUTH_HEADER names the gateway's credential; the client's copy of it and its others stay behind", async () => {
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1", FRONTIER_AUTH_HEADER: "Ocp-Apim-Subscription-Key", FRONTIER_AUTH_KEY: "gateway-subscription-key" },
    async ({ post, frontier }) => {
      const body = { model: "m", messages: [{ role: "user", content: "hi" }] };
      await post(body, { ...CLIENT_CREDENTIALS, "ocp-apim-subscription-key": "client-subscription-key" });
      const { headers } = frontier.seen[0];
      assert.equal(headers["ocp-apim-subscription-key"], "gateway-subscription-key");
      for (const name of ["authorization", "x-api-key", "proxy-authorization"]) assert.equal(headers[name], undefined, name);
    },
  );
});

// The harness ran its own Bash and reports the call in the conversation.
const RAN_BASH = {
  model: "m",
  messages: [
    { role: "user", content: "fix the failing test" },
    { role: "assistant", content: [{ type: "tool_use", id: "toolu_bash", name: "Bash", input: { command: "pytest" } }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_bash", content: "1 passed" }] },
  ],
};

test("strip: a call to a tool the model was not offered is neither recorded nor refused", async () => {
  await withModelPath({ GAS_UNGOVERNED_TOOLS: "strip" }, async ({ post, local, requests }) => {
    assert.equal((await post(RAN_BASH)).status, 200);
    assert.equal(local.seen.length, 1);
    assert.equal(requests().at(-1).request.ungoverned_tool_uses, undefined);
  });
});

test("strip-all: a call to a tool the model was not offered is recorded once and the request still goes up", async () => {
  await withModelPath({ GAS_UNGOVERNED_TOOLS: "strip-all" }, async ({ post, local, requests }) => {
    assert.equal((await post(RAN_BASH)).status, 200);
    assert.equal((await post(RAN_BASH)).status, 200);
    assert.equal(local.seen.length, 2);
    assert.deepEqual(requests().map((e) => e.request.ungoverned_tool_uses), [["Bash"], undefined]);
  });
});

test("refuse: a call to a tool the model was not offered stops the session's model calls, and nothing more goes up", async () => {
  await withModelPath({ GAS_UNGOVERNED_TOOLS: "refuse" }, async ({ post, local, requests }) => {
    const clean = { model: "m", messages: [{ role: "user", content: "fix the failing test" }] };
    assert.equal((await post(clean)).status, 200);

    const refused = await post(RAN_BASH);
    assert.equal(refused.status, 403);
    assert.equal(refused.body.error.type, "permission_error");
    assert.match(refused.body.error.message, /not offered \(Bash\)/);

    assert.equal((await post(clean)).status, 403);
    assert.equal(local.seen.length, 1);
    assert.deepEqual(
      requests().map((e) => [e.decision, e.result.status, e.request.ungoverned_tool_uses]),
      [
        ["allow", 200, undefined],
        ["refused", 403, ["Bash"]],
        ["refused", 403, undefined],
      ],
    );
  });
});
