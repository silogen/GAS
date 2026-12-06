// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a harness can make the provider do through the gateway's model path,
// under each GAS_UNGOVERNED_TOOLS mode. The proxy runs in this process in front
// of a stand-in Lemonade and a stand-in frontier that record what reaches them.

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createInferenceProxy } from "../server.js";
import { startFakeDefenseClaw } from "../../../shared/testing/fake_defenseclaw.js";

function recorder(reply) {
  const seen = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const entry = { path: req.url, headers: req.headers, body: body ? JSON.parse(body) : null };
      seen.push(entry);
      const answer = typeof reply === "function" ? reply(entry) : null;
      if (answer?.disconnect) {
        res.writeHead(200, { "content-type": answer.contentType });
        return res.write("partial reply", () => res.socket.end());
      }
      res.writeHead(answer?.status ?? 200, { "content-type": "application/json" });
      res.end(JSON.stringify(answer?.body ?? {
        type: "message",
        role: "assistant",
        content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn",
        usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, seen, url: `http://127.0.0.1:${server.address().port}` })),
  );
}

const close = (server) => new Promise((r) => server.close(r));

/** Production screens tool results with the DefenseClaw consult it requires
 *  (shared/gas_profile.js): a stand-in that allows everything. */
async function productionConsult() {
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  const dir = await mkdtemp(join(tmpdir(), "model-path-dc-"));
  await writeFile(join(dir, "dc.token"), dc.token);
  return {
    env: { DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_URL: dc.url, DEFENSECLAW_TOKEN_FILE: join(dir, "dc.token") },
    close: async () => {
      await dc.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

async function withModelPath(envOrFn, fn, { frontierReply, localReply } = {}) {
  const local = await recorder(localReply);
  const frontier = await recorder(frontierReply);
  const env = typeof envOrFn === "function" ? envOrFn(local) : envOrFn;
  const consult = env.GAS_PROFILE === "production" ? await productionConsult() : null;
  const events = [];
  let proxy;
  try {
    proxy = createInferenceProxy({
      env: {
        LEMON_UPSTREAM: local.url,
        LEMON_TRANSLATE_LOCAL: "0",
        FRONTIER_UPSTREAM: frontier.url,
        FRONTIER_AUTH_HEADER: "x-api-key",
        FRONTIER_AUTH_KEY: "gateway-frontier-key",
        FRONTIER_MODEL: "claude-opus-4-8",
        LLM_SESSION: "model-path",
        ...consult?.env,
        ...env,
      },
      sink: { emit: (e) => events.push(e), close: () => {} },
    });
  } catch (err) {
    await Promise.all([local.server, frontier.server].map(close));
    await consult?.close();
    throw err;
  }
  const server = http.createServer((req, res) =>
    proxy.handle(req, res).catch((err) => {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: String(err) }));
    }),
  );
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const send = (method, path, body, headers = {}) =>
    new Promise((resolve, reject) => {
      const data = body === undefined ? undefined : Buffer.isBuffer(body) ? body : JSON.stringify(body);
      const req = http.request(
        {
          host: "127.0.0.1",
          port: server.address().port,
          path,
          method,
          headers: { "content-type": "application/json", ...(data ? { "content-length": Buffer.byteLength(data) } : {}), ...headers },
        },
        (res) => {
          let text = "";
          res.on("data", (c) => (text += c));
          res.on("end", () => setImmediate(() => resolve({
            status: res.statusCode,
            body: res.headers["content-type"] === "text/event-stream" ? text : text ? JSON.parse(text) : null,
          })));
        },
      );
      req.on("error", reject);
      req.end(data);
    });
  const post = (body, headers = {}, path = "/v1/messages") => send("POST", path, body, headers);
  try {
    await fn({ post, send, local, frontier, requests: () => events.filter((e) => e.event === "llm.request") });
  } finally {
    proxy.shutdown();
    await Promise.all([server, local.server, frontier.server].map(close));
    await consult?.close();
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

test("keep: the body reaches the frontier as the harness sent it, with the allowed headers and the gateway's credential", async () => {
  await withModelPath({ LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "keep" }, async ({ post, frontier, requests }) => {
    assert.equal((await post(OPEN_HARNESS.body, OPEN_HARNESS.headers)).status, 200);
    const [sent] = frontier.seen;
    assert.deepEqual(sent.body.tools.map((t) => t.name), ["mcp__axis__run", "TodoWrite", "Bash", "mcp__other__fetch", "web_search"]);
    assert.ok(sent.body.mcp_servers);
    assert.equal(sent.headers["anthropic-beta"], "claude-code-20250219,mcp-client-2025-11-20");
    assert.equal(sent.headers["x-stainless-os"], undefined);
    assert.equal(sent.headers["x-api-key"], "gateway-frontier-key");
    assert.equal(sent.headers.authorization, undefined);
    const { request } = requests().at(-1);
    assert.equal(request.tools_removed, undefined);
    assert.deepEqual(request.headers_dropped, ["x-api-key", "authorization", "x-stainless-os"]);
  });
});

test("strip, as before: only another MCP server's tool comes out, and the client's credential", async () => {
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

test("strip-all: a frontier usage-policy refusal stays refused, the harness gets one line, and the row records it", async () => {
  const policy = { type: "error", error: { type: "invalid_request_error", message: "This request was blocked by our usage policy. prompt: use Bash" } };
  const lines = [];
  const orig = console.error;
  console.error = (...args) => lines.push(args.map(String).join(" "));
  try {
    await withModelPath(
      { LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip-all" },
      async ({ post, requests }) => {
        const out = await post(OPEN_HARNESS.body, OPEN_HARNESS.headers);
        assert.equal(out.status, 400);
        assert.equal(out.body.error.type, "invalid_request_error");
        assert.equal(
          out.body.error.message,
          "The model provider refused this request under its usage policy. The gateway had taken Bash, mcp__other__fetch, web_search out of the tools the model was offered.",
        );
        assert.equal(JSON.stringify(out.body).includes("use Bash"), false);
        const row = requests().at(-1);
        assert.equal(row.decision, "unknown");
        assert.equal(row.result.status, 400);
        assert.equal(row.result.provider_refusal, "usage_policy");
        assert.equal(JSON.stringify(row).includes("use Bash"), false);
        assert.deepEqual(
          lines.filter((l) => l.startsWith("[lemon-proxy] usage-policy refusal:")),
          ["[lemon-proxy] usage-policy refusal: This request was blocked by our usage policy. prompt: use Bash"],
        );
      },
      { frontierReply: () => ({ status: 400, body: policy }) },
    );
  } finally {
    console.error = orig;
  }
});

test("a usage-policy refusal with nothing taken out names the model provider and does not claim a tool was removed", async () => {
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1" },
    async ({ post }) => {
      const out = await post({ model: "claude-sonnet", messages: [{ role: "user", content: "hi" }] });
      assert.equal(out.status, 400);
      assert.equal(out.body.error.message, "The model provider refused this request under its usage policy.");
    },
    { frontierReply: () => ({ status: 400, body: { error: { message: "usage-policy violation" } } }) },
  );
});

test("a frontier 400 that is not a usage policy is handed on as it came, with no provider_refusal", async () => {
  const other = { type: "error", error: { type: "invalid_request_error", message: "model not found" } };
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip-all" },
    async ({ post, requests }) => {
      const out = await post(OPEN_HARNESS.body, OPEN_HARNESS.headers);
      assert.equal(out.status, 400);
      assert.equal(out.body.error.message, "model not found");
      assert.equal(requests().at(-1).result.provider_refusal, undefined);
    },
    { frontierReply: () => ({ status: 400, body: other }) },
  );
});

test("a 429 whose message mentions a usage policy is handed on as it came, with no provider_refusal", async () => {
  const limited = { type: "error", error: { type: "rate_limit_error", message: "slow down; see the usage policy" } };
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip-all" },
    async ({ post, requests }) => {
      const out = await post(OPEN_HARNESS.body, OPEN_HARNESS.headers);
      assert.equal(out.status, 429);
      assert.deepEqual(out.body, limited);
      assert.equal(requests().at(-1).result.provider_refusal, undefined);
    },
    { frontierReply: () => ({ status: 429, body: limited }) },
  );
});

test("a 400 that mentions a usage policy outside the provider's message is handed on as it came", async () => {
  const other = {
    type: "error",
    error: { type: "invalid_request_error", message: "model not found" },
    prompt: "explain your usage policy",
  };
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: "strip-all" },
    async ({ post, requests }) => {
      const out = await post(OPEN_HARNESS.body, OPEN_HARNESS.headers);
      assert.equal(out.status, 400);
      assert.deepEqual(out.body, other);
      assert.equal(requests().at(-1).result.provider_refusal, undefined);
    },
    { frontierReply: () => ({ status: 400, body: other }) },
  );
});

test("a 400 whose top-level message is a usage policy is the same refusal, and the gateway log keeps that message clipped", async () => {
  const message = `${"x".repeat(450)} usage policy`;
  const lines = [];
  const orig = console.error;
  console.error = (...args) => lines.push(args.map(String).join(" "));
  try {
    await withModelPath(
      { LEMON_FORCE_FRONTIER: "1" },
      async ({ post, requests }) => {
        const out = await post({ model: "claude-sonnet", messages: [{ role: "user", content: "hi" }] });
        assert.equal(out.status, 400);
        assert.equal(out.body.error.message, "The model provider refused this request under its usage policy.");
        assert.equal(JSON.stringify(out.body).includes("x".repeat(40)), false);
        const row = requests().at(-1);
        assert.equal(row.result.provider_refusal, "usage_policy");
        assert.equal(JSON.stringify(row).includes("x".repeat(40)), false);
        assert.deepEqual(lines, [`[lemon-proxy] usage-policy refusal: ${message.slice(0, 400)}...`]);
      },
      { frontierReply: () => ({ status: 400, body: { message } }) },
    );
  } finally {
    console.error = orig;
  }
});

// Production enforces harness qualification: a call whose User-Agent names no
// pinned release (stack/harness/releases.json) is refused before anything else.
const PINNED_CLAUDE = { "user-agent": "claude-cli/2.1.317 (external, sdk-cli)" };

test("GAS_PROFILE=production: the proxy with nothing to read tool results does not start", async () => {
  await assert.rejects(
    withModelPath({ GAS_PROFILE: "production", AXIS_SESSION: "model-path", DEFENSECLAW_CONSULT: "off" }, async () => assert.fail("started")),
    /GAS_INGRESS=on, but nothing would read tool results/,
  );
});

test("the proxy with nothing to read tool results refuses before it opens its ledger", async () => {
  const dir = await mkdtemp(join(tmpdir(), "model-path-ingress-"));
  try {
    const env = { AXIS_SESSION: "model-path", AUDIT_DB: join(dir, "audit.db"), GAS_INGRESS: "on", DEFENSECLAW_CONSULT: "off" };
    assert.throws(() => createInferenceProxy({ env }), /GAS_INGRESS=on, but nothing would read tool results/);
    assert.equal(existsSync(env.AUDIT_DB), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("GAS_PROFILE=production with nothing set is strip-all: the frontier gets only the gateway's tools and the gateway's key", async () => {
  await withModelPath({ GAS_PROFILE: "production", AXIS_SESSION: "model-path", LEMON_FORCE_FRONTIER: "1" }, async ({ post, frontier, requests }) => {
    assert.equal((await post(OPEN_HARNESS.body, { ...OPEN_HARNESS.headers, ...PINNED_CLAUDE })).status, 200);
    const [sent] = frontier.seen;
    assert.deepEqual(sent.body.tools.map((t) => t.name), ["mcp__axis__run", "TodoWrite"]);
    assert.equal("mcp_servers" in sent.body, false);
    assert.equal(sent.headers["x-api-key"], "gateway-frontier-key");
    assert.equal(sent.headers.authorization, undefined);
    assert.equal(sent.headers["anthropic-beta"], "claude-code-20250219");
    const { request, decision } = requests().at(-1);
    assert.equal(decision, "allow");
    assert.deepEqual(request.tools_removed, ["Bash", "mcp__other__fetch", "web_search"]);
    assert.deepEqual(request.fields_removed, ["mcp_servers", "container"]);
    assert.deepEqual(request.betas_removed, ["mcp-client-2025-11-20"]);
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

// The client's credentials, under the names #115 found and under others a
// deny-list of names would miss.
const CLIENT_CREDENTIALS = {
  authorization: "Bearer client-token",
  "x-api-key": "client-key",
  "proxy-authorization": "Basic Y2xpZW50",
  cookie: "session=client-cookie",
  "x-litellm-api-key": "client-litellm-key",
  "x-goog-api-key": "client-google-key",
  "api-key": "client-azure-key",
  "x-client-token": "client-custom-token",
};
const ALLOWED = { "anthropic-version": "2023-06-01", "openai-beta": "responses=v1", "user-agent": "claude-cli/2.1.121" };

test("in every mode, no upstream gets the client's credentials, under any name: the frontier, Lemonade and a passed-through count_tokens", async () => {
  for (const mode of ["keep", "strip", "strip-all", "refuse"]) {
    for (const force of ["1", "0"]) {
      await withModelPath({ GAS_UNGOVERNED_TOOLS: mode, LEMON_FORCE_FRONTIER: force }, async ({ post, local, frontier }) => {
        const body = { model: "m", messages: [{ role: "user", content: "hi" }] };
        const headers = { ...CLIENT_CREDENTIALS, ...ALLOWED, "x-stainless-os": "Linux" };
        assert.equal((await post(body, headers)).status, 200, mode);
        assert.equal((await post({ model: "m", messages: [] }, headers, "/v1/messages/count_tokens")).status, 200, mode);
        assert.equal((await post({ model: "m", input: "hi" }, headers, "/v1/responses")).status, 404, mode);
        const seen = [...frontier.seen, ...local.seen];
        assert.deepEqual(seen.map((s) => s.path).sort(), ["/v1/messages", "/v1/messages/count_tokens"], mode);
        assert.equal(frontier.seen.length, force === "1" ? 1 : 0, mode);
        for (const { path, headers: got } of seen) {
          const where = `${mode} ${force} ${path}`;
          for (const [name, value] of Object.entries(CLIENT_CREDENTIALS)) assert.notEqual(got[name], value, `${where} ${name}`);
          assert.doesNotMatch(JSON.stringify(got), /client-/, where);
          assert.equal(got["x-stainless-os"], undefined, where);
          assert.equal(got["anthropic-version"], "2023-06-01", where);
          assert.equal(got["user-agent"], "claude-cli/2.1.121", where);
        }
        for (const { headers: got } of local.seen) assert.equal(got["openai-beta"], "responses=v1", mode);
        for (const { headers: got } of frontier.seen) {
          assert.equal(got["openai-beta"], undefined, mode);
          assert.equal(got["x-api-key"], "gateway-frontier-key", mode);
        }
      });
    }
  }
});

test("headers_dropped names each header that stayed behind once per session, never its value", async () => {
  await withModelPath({}, async ({ post, requests }) => {
    const body = { model: "m", messages: [{ role: "user", content: "hi" }] };
    await post(body, { cookie: "session=client-cookie", "x-stainless-os": "Linux" });
    await post(body, { cookie: "session=client-cookie", "x-stainless-os": "Linux", "x-new": "1" });
    const [first, second] = requests().map((e) => e.request.headers_dropped);
    assert.deepEqual(first, ["cookie", "x-stainless-os"]);
    assert.deepEqual(second, ["x-new"]);
    assert.doesNotMatch(JSON.stringify(requests()), /client-cookie/);
  });
});

test("GAS_FORWARD_HEADERS adds a name to the allow-list, and refuses a credential's or one the proxy sets", async () => {
  await withModelPath({ LEMON_FORCE_FRONTIER: "1", GAS_FORWARD_HEADERS: " X-Request-Origin , x-stainless-os" }, async ({ post, frontier, requests }) => {
    await post({ model: "m", messages: [{ role: "user", content: "hi" }] }, { "x-request-origin": "desk", "x-stainless-os": "Linux", cookie: "c=1" });
    assert.equal(frontier.seen[0].headers["x-request-origin"], "desk");
    assert.equal(frontier.seen[0].headers["x-stainless-os"], "Linux");
    assert.equal(frontier.seen[0].headers.cookie, undefined);
    assert.deepEqual(requests().at(-1).request.headers_dropped, ["cookie"]);
  });
  for (const value of ["cookie", "Authorization", "x-litellm-api-key", "x-client-token", "x-session-id", "ocp-apim-subscription-key", "host", "content-length", "bad header"]) {
    assert.throws(() => createInferenceProxy({ env: { GAS_FORWARD_HEADERS: value, FRONTIER_AUTH_HEADER: "Ocp-Apim-Subscription-Key" }, sink: { emit() {}, close() {} } }), /GAS_FORWARD_HEADERS refused/, value);
  }
});

test("GAS_SSE_PING_MS takes a whole number of ms, 0 for no ping", () => {
  for (const value of ["1.5", "-1", "soon"]) {
    assert.throws(() => createInferenceProxy({ env: { GAS_SSE_PING_MS: value }, sink: { emit() {}, close() {} } }), /GAS_SSE_PING_MS/, value);
  }
  assert.equal(createInferenceProxy({ env: {}, sink: { emit() {}, close() {} } }).cfg.ssePingMs, 15_000);
  assert.equal(createInferenceProxy({ env: { GAS_SSE_PING_MS: "0" }, sink: { emit() {}, close() {} } }).cfg.ssePingMs, 0);
});

test("in every mode, keep included: a model call the gateway cannot govern, such as the Responses API, is refused and recorded, not passed through", async () => {
  for (const mode of ["keep", "strip", "strip-all", "refuse"]) {
    await withModelPath({ LEMON_FORCE_FRONTIER: "1", GAS_UNGOVERNED_TOOLS: mode }, async ({ post, send, local, frontier, requests }) => {
      const codex = { model: "gpt-5", input: "run ls -la", tools: [{ type: "function", name: "shell" }] };
      const refused = await post(codex, CLIENT_CREDENTIALS, "/v1/responses");
      assert.equal(refused.status, 404, mode);
      assert.equal(refused.body.error.type, "not_found_error", mode);
      assert.match(refused.body.error.message, /\/v1\/messages and \/v1\/chat\/completions only; POST \/v1\/responses is not forwarded/, mode);
      assert.doesNotMatch(refused.body.error.message, /GAS_UNGOVERNED_TOOLS/, mode);
      assert.equal((await post({ model_name: "x" }, {}, "/api/v1/pull")).status, 404, mode);
      assert.equal((await send("DELETE", "/api/v1/delete", { model_name: "x" })).status, 404, mode);
      assert.deepEqual([...local.seen, ...frontier.seen], [], mode);
      assert.deepEqual(
        requests().map((e) => [e.decision, e.result.status, e.request.endpoint]),
        [
          ["block", 404, "/v1/responses"],
          ["block", 404, "/api/v1/pull"],
          ["block", 404, "/api/v1/delete"],
        ],
        mode,
      );

      // What the gateway governs still goes up, and so do reads and count_tokens.
      assert.equal((await post({ model: "m", messages: [{ role: "user", content: "hi" }] })).status, 200, mode);
      assert.equal((await post({ model: "m", messages: [] }, {}, "/v1/messages/count_tokens")).status, 200, mode);
      assert.equal((await send("GET", "/v1/models")).status, 200, mode);
      assert.deepEqual(frontier.seen.map((s) => s.path), ["/v1/messages"], mode);
      assert.deepEqual(local.seen.map((s) => s.path), ["/v1/messages/count_tokens", "/v1/models"], mode);
    });
  }
});

test("a refused request retried in the same turn is answered the same and recorded once; another request or a new turn is recorded", async () => {
  await withModelPath({ LEMON_FORCE_FRONTIER: "1" }, async ({ post, send, requests }) => {
    const codex = { model: "gpt-5", input: "run ls -la", tools: [{ type: "function", name: "shell" }] };
    const answers = [];
    for (let i = 0; i < 5; i++) answers.push(await post(codex, CLIENT_CREDENTIALS, "/v1/responses"));
    assert.deepEqual(answers.map((a) => a.status), [404, 404, 404, 404, 404]);
    assert.equal(new Set(answers.map((a) => a.body.error.message)).size, 1);
    const blocks = () => requests().filter((e) => e.decision === "block").map((e) => e.request.endpoint);
    assert.deepEqual(blocks(), ["/v1/responses"]);

    await post({ ...codex, input: "now run pwd" }, CLIENT_CREDENTIALS, "/v1/responses");
    await send("DELETE", "/api/v1/delete", { model_name: "x" });
    await send("DELETE", "/api/v1/delete", { model_name: "x" });
    await post(Buffer.from("{not json"), {}, "/api/v1/pull");
    await post(Buffer.from("{not json"), {}, "/api/v1/pull");
    await post(Buffer.from("{other bytes"), {}, "/api/v1/pull");
    assert.deepEqual(blocks(), ["/v1/responses", "/v1/responses", "/api/v1/delete", "/api/v1/pull", "/api/v1/pull"]);
    await post(Buffer.from('{"model_name":"x"}'), {}, "/api/v1/load");
    await post(Buffer.from('{"model_name":"x"}'), {}, "/api/v1/load");
    await post(Buffer.from('{ "model_name": "x" }'), {}, "/api/v1/load");
    assert.equal(blocks().filter((e) => e === "/api/v1/load").length, 2, "the same value spaced otherwise is other bytes");
    await send("DELETE", "/api/v1/delete?model_name=a", {});
    await send("DELETE", "/api/v1/delete?model_name=a", {});
    await send("DELETE", "/api/v1/delete?model_name=b", {});
    assert.equal(blocks().length, 9, "another query is another request");

    await send("DELETE", "/api/v1/delete", { input: "same", model_name: "a" });
    await send("DELETE", "/api/v1/delete", { input: "same", model_name: "b" });
    await post({ ...codex, model: "gpt-5-mini" }, CLIENT_CREDENTIALS, "/v1/responses");
    await post({ ...codex, tools: [{ type: "function", name: "apply_patch" }] }, CLIENT_CREDENTIALS, "/v1/responses");
    assert.equal(blocks().length, 13, "bodies that differ only outside the conversation are other requests");

    assert.equal((await post({ model: "m", messages: [{ role: "user", content: "hi" }] })).status, 200);
    await post(codex, CLIENT_CREDENTIALS, "/v1/responses");
    assert.equal(blocks().length, 14, "the same request in a later turn is recorded again");
  });
});

test("FRONTIER_AUTH_HEADER names the gateway's credential; the client's copy of it and its others stay behind", async () => {
  await withModelPath(
    { LEMON_FORCE_FRONTIER: "1", FRONTIER_AUTH_HEADER: "Ocp-Apim-Subscription-Key", FRONTIER_AUTH_KEY: "gateway-subscription-key" },
    async ({ post, frontier }) => {
      const body = { model: "m", messages: [{ role: "user", content: "hi" }] };
      await post(body, { ...CLIENT_CREDENTIALS, "ocp-apim-subscription-key": "client-subscription-key" });
      const { headers } = frontier.seen[0];
      assert.equal(headers["ocp-apim-subscription-key"], "gateway-subscription-key");
      for (const name of Object.keys(CLIENT_CREDENTIALS)) assert.equal(headers[name], undefined, name);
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

test("GAS_PROFILE=production with nothing set records a call to a tool the model was not offered, and refuses nothing", async () => {
  await withModelPath({ GAS_PROFILE: "production", AXIS_SESSION: "model-path" }, async ({ post, local, requests }) => {
    assert.equal((await post(RAN_BASH, PINNED_CLAUDE)).status, 200);
    assert.equal((await post(RAN_BASH, PINNED_CLAUDE)).status, 200);
    assert.equal(local.seen.length, 2);
    assert.deepEqual(
      requests().map((e) => [e.decision, e.request.ungoverned_tool_uses]),
      [
        ["allow", ["Bash"]],
        ["allow", undefined],
      ],
    );
  });
});

test("refuse: a call to a tool the model was not offered stops the session's model calls, and nothing more goes up", async () => {
  await withModelPath({ GAS_UNGOVERNED_TOOLS: "refuse" }, async ({ post, local, requests }) => {
    const clean = { model: "m", messages: [{ role: "user", content: "fix the failing test" }] };
    assert.equal((await post(clean)).status, 200);

    const refused = await post(RAN_BASH);
    assert.equal(refused.status, 400);
    assert.equal(refused.body.error.type, "invalid_request_error");
    assert.match(refused.body.error.message, /not offered \(Bash\)/);

    assert.equal((await post(clean)).status, 400);
    assert.equal(local.seen.length, 1);
    assert.deepEqual(
      requests().map((e) => [e.decision, e.result.status, e.request.ungoverned_tool_uses]),
      [
        ["allow", 200, undefined],
        ["refused", 400, ["Bash"]],
        ["refused", 400, undefined],
      ],
    );
  });
});

test("a local model on the selector's port gets the conversation only while AXIS_SELECTOR_UID answers it", { skip: process.platform !== "linux" && "reads /proc/net/tcp" }, async () => {
  const body = { model: "m", messages: [{ role: "user", content: "secret plan" }] };
  const other = String(process.getuid() + 1);
  await withModelPath((local) => ({ AXIS_SELECTOR_URL: local.url, AXIS_SELECTOR_UID: other }), async ({ post, local, frontier }) => {
    const refused = await post(body);
    assert.equal(refused.status, 502);
    assert.match(refused.body.error.message, new RegExp(`answered by uid ${process.getuid()}, not AXIS_SELECTOR_UID=${other}`));
    assert.deepEqual([...local.seen, ...frontier.seen], []);
  });
  await withModelPath((local) => ({ AXIS_SELECTOR_URL: local.url, AXIS_SELECTOR_UID: String(process.getuid()) }), async ({ post, local }) => {
    assert.equal((await post(body)).status, 200);
    assert.equal(local.seen.length, 1);
    assert.equal(local.seen[0].body.messages[0].content, "secret plan");
  });
});

test("a disconnected UID-checked model is not reported as a successful translated reply", { skip: process.platform !== "linux" && "reads /proc/net/tcp" }, async () => {
  const body = { model: "m", messages: [{ role: "user", content: "hello" }] };
  await withModelPath(
    ({ url }) => ({ AXIS_SELECTOR_URL: url, AXIS_SELECTOR_UID: String(process.getuid()), LEMON_TRANSLATE_LOCAL: "1" }),
    async ({ post, requests }) => {
      const json = await post(body);
      assert.equal(json.status, 502);
      assert.equal(json.body.type, "error");
      const sse = await post({ ...body, stream: true });
      assert.equal(sse.status, 200, "SSE headers were already sent");
      assert.match(sse.body, /^event: error$/m);
      assert.doesNotMatch(sse.body, /message_stop|end_turn/);
      assert.deepEqual(requests().map((e) => e.decision), ["unknown", "unknown"]);
    },
    { localReply: ({ body: req }) => ({ disconnect: true, contentType: req.stream ? "text/event-stream" : "application/json" }) },
  );
});
