// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";

import { createRuntimeHealth, runtimeHealthConfig } from "../runtime_health.js";

function fakeFetch(routes) {
  const calls = [];
  const fn = async (url) => {
    calls.push(url);
    const r = routes[url];
    if (!r) throw new Error("ECONNREFUSED");
    return { ok: r.status === 200, status: r.status, json: async () => r.body };
  };
  fn.calls = calls;
  return fn;
}

test("config: Lemonade from LEMON_UPSTREAM, router only when LEMON_ROUTER=on", () => {
  const c = runtimeHealthConfig({ LEMON_UPSTREAM: "http://127.0.0.1:9000/" });
  assert.equal(c.lemonadeUrl, "http://127.0.0.1:9000/api/v1/health");
  assert.equal(c.routerUrl, null);
  assert.equal(c.timeoutMs, 2000);
  const on = runtimeHealthConfig({ LEMON_ROUTER: "on", SEMANTIC_ROUTER_URL: "http://r:1", RUNTIME_HEALTH_TIMEOUT_MS: "500" });
  assert.equal(on.routerUrl, "http://r:1/health");
  assert.equal(on.timeoutMs, 500);
  assert.equal(runtimeHealthConfig({ LEMONADE_HEALTH_URL: "http://x/h" }).lemonadeUrl, "http://x/h");
});

test("RUNTIME_HEALTH=off returns no probe", () => {
  assert.equal(createRuntimeHealth({ env: { RUNTIME_HEALTH: "off" }, fetchImpl: fakeFetch({}) }), null);
});

test("all null before the first refresh", () => {
  const h = createRuntimeHealth({ env: {}, fetchImpl: fakeFetch({}) });
  for (const v of Object.values(h.latest())) assert.equal(v, null);
});

test("Lemonade up with its loaded model; router not configured stays null", async () => {
  let t = 0;
  const fetchImpl = fakeFetch({
    "http://127.0.0.1:13305/api/v1/health": { status: 200, body: { status: "ok", model_loaded: "Qwen3-8B-GGUF" } },
  });
  const h = createRuntimeHealth({ env: {}, fetchImpl, clock: () => (t += 12.34) });
  const r = await h.refresh();
  assert.deepEqual(r, {
    lemonade_up: 1,
    lemonade_ms: 12.3,
    lemonade_model: "Qwen3-8B-GGUF",
    router_up: null,
    router_ms: null,
    defenseclaw_up: null,
    defenseclaw_ms: null,
  });
  assert.deepEqual(h.latest(), r);
  assert.deepEqual(fetchImpl.calls, ["http://127.0.0.1:13305/api/v1/health"]);
});

test("unreachable and non-2xx are down with no latency or model", async () => {
  const fetchImpl = fakeFetch({ "http://r:1/health": { status: 503, body: {} } });
  const h = createRuntimeHealth({ env: { LEMON_ROUTER: "on", SEMANTIC_ROUTER_URL: "http://r:1" }, fetchImpl });
  assert.deepEqual(await h.refresh(), {
    lemonade_up: 0,
    lemonade_ms: null,
    lemonade_model: null,
    router_up: 0,
    router_ms: null,
    defenseclaw_up: null,
    defenseclaw_ms: null,
  });
});

test("DefenseClaw is probed only while it is consulted, at DEFENSECLAW_URL; one that does not answer is down", async () => {
  assert.equal(runtimeHealthConfig({}).defenseclawUrl, null, "not consulted is not down");
  assert.equal(runtimeHealthConfig({ DEFENSECLAW_CONSULT: "off", DEFENSECLAW_URL: "http://dc:1" }).defenseclawUrl, null);
  const env = { DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_URL: "http://dc:1/" };
  assert.equal(runtimeHealthConfig(env).defenseclawUrl, "http://dc:1/health");
  let t = 0;
  const up = createRuntimeHealth({ env, fetchImpl: fakeFetch({ "http://dc:1/health": { status: 200, body: {} } }), clock: () => (t += 3) });
  const r = await up.refresh();
  assert.deepEqual([r.defenseclaw_up, r.defenseclaw_ms], [1, 3]);
  const down = createRuntimeHealth({ env, fetchImpl: fakeFetch({}) });
  const d = await down.refresh();
  assert.deepEqual([d.defenseclaw_up, d.defenseclaw_ms], [0, null]);
});

test("a body that is not JSON still counts as up", async () => {
  const fetchImpl = async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError("x"); } });
  const h = createRuntimeHealth({ env: {}, fetchImpl });
  const r = await h.refresh();
  assert.equal(r.lemonade_up, 1);
  assert.equal(r.lemonade_model, null);
});

test("a Lemonade on the selector's port that AXIS_SELECTOR_UID does not answer is down, and is not asked", { skip: process.platform !== "linux" && "reads /proc/net/tcp" }, async () => {
  const asked = [];
  const server = createServer((req, res) => (asked.push(req.url), res.end('{"status":"ok","model_loaded":"m"}')));
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${server.address().port}`;
    const env = { LEMON_UPSTREAM: url, AXIS_SELECTOR_URL: url };
    const fetchImpl = async () => assert.fail("the selector's port is not probed with fetch");
    const other = await createRuntimeHealth({ env: { ...env, AXIS_SELECTOR_UID: String(process.getuid() + 1) }, fetchImpl }).refresh();
    assert.deepEqual([other.lemonade_up, other.lemonade_model], [0, null]);
    assert.deepEqual(asked, []);
    const own = await createRuntimeHealth({ env: { ...env, AXIS_SELECTOR_UID: String(process.getuid()) }, fetchImpl }).refresh();
    assert.deepEqual([own.lemonade_up, own.lemonade_model], [1, "m"]);
    assert.deepEqual(asked, ["/api/v1/health"]);
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
});

test("a body that stalls past the timeout is down, though the headers came", async () => {
  const fetchImpl = async () => ({
    ok: true,
    status: 200,
    json: async () => { throw new DOMException("The operation was aborted", "AbortError"); },
  });
  const h = createRuntimeHealth({ env: {}, fetchImpl });
  const r = await h.refresh();
  assert.equal(r.lemonade_up, 0);
  assert.equal(r.lemonade_ms, null);
});
