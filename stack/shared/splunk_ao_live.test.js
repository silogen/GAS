// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Live turns over Agent Observability's REST API, against a fake of it.

import { test } from "node:test";
import assert from "node:assert/strict";

import { messageText, splunkAoLive, traceUuid } from "./splunk_ao_live.js";

const T = "c6d5e840a98fffbb9dd85de376bdc4b8";
const ROOT = "39d4588ac77f50c2";
const ns = (s) => BigInt(Math.round(s * 1e6)) * 1000n;
const root = (output) => ({
  traceId: T, spanId: ROOT, parentSpanId: null, name: "invoke_agent claude-code", startNs: ns(100), endNs: ns(103),
  attributes: {
    "gen_ai.input.messages": JSON.stringify([{ role: "user", content: "what is 2+2?" }]),
    ...(output ? { "gen_ai.output.messages": JSON.stringify([{ role: "assistant", content: output }]) } : {}),
  },
});

function fakeAo({ trace = null, visibleAfter = 0 } = {}) {
  const calls = [];
  const opened = new Set();
  let gets = 0;
  trace ??= (_n, id) => (opened.has(id) && gets > visibleAfter ? { is_complete: false, spans: [] } : null);
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const fetchImpl = async (url, init) => {
    const path = new URL(url).pathname;
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ method: init.method, path, body, key: init.headers["splunk-ao-api-key"] });
    if (path === "/v2/projects/paginated") return reply(200, { projects: [{ id: "p-other", name: "other" }, { id: "p-1", name: "e2e" }] });
    if (path === "/v2/projects/p-1/log_streams/search") return reply(200, { log_streams: [{ id: "s-1", name: "claude-code" }] });
    if (init.method === "POST" && path === "/v2/projects/p-1/traces") {
      const id = body.traces[0].id;
      if (opened.has(id)) {
        return reply(422, { detail: `Cannot ingest records with IDs that already exist: ${id}`, standard_error: { error_code: 2003 } });
      }
      opened.add(id);
      return reply(200, { traces_count: 1 });
    }
    if (init.method === "GET" && path.startsWith("/v2/projects/p-1/traces/")) {
      gets += 1;
      const t = trace(gets, path.split("/").at(-1));
      return t ? reply(200, t) : reply(404, { detail: "Trace not found" });
    }
    if (init.method === "PATCH") return reply(200, {});
    return reply(500, { detail: `unexpected ${init.method} ${path}` });
  };
  return { calls, fetchImpl };
}

const client = (fetchImpl) => splunkAoLive({
  consoleUrl: "https://ao.example/", apiKey: "k", project: "e2e", stream: "claude-code", fetchImpl, spanPollMs: 1, sleepImpl: async () => {},
});

test("a trace's REST id is its OTLP trace id with the UUID version and variant set, as Agent Observability makes it", () => {
  assert.equal(traceUuid(T), "c6d5e840-a98f-4fbb-9dd8-5de376bdc4b8");
  assert.equal(traceUuid("b69c4add5f528708086a9c19bbb56e04"), "b69c4add-5f52-4708-886a-9c19bbb56e04");
  assert.equal(messageText(JSON.stringify([{ role: "user", content: "hi" }])), "hi");
  assert.equal(messageText("not json"), null);
});

test("open: the turn's trace, by name in its project and Agent Stream, not complete, with its prompt and no answer, once it can be read back; opened again it is left as it is", async () => {
  const { calls, fetchImpl } = fakeAo({ visibleAfter: 2 });
  const live = client(fetchImpl);
  assert.equal(await live.open(root(null), "sess-1"), "opened");
  assert.equal(calls.filter((c) => c.method === "GET").length, 3, "waits until the trace is there: spans that come first make it, complete");
  assert.equal(await live.open(root(null), "sess-1"), "already open", "a resent page");
  const posts = calls.filter((c) => c.method === "POST" && c.path === "/v2/projects/p-1/traces");
  assert.equal(posts.length, 2);
  assert.deepEqual(posts[0].body, {
    log_stream_id: "s-1", session_external_id: "sess-1", is_complete: false, reliable: true,
    traces: [{ type: "trace", id: traceUuid(T), external_id: T, name: "invoke_agent claude-code", input: "what is 2+2?",
      created_at: new Date(100_000).toISOString() }],
  });
  assert.ok(calls.every((c) => c.key === "k"));
  assert.equal(calls.filter((c) => c.path === "/v2/projects/paginated").length, 1, "the project and stream are looked up once");

  const never = fakeAo({ visibleAfter: Infinity });
  await assert.rejects(client(never.fetchImpl).open(root(null), "sess-1"), /did not show trace/, "a trace that never shows leaves the page unsent");
  const made = fakeAo({ trace: () => ({ is_complete: true }) });
  assert.equal(await client(made.fetchImpl).open(root(null), "sess-1"), "complete", "spans already made it");
});

test("close: waits for the agent span to arrive, gives it its answer, then the trace, and closes it; a subagent's leaves the trace open", async () => {
  const spans = [{ id: "agent-1", external_id: ROOT, spans: [{ id: "chat-1", external_id: "b".repeat(16) }] }];
  const { calls, fetchImpl } = fakeAo({ trace: (n) => ({ is_complete: false, spans: n < 2 ? [] : spans }) });
  const live = client(fetchImpl);
  assert.equal(await live.close(root("4"), { closeTrace: true }), "closed");
  const patches = calls.filter((c) => c.method === "PATCH");
  assert.deepEqual(patches.map((c) => [c.path, c.body]), [
    ["/v2/projects/p-1/spans/agent-1", { log_stream_id: "s-1", span_id: "agent-1", output: "4", duration_ns: 3e9, reliable: true }],
    [`/v2/projects/p-1/traces/${traceUuid(T)}`, { log_stream_id: "s-1", trace_id: traceUuid(T), output: "4", duration_ns: 3e9, is_complete: true, reliable: true }],
  ], "the span before the trace: a complete trace takes no answer");
  assert.equal(calls.filter((c) => c.method === "GET").length, 2, "polled until the span was in");

  const sub = fakeAo({ trace: () => ({ is_complete: false, spans: [{ id: "x", external_id: "d".repeat(16), spans: [{ id: "agent-sub", external_id: ROOT }] }] }) });
  assert.equal(await client(sub.fetchImpl).close(root("done"), { closeTrace: false }), "closed");
  assert.deepEqual(sub.calls.filter((c) => c.method === "PATCH").map((c) => c.path), ["/v2/projects/p-1/spans/agent-sub"], "found nested, the trace left open");
});

test("close: a trace that is complete (sent over OTLP only, or closed before) or not there is left alone", async () => {
  for (const trace of [() => ({ is_complete: true, spans: [] }), () => null]) {
    const { calls, fetchImpl } = fakeAo({ trace });
    assert.equal(await client(fetchImpl).close(root("4"), { closeTrace: true }), "not open");
    assert.equal(calls.filter((c) => c.method === "PATCH").length, 0);
  }
});

test("a call that fails in passing is tried again; once one fails every try, no turn is opened for a minute and a close is tried once", async () => {
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  let answers = [503, 0, 429, 200];
  let tries = 0;
  const waits = [];
  const ok = fakeAo();
  const fetchImpl = async (url, init) => {
    tries += 1;
    const status = answers.length > 1 ? answers.shift() : answers[0];
    if (status === 0) throw new Error("socket hang up");
    return status === 200 ? ok.fetchImpl(url, init) : reply(status, { detail: "busy" });
  };
  const live = splunkAoLive({ consoleUrl: "https://ao.example", apiKey: "k", project: "e2e", stream: "claude-code", fetchImpl, sleepImpl: async (ms) => void waits.push(ms) });
  assert.equal(await live.open(root(null), "s"), "opened");
  assert.deepEqual(waits, [250, 500, 1000]);

  [answers, tries] = [[503], 0];
  const later = { ...root(null), traceId: "a".repeat(32) };
  await assert.rejects(live.open(later, "s"), /503/);
  assert.equal(tries, 4);
  await assert.rejects(live.open(later, "s"), /did not answer/);
  assert.equal(tries, 4, "not asked again");
  await assert.rejects(live.close(root("4"), { closeTrace: true }), /503/);
  assert.equal(tries, 5);
  answers = [200];
  await live.close(root("4"), { closeTrace: true, sent: false });
  assert.equal(await live.open(later, "s"), "opened", "a call it answers ends that");
});

test("a project and an Agent Stream past the first page of their lists are found; one on no page is named", async () => {
  const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const lists = { projects: [...Array(450).keys()].map((n) => ({ id: `p${n}`, name: `project-${n}` })), log_streams: [...Array(300).keys()].map((n) => ({ id: `s${n}`, name: `stream-${n}` })) };
  const asked = [];
  const ok = fakeAo();
  const fetchImpl = async (url, init) => {
    const u = new URL(url);
    const key = u.pathname.endsWith("/paginated") ? "projects" : u.pathname.endsWith("/search") ? "log_streams" : null;
    if (!key) {
      asked.push(u.pathname);
      return ok.fetchImpl(url.replace("/p449/", "/p-1/"), init);
    }
    const from = Number(key === "projects" ? u.searchParams.get("starting_token") : JSON.parse(init.body).starting_token);
    return reply(200, { [key]: lists[key].slice(from, from + 200), next_starting_token: from + 200 < lists[key].length ? from + 200 : null });
  };
  const named = (project, stream) => splunkAoLive({ consoleUrl: "https://ao.example", apiKey: "k", project, stream, fetchImpl, sleepImpl: async () => {} }).open(root(null), "s");
  assert.equal(await named("project-449", "stream-299"), "opened");
  assert.ok(asked[0].startsWith("/v2/projects/p449/"));
  await assert.rejects(named("project-450", "stream-1"), /no project project-450/);
  await assert.rejects(named("project-1", "stream-300"), /no Agent Stream stream-300/);
});
