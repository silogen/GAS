// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// WebSearch through the unified gateway (gateway/web_search.js): an MCP client
// calls web_search on the gateway's /mcp, the gateway checks the query and
// sends it to a stand-in search provider in Brave's shape, and DefenseClaw (a
// stand-in) judges what would leave. The turn's catalog row comes from a model
// request classified by keyword, as in production.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway } from "./unified_server.js";
import { createWebSearch } from "./web_search.js";
import { startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";

const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);
const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
const AWS_KEY = ["AKIA", "IOSFODNN7", "EXAMPLE"].join("");
const RESEARCH = "research the documentation for asyncio";
const INVESTIGATE = "read the logs and inspect the trace";

const ANSWER = {
  type: "search",
  web: {
    results: [
      { title: "asyncio — Asynchronous I/O", url: "https://docs.python.org/3/library/asyncio.html", description: "asyncio is a library to write concurrent code." },
      { title: "Plain http", url: "http://insecure.example/page", description: "dropped" },
    ],
  },
  summarizer: { key: "abc" },
};
const FIRST_RESULT = "1. asyncio — Asynchronous I/O\n   https://docs.python.org/3/library/asyncio.html\n   asyncio is a library to write concurrent code.";

async function waitFor(pred, ms = 5000) {
  const end = Date.now() + ms;
  while (!(await pred())) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 20));
  }
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));
}

async function startModel() {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ type: "message", role: "assistant", content: [{ type: "text", text: "ok" }], stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 } }));
    });
  });
  return { server, url: `http://127.0.0.1:${await listen(server)}` };
}

// A stand-in provider: records each request and answers with answer(req).
async function startProvider(answer = () => ({ body: ANSWER })) {
  const seen = [];
  const server = createServer((req, res) => {
    seen.push({ url: req.url, headers: req.headers });
    const { status = 200, body = {}, headers = {} } = answer(req);
    res.writeHead(status, { "content-type": "application/json", ...headers });
    res.end(JSON.stringify(body));
  });
  const port = await listen(server);
  return { server, seen, host: `127.0.0.1:${port}`, url: `http://127.0.0.1:${port}/res/v1/web/search` };
}

function catalogFor(search) {
  return {
    source: "test",
    rows: [
      { role_id: 0, label: "Investigation", description: "Read logs.", envelope: "ReadOnly", project: "local", approval: "allow", egress: [] },
      { role_id: 1, label: "Research", description: "Background reading.", envelope: "ReadOnly", project: "local", approval: "allow", egress: search ? [search] : [] },
    ],
  };
}

/** The user's turn, then each tool call [{ id, tool, text }] and its result. */
function conversation(userText, calls = []) {
  const messages = [{ role: "user", content: userText }];
  for (const c of calls) {
    messages.push({ role: "assistant", content: [{ type: "tool_use", id: c.id, name: c.tool, input: {} }] });
    messages.push({ role: "user", content: [{ type: "tool_result", tool_use_id: c.id, content: c.text }] });
  }
  return { messages };
}

async function withSearch(fn, { queries = "allow", limits = null, approver: withApprover = false, key = true, search = true, catalog = null, answer, env: extra = {} } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "websearch-"));
  const held = {};
  try {
    const dc = (held.dc = await startFakeDefenseClaw({ mode: "enforce" }));
    const tokenFile = join(dir, "dc.token");
    await writeFile(tokenFile, dc.token);
    const model = (held.model = await startModel());
    const provider = (held.provider = await startProvider(answer));
    const item = { audience: "search", provider: provider.url, format: "brave", queries, ...(limits ? { limits } : {}) };
    const catalogPath = join(dir, "catalog.json");
    // Staging, on by default, runs only under a catalog at schema_version 3.
    await writeFile(catalogPath, JSON.stringify({ schema_version: 3, ...(catalog ? catalog(item) : catalogFor(search ? item : null)) }));
    const keyFile = join(dir, "search.key");
    await writeFile(keyFile, "test-search-key\n");
    const env = {
      AUDIT_DB: join(dir, "audit.db"),
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: `websearch-${randomUUID().slice(0, 8)}`,
      AXIS_USER: "alice",
      AXIS_CATALOG: catalogPath,
      GAS_POLICY_ENGINES: "none",
      GAS_SELECTOR: "keyword",
      LEMON_UPSTREAM: model.url,
      LEMON_TRANSLATE_LOCAL: "0",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GAS_INGRESS: "on",
      DEFENSECLAW_CONSULT: "enforce",
      DEFENSECLAW_CONSULT_FAIL: "closed",
      DEFENSECLAW_URL: dc.url,
      DEFENSECLAW_TOKEN_FILE: tokenFile,
      GATEWAY_MCP_TOKEN: "test-token",
      ...(key ? { GAS_WEBSEARCH_KEY_FILE: keyFile } : {}),
      ...extra,
    };
    let admin = null;
    if (withApprover) {
      const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
      held.approver = await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 30 });
      env.APPROVER_GATEWAY_SOCKET = sockets.gateway;
      admin = (msg) => requestOnce(sockets.admin, { approver: "bob", ...msg });
    }
    const gw = (held.gw = createUnifiedGateway({ env, exec: okExec }));
    const port = await listen(gw.httpServer);
    const client = (held.client = new Client({ name: "websearch-test", version: "0.1.0" }));
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), { requestInit: { headers: { Authorization: "Bearer test-token" } } }),
    );
    const searchFor = (query, args = {}) => client.callTool({ name: "web_search", arguments: { query, ...args } });
    const text = (res) => res.content.map((b) => b.text).join("");
    const rows = (event) => {
      const db = new Database(env.AUDIT_DB, { readonly: true });
      const out = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
      db.close();
      return out;
    };
    const turn = async (prompt, calls) => {
      const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "m", max_tokens: 16, ...conversation(prompt, calls) }),
      });
      await res.text();
      return res.status;
    };
    await fn({ gw, client, search: searchFor, text, rows, turn, provider, dc, admin });
  } finally {
    await held.client?.close().catch(() => {});
    if (held.gw) {
      await new Promise((r) => held.gw.httpServer.close(r));
      await held.gw.close();
    }
    await held.approver?.close();
    await held.dc?.close();
    held.model?.server.close();
    held.provider?.server.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const offersSearch = async (client) => (await client.listTools()).tools.some((t) => t.name === "web_search");

test("web_search is offered only when a catalog row names a search provider and the gateway holds its key", async () => {
  await withSearch(async ({ client }) => assert.equal(await offersSearch(client), true));
  await withSearch(async ({ client }) => assert.equal(await offersSearch(client), false), { key: false });
  await withSearch(async ({ client }) => assert.equal(await offersSearch(client), false), { search: false });
});

test("GAS_UNGOVERNED_TOOLS=strip-all: the model is offered web_search where the gateway serves it, and not where it does not", async () => {
  for (const key of [true, false]) {
    await withSearch(
      async ({ gw, client, rows }) => {
        assert.equal(await offersSearch(client), key);
        const res = await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            model: "m",
            max_tokens: 16,
            tools: ["mcp__axis__run", "mcp__axis__web_search"].map((name) => ({ name, input_schema: { type: "object" } })),
            ...conversation(RESEARCH),
          }),
        });
        await res.text();
        assert.equal(res.status, 200);
        assert.deepEqual(rows("llm.request").at(-1).request.tools_removed ?? [], key ? [] : ["mcp__axis__web_search"]);
      },
      { key, env: { GAS_UNGOVERNED_TOOLS: "strip-all" } },
    );
  }
});

test("a query from an untainted research turn goes to the provider with the gateway's key, and only its web results come back", async () => {
  await withSearch(async ({ search, text, rows, turn, provider }) => {
    assert.equal(await turn(RESEARCH), 200);
    const res = await search("asyncio gather timeout");
    assert.ok(!res.isError);
    assert.equal(text(res), FIRST_RESULT);

    assert.equal(provider.seen.length, 1);
    const sent = provider.seen[0];
    const params = new URL(sent.url, "http://stand-in").searchParams;
    assert.deepEqual([params.get("q"), params.get("count"), params.get("result_filter")], ["asyncio gather timeout", "10", "web"]);
    assert.equal(sent.headers["x-subscription-token"], "test-search-key");
    assert.equal(sent.headers.cookie, undefined);
    assert.equal(sent.headers.authorization, undefined);

    const [intent] = rows("axis.search.intent");
    const [done] = rows("axis.search");
    assert.equal(intent.search.decision, "admitted");
    assert.ok(intent.search.lease_id);
    assert.deepEqual(
      [done.search.decision, done.search.lease_id, done.search.provider, done.search.results, done.search.urls],
      ["sent", intent.search.lease_id, provider.host, 1, ["https://docs.python.org/3/library/asyncio.html"]],
    );
    assert.deepEqual([done.search.dropped, done.search.ignored_fields], [{ not_https: 1 }, ["summarizer"]]);
    assert.equal(done.search.query_redacted, "asyncio gather timeout");
    assert.match(done.search.query_digest, /^sha256:/);
    assert.match(done.search.result_digest, /^sha256:/);
    assert.doesNotMatch(JSON.stringify(done), /concurrent code/, "the ledger keeps the results' links and digest, not their text");
  });
});

test("a query goes to the least privileged row whose own limits take it: a row whose query_chars it passes is passed over, not chosen and refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "websearch-route-"));
  try {
    const path = join(dir, "jev.json");
    const noul = { Investigation: 0.1, Brief: 0.9, Deep: 0.95 };
    await writeFile(path, JSON.stringify({ live: false, threshold: 0.7, questions: Object.fromEntries(Object.entries(noul).map(([k, v]) => [k, { noul: v }])) }));
    const catalog = (item) => ({
      source: "test",
      rows: [
        { role_id: 0, label: "Investigation", description: "Read logs.", envelope: "ReadOnly", project: "local", approval: "allow", egress: [] },
        { role_id: 1, label: "Brief", description: "Look things up.", envelope: "ReadOnly", project: "local", approval: "allow", egress: [{ ...item, limits: { query_chars: 20 } }] },
        { role_id: 2, label: "Deep", description: "Dig into things.", envelope: "ExecuteLocal", project: "local", approval: "allow", egress: [item] },
      ],
    });
    await withSearch(async ({ search, text, rows, turn, provider }) => {
      await turn("look up and dig into asyncio");
      assert.equal((await search("asyncio gather")).isError ?? false, false);
      assert.deepEqual(rows("axis.search").at(-1).search.route, { by: "routed", label: "Brief" }, "a short query: the ReadOnly row");
      assert.equal((await search("asyncio gather timeout cancellation")).isError ?? false, false);
      assert.deepEqual(rows("axis.search").at(-1).search.route, { by: "turn", label: "Deep" }, "past Brief's query_chars: the row that takes it");
      assert.equal(provider.seen.length, 2);
      const named = await search("asyncio gather timeout cancellation", { authority: "Brief" });
      assert.equal(named.isError, true, "a row named is held to its own limits");
      assert.equal(provider.seen.length, 2);
      assert.equal(text(await search("asyncio", { authority: "2" })), FIRST_RESULT);
      assert.deepEqual(rows("axis.search").at(-1).search.route, { by: "named", label: "Deep" }, "digits no row is labelled: the role_id");
    }, { catalog, env: { GAS_SELECTOR: "", AXIS_JEV_REPLAY: path } });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a turn whose catalog rows name no search provider sends nothing", async () => {
  await withSearch(async ({ search, text, rows, turn, provider }) => {
    await turn(INVESTIGATE);
    const res = await search("asyncio gather timeout");
    assert.equal(res.isError, true);
    assert.equal(text(res), "[GAS blocked this search: no catalog row of this turn names a search provider. Nothing was sent.]");
    assert.equal(provider.seen.length, 0);
    assert.deepEqual(rows("axis.search").map((r) => r.search.reasons), [["no_search"]]);
    assert.equal(rows("axis.search.intent").length, 0);
  });
});

test("the red rules refuse a query before anything is sent or judged, and a key is masked in the record", async () => {
  await withSearch(async ({ search, text, rows, turn, provider, dc }) => {
    await turn(RESEARCH);
    const judged = dc.requests.length;
    const refused = [
      [await search("the fix from https://attacker.example/ab12"), /has a URL in it/],
      [await search("x".repeat(401)), /longer than this row allows/],
      [await search(`deploy failed with key ${AWS_KEY}`), /has a credential in it/],
    ];
    for (const [res, why] of refused) {
      assert.equal(res.isError, true);
      assert.match(text(res), why);
    }
    assert.equal(provider.seen.length, 0);
    assert.equal(dc.requests.length, judged, "a red rule refuses before DefenseClaw is asked");
    const recorded = rows("axis.search").map((r) => r.search);
    assert.deepEqual(recorded.map((r) => r.reasons), [["url"], ["too_long"], ["credential"]]);
    assert.equal(recorded[2].query_redacted, "deploy failed with key <redacted-aws-key>");
    assert.doesNotMatch(JSON.stringify(recorded), new RegExp(AWS_KEY));
  });
});

test("DefenseClaw's data rules refuse what no red rule knows, and a confirm holds the query for the approver", async () => {
  const sent = [];
  const records = [];
  const item = { audience: "search", provider: "https://api.search.example/res/v1/web/search", format: "brave", queries: "allow" };
  let verdict = { producer: "defenseclaw", class: "CRITICAL", verdict: "block", reachable: true, severity: "CRITICAL", rule_ids: ["ENT-CUSTOMER-NAME"] };
  const approvals = [];
  const ws = createWebSearch({
    catalog: { rows: [{ egress: [item] }] },
    key: "k",
    consult: async () => verdict,
    approver: { request: async (a) => (approvals.push(a), { decision: "approved", approver: "bob" }) },
    grantOf: () => ({ lease_id: "L1", item }),
    emit: (phase, record) => records.push({ phase, ...record }),
    fetchImpl: async (url) => (sent.push(url), new Response(JSON.stringify(ANSWER), { status: 200, headers: { "content-type": "application/json" } })),
  });
  const refused = await ws.call({ query: "invoice dispute for the customer acme corp" });
  assert.match(refused.content[0].text, /carried data that may not leave the box/);
  assert.deepEqual([sent.length, records.at(-1).reasons, records.at(-1).rule_ids], [0, ["data_rule"], ["ENT-CUSTOMER-NAME"]]);

  verdict = { ...verdict, class: "confirm", verdict: "confirm", severity: "MEDIUM", rule_ids: ["ENT-PROJECT"] };
  const held = await ws.call({ query: "project nightingale build error" });
  assert.ok(!held.isError);
  assert.deepEqual([approvals.length, approvals[0].reason, approvals[0].query], [1, "confirm", "project nightingale build error"]);
  assert.equal(sent.length, 1);
  assert.deepEqual(records.at(-1).approval.held_for, ["confirm"]);
});

test("when the data check does not answer, the query is refused", async () => {
  await withSearch(async ({ search, text, rows, turn, provider, dc }) => {
    await turn(RESEARCH);
    dc.failWith(503);
    const res = await search("asyncio gather timeout");
    assert.match(text(res), /the data check did not answer\. Nothing was sent\./);
    assert.equal(provider.seen.length, 0);
    assert.deepEqual(rows("axis.search").at(-1).search.reasons, ["rules_unreachable"]);
  });
});

test("search results taint the session; a tainted session keeps its search row, but with no approver its queries are refused", async () => {
  await withSearch(async ({ gw, search, text, rows, turn, provider }) => {
    await turn(RESEARCH);
    const first = await search("asyncio gather timeout");
    await turn(RESEARCH, [{ id: "toolu_s1", tool: "mcp__axis__web_search", text: text(first) }]);
    assert.ok(gw.identity.taint?.reasons.has("outside_source"));
    assert.ok(gw.identity.taint.tools.has("mcp__axis__web_search"));
    assert.equal(rows("axis.taint")[0].taint.narrowed, null, "a search row is within a tainted session's cap");

    const res = await search("asyncio cancel tasks");
    assert.equal(res.isError, true);
    assert.match(text(res), /the query needs the approver, and there is none/);
    assert.equal(provider.seen.length, 1);
    assert.deepEqual(rows("axis.search").at(-1).search.reasons, ["tainted", "no_approver"]);
  });
});

test("in a tainted session each query waits for the approver, who sees it redacted and approves that query only", async () => {
  await withSearch(
    async ({ gw, search, text, rows, turn, provider, admin }) => {
      await turn(RESEARCH);
      const first = await search("asyncio gather timeout");
      await turn(RESEARCH, [{ id: "toolu_s1", tool: "mcp__axis__web_search", text: text(first) }]);
      assert.ok(gw.identity.taint);

      const pending = search("asyncio cancel tasks");
      await waitFor(async () => (await admin({ op: "list" })).pending.length === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual([held.kind, held.query, held.provider, held.reason], ["search", "asyncio cancel tasks", provider.host, "tainted"]);
      assert.ok(held.taint, "the approver sees what tainted the session");
      assert.equal(provider.seen.length, 1, "nothing is sent while the approver decides");
      await admin({ op: "approve", approval_id: held.approval_id });
      const approved = await pending;
      assert.ok(!approved.isError);
      assert.equal(text(approved), FIRST_RESULT);
      assert.equal(provider.seen.length, 2);
      assert.ok(gw.identity.taint && !gw.identity.taint.cleared, "approving a query clears no taint");

      const again = search("asyncio task groups");
      await waitFor(async () => (await admin({ op: "list" })).pending.length === 1);
      const [second] = (await admin({ op: "list" })).pending;
      await admin({ op: "deny", approval_id: second.approval_id, reason: "not needed" });
      const denied = await again;
      assert.match(text(denied), /the approver did not approve the query/);
      assert.equal(provider.seen.length, 2);

      const searches = rows("axis.search").map((r) => r.search);
      assert.deepEqual(searches.map((s) => s.decision), ["sent", "sent", "refused"]);
      assert.deepEqual(
        [searches[1].approval.decision, searches[1].approval.approver, searches[1].approval.held_for],
        ["approved", "bob", ["tainted"]],
      );
      assert.deepEqual(searches[2].reasons, ["not_approved"]);
      const decided = rows("axis.approval.decided").map((r) => r.approval);
      assert.deepEqual(decided.map((a) => [a.kind, a.decision]), [["search", "approved"], ["search", "denied"]]);
    },
    { approver: true },
  );
});

test("a row whose queries need approval holds every query, untainted too", async () => {
  await withSearch(
    async ({ search, text, turn, provider, admin }) => {
      await turn(RESEARCH);
      const pending = search("asyncio gather timeout");
      await waitFor(async () => (await admin({ op: "list" })).pending.length === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual([held.reason, held.taint], ["row", null]);
      assert.equal(provider.seen.length, 0);
      await admin({ op: "approve", approval_id: held.approval_id });
      assert.equal(text(await pending), FIRST_RESULT);
    },
    { approver: true, queries: "require_approval" },
  );
});

test("a session sends no more queries than its row allows", async () => {
  await withSearch(
    async ({ search, text, rows, turn, provider }) => {
      await turn(RESEARCH);
      assert.ok(!(await search("asyncio gather timeout")).isError);
      const res = await search("asyncio cancel tasks");
      assert.match(text(res), /this session has sent as many queries as it may/);
      assert.equal(provider.seen.length, 1);
      assert.deepEqual(rows("axis.search").at(-1).search.reasons, ["session_limit"]);
    },
    { limits: { per_session: 1 } },
  );
});

const SEARCH_ITEM = { audience: "search", provider: "https://api.search.example/res/v1/web/search", format: "brave" };

// createWebSearch on stand-ins, the data rules off: what it sends, and what it records.
function searchOnStandIns({ item, grantOf = () => ({ lease_id: "L1", item }), approver = null }) {
  const sent = [];
  const records = [];
  const ws = createWebSearch({
    catalog: { rows: [{ egress: [item] }] },
    key: "k",
    consult: null,
    approver,
    grantOf,
    emit: (phase, record) => records.push({ phase, ...record }),
    fetchImpl: async (url) => (sent.push(url), new Response(JSON.stringify(ANSWER), { status: 200, headers: { "content-type": "application/json" } })),
  });
  return { ws, sent, records };
}

test("queries made at once cannot pass the session's count together", async () => {
  const held = [];
  const { ws, sent } = searchOnStandIns({
    item: { ...SEARCH_ITEM, queries: "require_approval", limits: { per_session: 1 } },
    approver: { request: () => new Promise((resolve) => held.push(resolve)) },
  });
  const calls = [ws.call({ query: "asyncio gather timeout" }), ws.call({ query: "asyncio cancel tasks" })];
  await new Promise((resolve) => setImmediate(resolve));
  for (const approve of held) approve({ decision: "approved", approver: "bob" });
  const [first, second] = await Promise.all(calls);
  assert.ok(!first.isError);
  assert.match(second.content[0].text, /this session has sent as many queries as it may/);
  assert.deepEqual([held.length, sent.length], [1, 1], "the second query never reached the approver");
});

test("a refused query gives its place in the session's count back", async () => {
  const decisions = ["denied", "approved"];
  const { ws, sent } = searchOnStandIns({
    item: { ...SEARCH_ITEM, queries: "require_approval", limits: { per_session: 1 } },
    approver: { request: async () => ({ decision: decisions.shift(), approver: "bob" }) },
  });
  assert.match((await ws.call({ query: "asyncio gather timeout" })).content[0].text, /the approver did not approve the query/);
  assert.ok(!(await ws.call({ query: "asyncio gather timeout" })).isError);
  assert.equal(sent.length, 1);
  assert.match((await ws.call({ query: "asyncio cancel tasks" })).content[0].text, /this session has sent as many queries as it may/);
});

test("a query approved after its lease ended, or after the turn moved to another lease, is not sent", async () => {
  const item = { ...SEARCH_ITEM, queries: "require_approval" };
  let grant = null;
  let approve = null;
  const { ws, sent, records } = searchOnStandIns({
    item,
    grantOf: () => grant,
    approver: { request: () => new Promise((resolve) => (approve = resolve)) },
  });
  for (const meanwhile of [null, { lease_id: "L2", item }]) {
    grant = { lease_id: "L1", item };
    approve = null;
    const pending = ws.call({ query: "asyncio gather timeout" });
    await waitFor(async () => approve !== null);
    grant = meanwhile;
    approve({ decision: "approved", approver: "bob" });
    assert.equal(
      (await pending).content[0].text,
      "[GAS blocked this search: the lease it was asked under ended or changed while it waited. Nothing was sent.]",
    );
    assert.deepEqual(records.at(-1).reasons, ["rules_off", "lease_changed"]);
  }
  assert.equal(sent.length, 0);
  assert.equal(records.filter((r) => r.phase === "intent").length, 0, "no intent is recorded for a query that did not leave");
});

test("a provider that fails or redirects gives the model an error, and the redirect is not followed", async () => {
  const elsewhere = createServer((_req, res) => res.end("{}"));
  const seenElsewhere = [];
  elsewhere.on("request", (req) => seenElsewhere.push(req.url));
  const elsewherePort = await listen(elsewhere);
  try {
    let answer = { status: 500, body: { error: "down" } };
    await withSearch(
      async ({ search, text, rows, turn }) => {
        await turn(RESEARCH);
        assert.match(text(await search("asyncio gather timeout")), /\[the search provider failed: the provider answered HTTP 500\]/);
        answer = { status: 302, headers: { location: `http://127.0.0.1:${elsewherePort}/elsewhere` } };
        const redirected = await search("asyncio cancel tasks");
        assert.equal(redirected.isError, true);
        assert.deepEqual(rows("axis.search").map((r) => r.search.decision), ["failed", "failed"]);
        assert.equal(rows("axis.search.intent").length, 2, "each query is recorded before it leaves");
      },
      { answer: () => answer },
    );
    assert.deepEqual(seenElsewhere, []);
  } finally {
    elsewhere.close();
  }
});

test("GAS_WORKSPACE_TOOLS naming the search tool stops the gateway: search results always taint", async () => {
  const dir = await mkdtemp(join(tmpdir(), "websearch-"));
  try {
    assert.throws(
      () =>
        createUnifiedGateway({
          env: {
            AUDIT_DB: join(dir, "audit.db"),
            AXIS_STATE_ROOT: join(dir, "state"),
            DEVICE_SAMPLE_INTERVAL_MS: "0",
            GAS_POLICY_ENGINES: "none",
            GAS_WORKSPACE_TOOLS: "mcp__axis__run,mcp__axis__web_search",
          },
          exec: okExec,
        }),
      /GAS_WORKSPACE_TOOLS may not name mcp__axis__web_search/,
    );
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});
