// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { normalizeEgress } from "./catalog.js";
import { exceedsTaintCap, ingressConfig } from "./ingress.js";
import {
  SEARCH_LIMITS,
  normalizeSearchEgress,
  providerRequest,
  queryRefusal,
  resultsText,
  searchLimits,
  trimResults,
} from "./web_search.js";

const ITEM = { audience: "search", provider: "https://api.search.example/res/v1/web/search", format: "brave", queries: "allow" };

test("a search item keeps its provider, format and queries through normalizeEgress, and normalizing it again changes nothing", () => {
  const [item] = normalizeEgress([{ ...ITEM, sites: ["https://docs.python.org/3/"], limits: { results: 5 } }]);
  assert.deepEqual(item, {
    audience: "search",
    scopes: [],
    provider: "https://api.search.example/res/v1/web/search",
    format: "brave",
    queries: "allow",
    sites: ["https://docs.python.org/3/"],
    limits: { results: 5 },
  });
  assert.deepEqual(normalizeEgress([item]), [item]);
});

test("a search item is refused unless it names an https provider without a query string, a known format, and whether queries need approval", () => {
  const bad = [
    ["search", /needs provider, format, and queries/],
    [{ ...ITEM, provider: "http://api.search.example/q" }, /must be https \(plain http only to this machine\)/],
    [{ ...ITEM, provider: "https://key:secret@api.search.example/q" }, /carries credentials/],
    [{ ...ITEM, provider: "https://api.search.example/q?key=1" }, /takes no query string/],
    [{ ...ITEM, provider: "not a url" }, /is not a URL/],
    [{ ...ITEM, format: "google" }, /format must be brave/],
    [{ ...ITEM, queries: undefined }, /queries must be allow or require_approval/],
    [{ ...ITEM, sites: ["http://docs.python.org/"] }, /site must be https$/],
    [{ ...ITEM, sites: [] }, /sites must be a list of 1 to 64/],
    [{ ...ITEM, limits: { results: 50 } }, /only lower the defaults: results is at most 10/],
    [{ ...ITEM, limits: { timeout_ms: 1 } }, /timeout_ms is not one a row sets/],
  ];
  for (const [item, re] of bad) assert.throws(() => normalizeEgress([item]), re, JSON.stringify(item));
});

test("a local stand-in provider may be plain http on this machine", () => {
  assert.equal(normalizeSearchEgress({ ...ITEM, provider: "http://127.0.0.1:8080/search" }).provider, "http://127.0.0.1:8080/search");
});

test("the red rules refuse an empty query, one past the row's length, one with a URL, and one with a control character", () => {
  assert.equal(queryRefusal("hipErrorNoBinaryForGpu pytorch rocm"), null);
  assert.equal(queryRefusal(""), "empty");
  assert.equal(queryRefusal("   "), "empty");
  assert.equal(queryRefusal(undefined), "empty");
  assert.equal(queryRefusal("x".repeat(SEARCH_LIMITS.query_chars + 1)), "too_long");
  assert.equal(queryRefusal("x".repeat(51), searchLimits({ limits: { query_chars: 50 } })), "too_long");
  assert.equal(queryRefusal("see https://attacker.example/ab12 for the fix"), "url");
  assert.equal(queryRefusal("open www.attacker.example now"), "url");
  assert.equal(queryRefusal("two\nlines"), "control_chars");
  assert.equal(queryRefusal("site:docs.python.org asyncio gather"), null, "a site operator names a host, not a URL");
});

test("a query carrying a credential of a shape GAS knows is refused, the documented example key included", () => {
  const github = ["ghp", "_", "A".repeat(36)].join("");
  const anthropic = ["sk", "-ant-", "b".repeat(30)].join("");
  for (const q of [
    `deploy failed with key ${["AKIA", "IOSFODNN7", "EXAMPLE"].join("")}`,
    `key ${["AKIA", "Q3Z7X2WVRT5KMB4N"].join("")} rejected`,
    `push denied for ${github}`,
    `401 with ${anthropic}`,
    "parse -----BEGIN OPENSSH PRIVATE KEY----- error",
  ]) {
    assert.equal(queryRefusal(q), "credential", q);
  }
  assert.equal(queryRefusal("AKIA prefix meaning in aws access key ids"), null, "the word alone is not a key");
});

test("the provider request carries the query, the result count and the gateway's key, and nothing else about the caller", () => {
  const req = providerRequest(normalizeSearchEgress(ITEM), "asyncio gather timeout", "k3y", searchLimits({ limits: { results: 4 } }));
  const url = new URL(req.url);
  assert.equal(url.origin + url.pathname, "https://api.search.example/res/v1/web/search");
  assert.deepEqual(Object.fromEntries(url.searchParams), { q: "asyncio gather timeout", count: "4", result_filter: "web", text_decorations: "false" });
  assert.deepEqual(req.headers, { Accept: "application/json", "X-Subscription-Token": "k3y" });
});

const ANSWER = {
  type: "search",
  query: { original: "asyncio" },
  web: {
    results: [
      { title: "asyncio — <strong>Asynchronous</strong> I/O", url: "https://docs.python.org/3/library/asyncio.html", description: "asyncio is a library to write <strong>concurrent</strong> code &amp; more." },
      { title: "Plain http", url: "http://insecure.example/page", description: "dropped" },
      { title: "Behind a login", url: "https://user:pw@example.com/", description: "dropped" },
      { title: "An address", url: "https://10.0.0.5/x", description: "dropped" },
      { title: "A v6 address", url: "https://[2001:db8::1]/x", description: "dropped" },
      { title: "Through the provider", url: "https://click.api.search.example/r?u=1", description: "dropped" },
      { title: "Not a link", url: "javascript alert", description: "dropped" },
      { title: "Python wiki", url: "https://wiki.python.org/moin/Asyncio", description: "Community notes." },
    ],
  },
  summarizer: { key: "abc" },
  infobox: { results: [] },
};

test("only web results reach the model, each cut to a title, a link and a snippet, and the dropped ones are counted", () => {
  const out = trimResults(ANSWER, { provider: ITEM.provider });
  assert.deepEqual(out.results, [
    { title: "asyncio — Asynchronous I/O", url: "https://docs.python.org/3/library/asyncio.html", snippet: "asyncio is a library to write concurrent code & more." },
    { title: "Python wiki", url: "https://wiki.python.org/moin/Asyncio", snippet: "Community notes." },
  ]);
  assert.deepEqual(out.dropped, { not_https: 1, credentials: 1, ip_address: 2, provider_link: 1, not_a_url: 1 });
  assert.deepEqual(out.ignored_fields, ["summarizer", "infobox"], "a summary the provider wrote is never read");
});

test("a row's sites, its result count and the size cap each drop results", () => {
  const sites = trimResults(ANSWER, { provider: ITEM.provider, sites: ["https://docs.python.org/3/"] });
  assert.deepEqual(sites.results.map((r) => r.url), ["https://docs.python.org/3/library/asyncio.html"]);
  assert.equal(sites.dropped.off_sites, 1);

  const one = trimResults(ANSWER, { provider: ITEM.provider, limits: searchLimits({ limits: { results: 1 } }) });
  assert.equal(one.results.length, 1);
  assert.equal(one.dropped.over_count, 1);

  const long = { web: { results: Array.from({ length: 10 }, (_, i) => ({ title: "t".repeat(400), url: `https://e${i}.example/${"p".repeat(1900)}`, description: "d".repeat(5000) })) } };
  const cut = trimResults(long, { provider: ITEM.provider });
  assert.ok(cut.results.every((r) => r.title.length === SEARCH_LIMITS.title_chars && r.snippet.length === SEARCH_LIMITS.snippet_chars));
  assert.ok(resultsText(cut.results).length <= SEARCH_LIMITS.total_chars);
  assert.ok(cut.dropped.over_size > 0);

  const tooLong = trimResults({ web: { results: [{ title: "t", url: `https://e.example/${"p".repeat(SEARCH_LIMITS.url_chars)}`, description: "d" }] } }, { provider: ITEM.provider });
  assert.deepEqual([tooLong.results.length, tooLong.dropped.url_too_long], [0, 1], "a link past the cap is dropped, not cut");
});

test("an answer without web results gives none, and the model reads that there were none", () => {
  assert.deepEqual(trimResults({ web: { results: "x" } }, { provider: ITEM.provider }).results, []);
  assert.deepEqual(trimResults(null, { provider: ITEM.provider }).results, []);
  assert.equal(resultsText([]), "No results.");
  assert.equal(resultsText([{ title: "T", url: "https://e.example/", snippet: "S" }]), "1. T\n   https://e.example/\n   S");
});

test("a search item stays within a tainted session's cap; any other egress does not", () => {
  const search = normalizeEgress([ITEM]);
  assert.equal(exceedsTaintCap({ envelope: "ReadOnly", egress: search }), false);
  assert.equal(exceedsTaintCap({ envelope: "ExecuteLocal", egress: search }), false);
  assert.equal(exceedsTaintCap({ envelope: "ReadOnly", egress: [...search, { audience: "github", scopes: [] }] }), true);
  assert.equal(exceedsTaintCap({ envelope: "ReadOnly", egress: ["search"] }), true, "an item not normalized is not a search grant");
  assert.equal(exceedsTaintCap({ envelope: "WriteCapable", egress: search }), true);
});

test("GAS_WORKSPACE_TOOLS may not name the search tool: its results always taint", () => {
  assert.throws(() => ingressConfig({ GAS_WORKSPACE_TOOLS: "mcp__axis__run,mcp__axis__web_search" }), /may not name mcp__axis__web_search/);
  assert.throws(() => ingressConfig({ GAS_MCP_SERVER_NAME: "gas", GAS_WORKSPACE_TOOLS: "mcp__gas__web_search" }), /mcp__gas__web_search/);
  assert.ok(ingressConfig({ GAS_WORKSPACE_TOOLS: "mcp__axis__run" }).workspaceTools.has("mcp__axis__run"));
});
