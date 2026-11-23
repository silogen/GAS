// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { normalizeEgress } from "./catalog.js";
import { exceedsTaintCap, ingressConfig, taintReasons } from "./ingress.js";
import {
  FETCH_LIMITS,
  fetchUrl,
  isTrustedPage,
  isWebFetchTool,
  normalizeWebEgress,
  pageText,
  trustRefusal,
  urlClass,
  urlRefusal,
  urlUnderPrefix,
} from "./web_fetch.js";

const ITEM = {
  audience: "web",
  sites: ["https://docs.python.org/3/"],
  pages: "allow",
};

test("a web item keeps its sites, pages and trusted prefixes through normalizeEgress, and normalizing it again changes nothing", () => {
  const [item] = normalizeEgress([{ ...ITEM, trusted: ["https://docs.python.org/3/library/"], limits: { per_session: 5 } }]);
  assert.deepEqual(item, {
    audience: "web",
    scopes: [],
    sites: ["https://docs.python.org/3/"],
    pages: "allow",
    trusted: ["https://docs.python.org/3/library/"],
    limits: { per_session: 5 },
  });
  assert.deepEqual(normalizeEgress([item]), [item]);
});

test("a web item is refused unless it names https sites and whether pages need approval", () => {
  const bad = [
    ["web", /needs sites and pages/],
    [{ ...ITEM, sites: ["http://docs.python.org/"] }, /must be https \(plain http only to this machine\)/],
    [{ ...ITEM, sites: ["https://key:secret@docs.python.org/"] }, /carries credentials/],
    [{ ...ITEM, sites: [] }, /sites must be a list of 1 to 64/],
    [{ ...ITEM, pages: undefined }, /pages must be allow or require_approval/],
    [{ ...ITEM, trusted: ["https://go.dev/"] }, /must sit under a site the row names/],
    [{ ...ITEM, sites: ["https://docs.python.org/3/", "https://project.readthedocs.io/en/"], trusted: ["https://docs.python.org/3/", "https://project.readthedocs.io/en/"] }, /host where anyone can publish/],
    [{ ...ITEM, trusted: ["https://docs.python.org/3/issues/"] }, /issue, forum or blog/],
    [{ ...ITEM, limits: { page_bytes: 1024 * 1024 } }, /page_bytes is at most/],
    [{ ...ITEM, limits: { url_chars: 100 } }, /url_chars is not one a row sets/],
    [{ ...ITEM, limits: { result_chars: 511 } }, /result_chars must be at least 512/],
  ];
  for (const [item, re] of bad) assert.throws(() => normalizeEgress([item]), re, JSON.stringify(item));
  assert.deepEqual(normalizeEgress([{ ...ITEM, limits: { result_chars: 512 } }])[0].limits, { result_chars: 512 });
});

test("a local stand-in site may be plain http on this machine", () => {
  assert.equal(normalizeWebEgress({ ...ITEM, sites: ["http://127.0.0.1:8080/docs/"] }).sites[0], "http://127.0.0.1:8080/docs/");
});

test("urlUnderPrefix matches at a path boundary", () => {
  assert.equal(urlUnderPrefix("https://docs.python.org/3/library/asyncio.html", "https://docs.python.org/3/"), true);
  assert.equal(urlUnderPrefix("https://docs.python.org/3/library/asyncio.html", "https://docs.python.org/3"), true);
  assert.equal(urlUnderPrefix("https://docs.python.org/30/x", "https://docs.python.org/3"), false);
  assert.equal(urlUnderPrefix("https://docs.python.org/3", "https://docs.python.org/3/"), false);
});

test("the red rules refuse a URL that is not a page this route may fetch", () => {
  assert.equal(urlRefusal("https://docs.python.org/3/library/asyncio.html"), null);
  assert.equal(urlRefusal(""), "empty");
  assert.equal(urlRefusal("   "), "empty");
  assert.equal(urlRefusal("x".repeat(FETCH_LIMITS.url_chars + 1)), "too_long");
  assert.equal(urlRefusal("https://docs.python.org/3/x\ny"), "control_chars");
  assert.equal(urlRefusal("not a url"), "not_a_url");
  assert.equal(urlRefusal("http://docs.python.org/3/"), "not_https");
  assert.equal(urlRefusal("https://user:pw@docs.python.org/3/"), "credentials");
  assert.equal(urlRefusal("https://10.0.0.5/x"), "ip_address");
  assert.equal(urlRefusal("https://[2001:db8::1]/x"), "ip_address");
  assert.equal(urlRefusal("https://files.pythonhosted.org/packages/a.whl"), "not_text");
  assert.equal(urlRefusal(`https://docs.python.org/3/?key=${["AKIA", "IOSFODNN7", "EXAMPLE"].join("")}`), "credential");
  assert.equal(urlRefusal("http://127.0.0.1:8080/asyncio.html"), null, "plain http only to this machine");
});

test("a credential written as escapes is still a credential, decoded twice too", () => {
  const key = ["AKIA", "IOSFODNN7", "EXAMPLE"].join("");
  assert.equal(urlRefusal(`https://docs.python.org/3/?key=${key.replace("IOSF", "%49OSF")}`), "credential");
  assert.equal(urlRefusal(`https://docs.python.org/3/?key=${key.replace("IOSF", "%2549OSF")}`), "credential");
});

test("a path that hides a slash, a backslash or a dot segment in an escape is red", () => {
  for (const path of ["library/..%2F..%2Ftutorial/", "library/..%2f", "library%5C..%5Ctutorial", "library/%252E%252E/tutorial/", "library/..;/tutorial/", "library/50%/x"]) {
    assert.equal(urlRefusal(`https://docs.python.org/3/${path}`), "encoded_path", path);
  }
  assert.equal(urlRefusal("https://docs.python.org/3/library/asyncio%2Dtask.html"), null, "an escaped unreserved character is only that character");
  assert.equal(urlRefusal("https://files.pythonhosted.org/packages/a%2Ewhl"), "not_text");
});

test("fetchUrl reads an escaped letter, digit, -, ., _ or ~ as that character, and keeps other escapes", () => {
  assert.equal(fetchUrl("https://docs.python.org/3/library/%69ssues/%7Euser?q=%41%2B#top"), "https://docs.python.org/3/library/issues/~user?q=A%2B");
  assert.equal(fetchUrl(fetchUrl("https://docs.python.org/%33/x")), "https://docs.python.org/3/x");
});

test("trust reads the path a server reads: an issue page written with an escaped letter is not trusted", () => {
  const item = normalizeWebEgress({ ...ITEM, trusted: ["https://docs.python.org/3/library/"] });
  assert.equal(isTrustedPage(fetchUrl("https://docs.python.org/3/library/%69ssues/1"), item), false);
  assert.equal(isTrustedPage(fetchUrl("https://docs.python.org/3/%6Cibrary/asyncio.html"), item), true);
  assert.equal(normalizeWebEgress({ ...ITEM, sites: ["https://docs.python.org/%33/"] }).sites[0], "https://docs.python.org/3/");
  assert.throws(() => normalizeWebEgress({ ...ITEM, sites: ["https://gitlab.com/api/v4/projects/group%2Fproject/"] }), /catalog web site hides a slash/);
  assert.throws(() => normalizeWebEgress({ ...ITEM, trusted: ["https://docs.python.org/3/x/..;/"] }), /catalog web trusted prefix hides a slash/);
});

test("urlClass is green only under a site the row names", () => {
  const item = normalizeWebEgress(ITEM);
  assert.equal(urlClass("https://docs.python.org/3/library/asyncio.html", item), "green");
  assert.equal(urlClass("https://go.dev/doc/", item), "not_listed");
});

test("a page is trusted only under a trusted prefix that is not an issue, forum or blog", () => {
  const item = normalizeWebEgress({ ...ITEM, trusted: ["https://docs.python.org/3/library/"] });
  assert.equal(isTrustedPage("https://docs.python.org/3/library/asyncio.html", item), true);
  assert.equal(isTrustedPage("https://docs.python.org/3/tutorial/index.html", item), false);
  assert.equal(isTrustedPage("https://docs.python.org/3/library/issues/1", item), false);
  assert.equal(trustRefusal("https://project.readthedocs.io/en/stable/"), "untrustable_host");
  assert.equal(trustRefusal("https://learn.microsoft.com/en-us/answers/x"), "untrustable_path");
});

test("pageText takes UTF-8 text and JSON; a binary type or a NUL is red", () => {
  assert.deepEqual(pageText(Buffer.from("hello"), "text/html; charset=utf-8"), { text: "hello" });
  assert.deepEqual(pageText(Buffer.from("{}"), "application/json"), { text: "{}" });
  assert.deepEqual(pageText(Buffer.from("x"), "application/zip"), { refuse: "not_text" });
  assert.deepEqual(pageText(Buffer.from([0x68, 0x00]), "text/plain"), { refuse: "not_text" });
  assert.equal(pageText(Buffer.from([0xff, 0xfe]), "text/plain").refuse, "not_text");
});

test("a web item stays within a tainted session's cap; any other egress does not", () => {
  const web = normalizeEgress([ITEM]);
  assert.equal(exceedsTaintCap({ envelope: "ReadOnly", egress: web }), false);
  assert.equal(exceedsTaintCap({ envelope: "ExecuteLocal", egress: web }), false);
  assert.equal(exceedsTaintCap({ envelope: "ReadOnly", egress: [...web, { audience: "github", scopes: [] }] }), true);
  assert.equal(exceedsTaintCap({ envelope: "ReadOnly", egress: ["web"] }), true, "an item not normalized is not a web grant");
  assert.equal(exceedsTaintCap({ envelope: "WriteCapable", egress: web }), true);
});

test("GAS_WORKSPACE_TOOLS may not name the fetch tool: a page is outside content", () => {
  assert.throws(() => ingressConfig({ GAS_WORKSPACE_TOOLS: "mcp__axis__run,mcp__axis__web_fetch" }), /may not name mcp__axis__web_fetch/);
  assert.throws(() => ingressConfig({ GAS_MCP_SERVER_NAME: "gas", GAS_WORKSPACE_TOOLS: "mcp__gas__web_fetch" }), /mcp__gas__web_fetch/);
  assert.ok(ingressConfig({ GAS_WORKSPACE_TOOLS: "mcp__axis__run" }).workspaceTools.has("mcp__axis__run"));
});

test("taintReasons: a trusted WebFetch origin does not taint by source; a flagged page still taints", () => {
  assert.deepEqual(taintReasons({ source_class: "outside", trusted_origin: true }), []);
  assert.deepEqual(taintReasons({ source_class: "outside", trusted_origin: true, consultClass: "CRITICAL" }), ["consult_veto"]);
  assert.deepEqual(taintReasons({ source_class: "outside", trusted_origin: false }), ["outside_source"]);
});

test("isWebFetchTool matches the gateway name and the MCP name", () => {
  assert.equal(isWebFetchTool("web_fetch"), true);
  assert.equal(isWebFetchTool("mcp__axis__web_fetch"), true);
  assert.equal(isWebFetchTool("mcp__gas__web_fetch", "gas"), true);
  assert.equal(isWebFetchTool("mcp__axis__web_search"), false);
  assert.equal(isWebFetchTool("WebFetch"), false);
});
