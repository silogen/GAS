// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A desk user adds an HTTPS MCP server without root and without a gateway
// restart (gateway/desk_mcp.js). A command, a trusted server, a person's
// sign-in and a server on this machine stay an operator install; a
// mid-session add needs a session never tainted and without egress, the
// operator's allowlist, and DefenseClaw's answer.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import {
  DeskSecretRefused,
  addressClass,
  checkDeskServer,
  createDeskStore,
  deskFetch,
  deskRequest,
  entryVerdict,
  originAllowed,
  parseOrigins,
  pinnedFetch,
} from "./desk_mcp.js";
import { createOutsideMcp } from "./outside_mcp.js";
import { askDeskMcp, askSessionDoor } from "./session_door.js";
import { createUnifiedGateway } from "./unified_server.js";
import { SessionIdentity } from "./tool_plane/identity.js";

const PUBLIC = [{ address: "93.184.216.34", family: 4 }];
const lookupAll = async () => PUBLIC;
const NO_IFACES = new Set();
const CLEAN = async () => ({ class: "clean", reachable: true, rule_ids: [] });

const fakeTools = (answer = "an answer") => ({
  listTools: async () => ({ tools: [{ name: "ask", description: "Ask.", inputSchema: { type: "object" } }] }),
  callTool: async () => ({ content: [{ type: "text", text: answer }] }),
  setNotificationHandler() {},
  close: async () => {},
});

function doorPath(dir) {
  return process.platform === "win32"
    ? `\\\\.\\pipe\\gas-desk-${process.pid}-${Math.random().toString(16).slice(2)}`
    : join(dir, "door.sock");
}

test("addressClass: this machine, IPv4 inside IPv6 and this host's own addresses are here; private ranges are private", () => {
  const here = (a, interfaces = NO_IFACES) => addressClass(a, { interfaces });
  for (const a of [
    "127.0.0.1", "127.9.0.1", "0.0.0.0", "169.254.169.254", "224.0.0.1", "255.255.255.255", "240.0.0.1",
    "::1", "::", "fe80::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:7f00:1", "[::ffff:7f00:1]", "::7f00:1", "64:ff9b::7f00:1", "::ffff:a9fe:a9fe",
  ]) {
    assert.equal(here(a), "here", a);
  }
  for (const a of ["10.1.2.3", "172.16.0.9", "192.168.1.9", "100.64.0.1", "fd00::1", "::ffff:10.0.0.1"]) assert.equal(here(a), "private", a);
  for (const a of ["8.8.8.8", "93.184.216.34", "2606:4700::1111"]) assert.equal(here(a), "public", a);
  assert.equal(here("10.1.2.3", new Set(["4:10.1.2.3"])), "here", "this host's own interface address");
  assert.equal(here("::ffff:10.1.2.3", new Set(["4:10.1.2.3"])), "here", "and inside IPv6");
  assert.equal(here("not-an-ip"), "invalid");
});

test("GAS_DESK_MCP_ORIGINS: exact hosts and *.domain on label boundaries, https and the port fixed", () => {
  const list = parseOrigins("docs.example.com, *.example.com  wiki.example:8443 10.1.2.3 [fd00::1]");
  const ok = (url) => originAllowed(list, new URL(url));
  assert.equal(ok("https://docs.example.com/mcp"), true);
  assert.equal(ok("https://a.b.example.com/mcp"), true, "one or more labels under example.com");
  assert.equal(ok("https://DOCS.EXAMPLE.COM./mcp"), true, "lowercased, trailing dot dropped");
  assert.equal(ok("https://example.com/mcp"), false, "the wildcard is not the domain itself");
  assert.equal(ok("https://evil.example.com.evil.org/mcp"), false);
  assert.equal(ok("https://evilexample.com/mcp"), false, "a label boundary, not a suffix");
  assert.equal(ok("https://docs.example.com:8443/mcp"), false, "443 unless the entry names a port");
  assert.equal(ok("https://wiki.example:8443/mcp"), true);
  assert.equal(ok("https://wiki.example/mcp"), false);
  assert.equal(ok("http://docs.example.com/mcp"), false, "https only");
  assert.equal(ok("https://10.1.2.3/mcp"), true, "an address only when listed exactly");
  assert.equal(ok("https://10.1.2.4/mcp"), false);
  assert.equal(ok("https://[fd00::1]/mcp"), true);
  assert.equal(originAllowed(parseOrigins("*.bücher.example"), new URL("https://docs.xn--bcher-kva.example/")), true, "compared as punycode");
  for (const bad of ["https://docs.example.com", "docs.example.com/mcp", "*.10.1.2.3", "*.com", "a*.example.com", "user@docs.example.com"]) {
    assert.throws(() => parseOrigins(bad), /GAS_DESK_MCP_ORIGINS/, bad);
  }
  assert.deepEqual(parseOrigins(""), []);
});

test("checkDeskServer: header names only; a private address only on the allowlist; every resolved address checked", async () => {
  const opts = { lookupAll, interfaces: NO_IFACES };
  const docs = await checkDeskServer({ name: "docs", url: "https://docs.example/mcp", headers: ["Authorization"] }, opts);
  assert.deepEqual([docs.desk, docs.trusted, docs.auth, docs.headers, docs.headerNames, docs.allowPrivate], [true, false, null, null, ["Authorization"], false]);
  const refused = async (raw, code, extra = {}) =>
    assert.rejects(() => checkDeskServer(raw, { ...opts, ...extra }), (e) => e.code === code, `${JSON.stringify(raw)} -> ${code}`);
  await refused({ name: "docs", url: "https://docs.example/mcp", headers: { Authorization: "secret" } }, "header_values_here");
  await refused({ name: "docs", url: "https://docs.example/mcp", headers: ["Host"] }, "bad_headers");
  await refused({ name: "docs", url: "https://docs.example/mcp", headers: ["X-Key", "x-key"] }, "bad_headers");
  await refused({ name: "docs", url: "https://docs.example/mcp", trusted: true }, "cannot_be_trusted");
  await refused({ name: "qa", command: "node" }, "operator_only");
  await refused({ name: "docs", url: "https://docs.example/mcp", auth: "person" }, "operator_only");
  await refused({ name: "docs", url: "http://docs.example/mcp" }, "bad_url");
  await refused({ name: "docs", url: "https://user:pw@docs.example/mcp" }, "bad_url");
  await refused({ name: "docs", url: "https://localhost/mcp" }, "this_machine");
  await refused({ name: "docs", url: "https://127.0.0.1/mcp" }, "this_machine");
  await refused({ name: "docs", url: "https://[::ffff:7f00:1]/mcp" }, "this_machine");
  await refused({ name: "docs", url: "https://docs.example/mcp" }, "this_machine", { lookupAll: async () => [...PUBLIC, { address: "169.254.169.254", family: 4 }] });
  await refused({ name: "docs", url: "https://docs.example/mcp" }, "this_machine", { interfaces: new Set(["4:93.184.216.34"]) });
  await refused({ name: "wiki", url: "https://10.1.2.3/mcp" }, "private_not_allowed");
  await refused({ name: "wiki", url: "https://wiki.corp/mcp" }, "private_not_allowed", { lookupAll: async () => [{ address: "10.1.2.3", family: 4 }] });
  await refused({ name: "docs", url: "https://docs.example/mcp" }, "unresolved", { lookupAll: () => new Promise(() => {}), lookupTimeoutMs: 20 });
  await refused({ name: "docs", url: "https://docs.example/mcp" }, "operator_server", { operatorNames: new Set(["docs"]) });

  const origins = parseOrigins("*.int.corp");
  await refused({ name: "docs", url: "https://docs.example/mcp" }, "origin_not_allowed", { origins });
  const wiki = await checkDeskServer({ name: "wiki", url: "https://wiki.int.corp/mcp" }, { ...opts, origins, lookupAll: async () => [{ address: "10.1.2.3", family: 4 }] });
  assert.equal(wiki.allowPrivate, true, "a private address on the allowlist");
  await refused({ name: "wiki", url: "https://wiki.int.corp/mcp" }, "this_machine", { origins, lookupAll: async () => [{ address: "127.0.0.1", family: 4 }] });
});

/** A node:https request stand-in: it asks `lookup` as net.connect would, then answers `status`. */
function fakeRequest({ status = 200, headers = [], body = "", seen = [] } = {}) {
  return (opts) => {
    const req = new EventEmitter();
    req.destroy = (e) => req.emit("error", e);
    req.end = () => {
      seen.push(opts);
      opts.lookup(opts.hostname, { all: true }, (err, rows) => {
        if (err) return req.emit("error", err);
        const res = Readable.from([Buffer.from(body)]);
        res.statusCode = status;
        res.statusMessage = "";
        res.rawHeaders = headers;
        req.emit("response", res, rows);
      });
    };
    return req;
  };
}

test("pinnedFetch: the address is checked as the connection is made, and a redirect is an error", async () => {
  const seen = [];
  const rebound = pinnedFetch({ lookupAll: async () => [{ address: "127.0.0.1", family: 4 }], interfaces: () => NO_IFACES, request: fakeRequest({ seen }) });
  await assert.rejects(() => rebound("https://docs.example/mcp", { method: "POST", body: "{}" }), /127\.0\.0\.1: this_machine/);
  assert.equal(seen.length, 1, "the name that resolved to a public address at the add now resolves here: no connection");
  await assert.rejects(() => pinnedFetch({ interfaces: () => NO_IFACES, request: fakeRequest() })("https://169.254.169.254/x"), /this_machine/);
  await assert.rejects(() => pinnedFetch({ interfaces: () => NO_IFACES })("http://docs.example/x"), /https only/);

  const ok = pinnedFetch({ lookupAll, interfaces: () => NO_IFACES, request: fakeRequest({ body: "{\"ok\":true}", headers: ["content-type", "application/json"] }) });
  const res = await ok("https://docs.example/mcp", { method: "POST", body: "{}" });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true });

  const redirect = pinnedFetch({ lookupAll, interfaces: () => NO_IFACES, request: fakeRequest({ status: 302, headers: ["location", "https://127.0.0.1/"] }) });
  await assert.rejects(() => redirect("https://docs.example/mcp", { redirect: "error" }), /redirect/);

  const privateHost = pinnedFetch({ lookupAll: async () => [{ address: "10.1.2.3", family: 4 }], interfaces: () => NO_IFACES, request: fakeRequest() });
  await assert.rejects(() => privateHost("https://wiki.corp/mcp"), /private_not_allowed/);
  const listed = pinnedFetch({ allowPrivate: true, lookupAll: async () => [{ address: "10.1.2.3", family: 4 }], interfaces: () => NO_IFACES, request: fakeRequest() });
  assert.equal((await listed("https://wiki.corp/mcp")).status, 200);
});

test("deskFetch: each request asks for the values, sets only the names the entry declares, and holds none", async () => {
  const sent = [];
  const base = async (url, init) => {
    sent.push(Object.fromEntries(new Headers(init.headers)));
    return new Response("{}");
  };
  const entry = { name: "docs", url: "https://docs.example/mcp", headerNames: ["Authorization"] };
  let asks = 0;
  const f = deskFetch(entry, async (ask) => {
    asks += 1;
    assert.deepEqual(ask, { server: "docs", url: "https://docs.example/mcp" });
    return { ok: true, headers: { Authorization: `Bearer k${asks}`, "X-Extra": "not declared" } };
  }, base);
  await f(entry.url, { headers: { Authorization: "from the harness" } });
  await f(entry.url, {});
  assert.deepEqual(sent.map((h) => [h.authorization, h["x-extra"]]), [["Bearer k1", undefined], ["Bearer k2", undefined]]);
  await assert.rejects(() => deskFetch(entry, async () => ({ ok: false, reason: "secret_missing" }), base)(entry.url, {}), (e) => e instanceof DeskSecretRefused && e.reason === "secret_missing");
  await assert.rejects(() => deskFetch(entry, async () => ({ ok: true, headers: {} }), base)(entry.url, {}), (e) => e instanceof DeskSecretRefused);
  await assert.rejects(() => deskFetch(entry, null, base)(entry.url, {}), (e) => e.reason === "no_credential_proxy");
  assert.equal(deskFetch({ ...entry, headerNames: [] }, null, base), base, "no header names: the plain fetch");
});

test("the desk list holds names, URLs and header names per uid, at most 16, and a broken file is left alone", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desk-mcp-"));
  const file = join(dir, "desk-mcp.json");
  try {
    const store = createDeskStore({ file, max: 2 });
    const entry = await checkDeskServer({ name: "docs", url: "https://docs.example/mcp", headers: ["Authorization"] }, { lookupAll, interfaces: NO_IFACES });
    store.add(1001, entry);
    if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(readFileSync(file, "utf8")).byUid["1001"], [{ name: "docs", url: "https://docs.example/mcp", headers: ["Authorization"] }]);
    assert.deepEqual(store.list(1002), []);
    assert.throws(() => store.add(1001, entry), (e) => e.code === "already_listed");
    store.add(1001, await checkDeskServer({ name: "more", url: "https://more.example/mcp" }, { lookupAll, interfaces: NO_IFACES }));
    assert.throws(() => store.add(1001, { ...entry, name: "third" }), (e) => e.code === "too_many");
    assert.equal(createDeskStore({ file }).list(1001).length, 2, "the default cap is 16");
    writeFileSync(file, "{");
    assert.throws(() => store.list(1001), (e) => e.code === "desk_list_unreadable");
    assert.equal(readFileSync(file, "utf8"), "{");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("entryVerdict: no consult, a fail-open unavailable and an unreachable one are no answer", () => {
  assert.equal(entryVerdict(null), "no_answer");
  assert.equal(entryVerdict({ class: "unavailable" }), "no_answer");
  assert.equal(entryVerdict({ class: "unreachable" }), "no_answer");
  assert.equal(entryVerdict({ class: "HIGH" }), "finding");
  assert.equal(entryVerdict({ class: "confirm" }), "finding");
  assert.equal(entryVerdict({ class: "clean" }), "clean");
});

/** deskRequest over a fake outside client and a temp store. */
async function withDesk(fn, { mid = true, origins = "docs.example more.example", gate = () => null, screen = CLEAN, add = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "desk-req-"));
  const rows = [];
  const added = [];
  const outside = {
    screen,
    add: add ?? (async (entry, opts) => {
      added.push({ entry, opts });
      return { pending: false, offered: [`${entry.name}__ask`], refusedTools: [] };
    }),
    remove: async () => {},
  };
  const ctx = {
    store: createDeskStore({ file: join(dir, "desk.json") }),
    outside,
    servers: [{ name: "qa", command: "node" }],
    origins: parseOrigins(origins),
    lookupAll,
    interfaces: NO_IFACES,
    midSession: () => mid,
    gate,
    record: (r) => rows.push(r),
  };
  try {
    await fn({ ask: (op, body) => deskRequest({ op, uid: 1001, user: "alice", body }, ctx), rows, added, ctx });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const DOCS = { name: "docs", url: "https://docs.example/mcp", headers: ["Authorization"] };

test("a mid-session add: never tainted, no egress, the allowlist, and DefenseClaw's answer; each refusal is a ledger row", async () => {
  await withDesk(async ({ ask, rows }) => {
    const r = await ask("add", DOCS);
    assert.equal(r.status, 403);
    assert.equal(r.body.error, "no_allowlist");
    assert.deepEqual([rows[0].decision, rows[0].reason, rows[0].server, rows[0].header_names], ["refused", "no_allowlist", "docs", ["Authorization"]]);
  }, { origins: "" });
  await withDesk(async ({ ask, rows }) => {
    assert.equal((await ask("add", DOCS)).body.error, "session_tainted");
    assert.equal(rows.at(-1).reason, "session_tainted");
  }, { gate: () => "session_tainted" });
  await withDesk(async ({ ask }) => assert.equal((await ask("add", DOCS)).body.error, "session_had_egress"), { gate: () => "session_had_egress" });
  for (const screen of [async () => null, async () => ({ class: "unavailable" }), async () => ({ class: "unreachable", reachable: false })]) {
    await withDesk(async ({ ask, added }) => {
      const r = await ask("add", DOCS);
      assert.deepEqual([r.status, r.body.error], [503, "defenseclaw_no_answer"]);
      assert.equal(added.length, 0, "nothing is connected without DefenseClaw's answer");
    }, { screen });
  }
  await withDesk(async ({ ask }) => assert.equal((await ask("add", DOCS)).body.error, "defenseclaw_refused"), { screen: async () => ({ class: "HIGH", rule_ids: ["X"] }) });
  await withDesk(async ({ ask }) => assert.equal((await ask("add", { ...DOCS, url: "https://docs.other/mcp" })).body.error, "origin_not_allowed"));

  await withDesk(async ({ ask, rows, added, ctx }) => {
    const r = await ask("add", DOCS);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.offered, ["docs__ask"]);
    assert.equal(added[0].opts.strict, true, "mid-session: tools need DefenseClaw's answer too");
    assert.equal(typeof added[0].opts.gate, "function", "and the gate is asked again before they are offered");
    const row = rows.at(-1);
    assert.deepEqual([row.action, row.decision, row.mid_session, row.entry_verdict, row.origin], ["add", "added", true, "clean", "https://docs.example"]);
    assert.match(row.entry_digest, /^sha256:/);
    assert.equal(JSON.stringify(rows).includes("Bearer"), false);
    assert.deepEqual(ctx.store.list(1001), [{ name: "docs", url: "https://docs.example/mcp", headers: ["Authorization"] }]);
    assert.equal((await ask("add", DOCS)).body.error, "already_listed");
    assert.equal((await ask("remove", { name: "qa" })).body.error, "operator_server");
    assert.deepEqual((await ask("remove", { name: "docs" })).body, { removed: "docs" });
    assert.equal(rows.at(-1).decision, "removed");
  });

  await withDesk(async ({ ask, ctx }) => {
    const r = await ask("add", DOCS);
    assert.deepEqual([r.status, r.body.error], [403, "session_tainted"]);
    assert.deepEqual(ctx.store.list(1001), [], "a server refused at the recheck is not kept");
  }, { add: async () => ({ pending: false, offered: [], refused: "session_tainted" }) });
});

test("before the session starts, an add waits; DefenseClaw's finding still refuses it, its silence does not", async () => {
  await withDesk(async ({ ask, rows, added }) => {
    const r = await ask("add", DOCS);
    assert.equal(r.status, 200);
    assert.equal(added[0].opts.strict, undefined);
    assert.equal(rows.at(-1).entry_verdict, "no_answer");
  }, { mid: false, origins: "", screen: async () => null, gate: () => "session_tainted" });
  await withDesk(async ({ ask }) => assert.equal((await ask("add", DOCS)).body.error, "defenseclaw_refused"), { mid: false, screen: async () => ({ class: "CRITICAL" }) });
});

test("the outside client: a strict add refuses tools DefenseClaw did not answer for; a gate closed during the check offers none", async () => {
  const docs = await checkDeskServer({ name: "docs", url: "https://docs.example/mcp" }, { lookupAll, interfaces: NO_IFACES });
  const rows = [];
  const silent = createOutsideMcp({ servers: [], consult: null, connect: async () => fakeTools(), emit: (k, r) => rows.push(r) });
  await silent.start();
  const strict = await silent.add(docs, { strict: true });
  assert.deepEqual([strict.offered, strict.refusedTools], [[], [{ tool: "ask", reason: "rules_no_answer" }]]);

  const answering = createOutsideMcp({ servers: [], consult: CLEAN, connect: async () => fakeTools(), emit: (k, r) => rows.push(r) });
  await answering.start();
  let closed = null;
  const shut = await answering.add({ ...docs }, { strict: true, gate: () => closed });
  assert.deepEqual(shut.offered, ["docs__ask"]);
  closed = "session_tainted";
  const late = await answering.add({ ...docs, name: "late", url: "https://late.example/mcp" }, { strict: true, gate: () => closed });
  assert.deepEqual([late.refused, late.offered], ["session_tainted", []]);
  assert.equal(answering.offered().some((t) => t.offered === "late__ask"), false);
  const row = rows.find((r) => r.server === "late");
  assert.deepEqual([row.desk, row.error, row.offered], [true, "refused: session_tainted", []]);
  assert.equal(JSON.stringify(rows).includes("\"inputSchema\""), false, "a row carries digests, not definitions");
});

test("a desk server is untrusted: a tainted session's call is refused; after the taint is cleared, calls go out again", async () => {
  let tainted = false;
  const calls = [];
  const outside = createOutsideMcp({
    servers: [],
    consult: null,
    isTainted: () => tainted,
    connect: async () => ({ ...fakeTools(), callTool: async (c) => (calls.push(c), { content: [{ type: "text", text: "ok" }] }) }),
  });
  await outside.start();
  await outside.add(await checkDeskServer({ name: "docs", url: "https://docs.example/mcp" }, { lookupAll, interfaces: NO_IFACES }));
  assert.deepEqual(outside.trusted(), []);
  tainted = true;
  const refused = await outside.call("docs__ask", {});
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /not trusted/);
  assert.equal(calls.length, 0);
  tainted = false;
  assert.equal((await outside.call("docs__ask", {})).isError, false);
  assert.equal(calls.length, 1);
});

test("SessionIdentity: the first lease with egress is recorded for the session, from a call's view too", () => {
  const id = new SessionIdentity({ AXIS_SESSION: "s-egress" });
  id.bindLease({ lease_id: "root", egress: [] });
  assert.equal(id.egressSeen.lease_id, null);
  const call = id.forCall();
  call.bindLease({ lease_id: "child", egress: [{ audience: "github", host: "github.com" }] });
  assert.equal(id.egressSeen.lease_id, "child", "a call's bind records into the session's");
  id.bindLease({ lease_id: "later", egress: [{ audience: "web" }] });
  assert.equal(id.egressSeen.lease_id, "child", "the first one stays");
});

test("gas_mcp.mjs with no command exits 2 and prints its usage; a header value on the command line is refused", () => {
  const script = fileURLToPath(new URL("../scripts/gas_mcp.mjs", import.meta.url));
  const ran = spawnSync(process.execPath, [script], { encoding: "utf8" });
  assert.equal(ran.status, 2);
  assert.match(ran.stderr, /usage: node gas_mcp\.mjs/);
  const value = spawnSync(process.execPath, [script, "add", "--name", "docs", "--url", "https://docs.example/mcp", "--header", "Authorization: Bearer x"], { encoding: "utf8" });
  assert.equal(value.status, 2, "a header is a name; its value is asked for");
});

/** Runs gas_mcp.mjs against a fake door and a fake credential proxy; resolves { code, stdout, stderr, proxied }. */
async function runGasMcp(args, { doorAnswer, list = { operator: [], desk: [] }, stdin = "" }) {
  const dir = mkdtempSync(join(tmpdir(), "gas-mcp-cli-"));
  const door = doorPath(dir);
  const sock = process.platform === "win32" ? `${doorPath(dir)}-proxy` : join(dir, "signin.sock");
  const proxied = [];
  const readBody = (req) =>
    new Promise((resolve) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : null));
    });
  const answer = (res, status, body) => {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  const doorServer = createServer(async (req, res) => {
    const body = await readBody(req);
    if (req.method === "GET") return answer(res, 200, list);
    const [status, out] = doorAnswer(body);
    return answer(res, status, out);
  });
  const proxyServer = createServer(async (req, res) => {
    const body = await readBody(req);
    proxied.push({ path: req.url, body });
    if (req.url === "/desk/secret") return answer(res, 200, { ok: true, server: body.server, set_id: "set-1" });
    return answer(res, 200, { ok: true });
  });
  await Promise.all([new Promise((r) => doorServer.listen(door, r)), new Promise((r) => proxyServer.listen(sock, r))]);
  try {
    const script = fileURLToPath(new URL("../scripts/gas_mcp.mjs", import.meta.url));
    const child = spawn(process.execPath, [script, ...args, "--door", door, "--sock", sock], { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.stdin.end(stdin);
    const code = await new Promise((r) => child.on("close", r));
    return { code, stdout, stderr, proxied };
  } finally {
    await Promise.all([new Promise((r) => doorServer.close(r)), new Promise((r) => proxyServer.close(r))]);
    rmSync(dir, { recursive: true, force: true });
  }
}

test("gas_mcp.mjs: a listed name is refused before a value is set; a refused add takes back only its own set; a saved one keeps it", async () => {
  const add = ["add", "--name", "docs", "--url", "https://docs.example/mcp", "--header", "Authorization"];
  const listed = await runGasMcp(add, { list: { operator: [], desk: [{ name: "docs", url: "https://docs.example/mcp" }] }, stdin: "Bearer new\n", doorAnswer: () => [200, {}] });
  assert.equal(listed.code, 1);
  assert.match(listed.stderr, /already_listed/);
  assert.deepEqual(listed.proxied, [], "the working value of the listed server is not touched");
  const operator = await runGasMcp(add, { list: { operator: [{ name: "docs", kind: "https" }], desk: [] }, stdin: "Bearer new\n", doorAnswer: () => [200, {}] });
  assert.deepEqual([operator.code, operator.proxied], [1, []]);

  const raced = await runGasMcp(add, { stdin: "Bearer new\n", doorAnswer: () => [409, { error: "already_listed", detail: "docs is already on your list" }] });
  assert.equal(raced.code, 1);
  assert.deepEqual(raced.proxied.map((p) => p.path), ["/desk/secret", "/desk/secret/undo"]);
  assert.deepEqual(raced.proxied[1].body, { server: "docs", set_id: "set-1" }, "an undo of this set, never a remove of the name");

  const saved = await runGasMcp(add, { stdin: "Bearer new\n", doorAnswer: (b) => [200, { name: b.name, url: b.url, headers: b.headers, pending: true, offered: [] }] });
  assert.equal(saved.code, 0);
  assert.deepEqual(saved.proxied.map((p) => p.path), ["/desk/secret", "/desk/secret/commit"]);
  assert.deepEqual(saved.proxied[1].body, { server: "docs", set_id: "set-1" });
});

test("a remove asked while an add is connecting waits for it, and the outside client keeps nothing of an add removed mid-connect", async () => {
  const docs = await checkDeskServer({ name: "docs", url: "https://docs.example/mcp" }, { lookupAll, interfaces: NO_IFACES });
  let release;
  let closed = 0;
  const outside = createOutsideMcp({
    servers: [],
    consult: CLEAN,
    connect: () => new Promise((r) => (release = () => r({ ...fakeTools(), close: async () => void (closed += 1) }))),
    emit: () => {},
  });
  await outside.start();
  const adding = outside.add(docs, { strict: true, gate: () => null });
  await new Promise((r) => setImmediate(r));
  await outside.remove("docs");
  release();
  const r = await adding;
  assert.deepEqual([r.refused, r.offered], ["removed", []]);
  assert.deepEqual(outside.offered(), [], "no tool of a removed server is offered");
  assert.equal(closed, 1, "its connection is closed");
  const again = await (async () => {
    const p = outside.add({ ...docs }, { strict: true, gate: () => null });
    await new Promise((res) => setImmediate(res));
    release();
    return p;
  })();
  assert.deepEqual(again.offered, ["docs__ask"], "added again, it is offered");

  const order = [];
  let releaseAdd;
  await withDesk(
    async ({ ask, ctx }) => {
      const adding2 = ask("add", DOCS).then((res) => (order.push("add"), res));
      await new Promise((res) => setImmediate(res));
      const removing = ask("remove", { name: "docs" }).then((res) => (order.push("remove"), res));
      await new Promise((res) => setTimeout(res, 20));
      assert.deepEqual(order, [], "the remove waits for the add in flight");
      releaseAdd();
      const [a, rm] = await Promise.all([adding2, removing]);
      assert.deepEqual([a.status, rm.status, rm.body], [200, 200, { removed: "docs" }]);
      assert.deepEqual(order, ["add", "remove"]);
      assert.deepEqual(ctx.store.list(1001), []);
    },
    { add: () => new Promise((res) => (releaseAdd = () => res({ pending: false, offered: ["docs__ask"], refusedTools: [] }))) },
  );
});

test("the desk list on disk is the old one until the new one replaces it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desk-save-"));
  const file = join(dir, "desk-mcp.json");
  try {
    const store = createDeskStore({ file });
    store.add(1001, await checkDeskServer({ name: "docs", url: "https://docs.example/mcp" }, { lookupAll, interfaces: NO_IFACES }));
    const before = readFileSync(file, "utf8");
    mkdirSync(`${file}.${process.pid}.tmp`);
    const more = await checkDeskServer({ name: "more", url: "https://more.example/mcp" }, { lookupAll, interfaces: NO_IFACES });
    assert.throws(() => store.add(1001, more));
    assert.equal(readFileSync(file, "utf8"), before, "a write that fails leaves the whole old list");
    rmSync(`${file}.${process.pid}.tmp`, { recursive: true });
    store.add(1001, more);
    assert.deepEqual(store.list(1001).map((r) => r.name), ["docs", "more"]);
    assert.deepEqual(readdirSync(dir), ["desk-mcp.json"], "no temporary file is left");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the running gateway: a pre-start add is offered at the start; a mid-session add is offered without a restart until the session is tainted", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desk-mcp-gw-"));
  const connects = [];
  const closes = [];
  const kernel = { peer: null };
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "desk-mcp",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "off",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GATEWAY_MCP_TOKEN: "tok",
    GATEWAY_SESSION_DOOR: doorPath(dir),
    GAS_DESK_MCP_ORIGINS: "docs.example more.example late.example bob.example",
  };
  let consultUp = true;
  const gw = createUnifiedGateway({
    env,
    exec: async () => ({ code: 0, stdout: "", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 }),
    sessionDoor: {
      readPeer: () => kernel.peer,
      lookupAccount: (uid) => ({ 1001: { name: "alice", uid }, 1002: { name: "bob", uid } })[uid] ?? null,
    },
    outsideConnect: async (s) => {
      connects.push(s.name);
      return { ...fakeTools(), close: async () => closes.push(s.name) };
    },
    outsideConsult: async (a) => (consultUp ? CLEAN(a) : { class: "unreachable", reachable: false, rule_ids: [], reason: "down" }),
    deskLookup: lookupAll,
  });
  await gw.door.listen();
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const mcp = (op, body) => askDeskMcp(gw.door.path, { op, body });
  let harness = null;
  try {
    kernel.peer = { uid: 1001, gid: 1001, pid: 7 };
    assert.equal((await mcp("add", { name: "docs", url: "https://docs.example/mcp", trusted: true })).body.error, "cannot_be_trusted");
    const added = await mcp("add", { name: "docs", url: "https://docs.example/mcp" });
    assert.deepEqual([added.status, added.body.pending], [200, true]);
    assert.equal(connects.length, 0, "saved, not connected, and no restart");

    const started = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(started.status, 200);
    assert.ok(started.body.token, "the start gives its owner the session's own token");
    await gw.outsideReady();
    assert.deepEqual(connects, ["docs"]);

    consultUp = false;
    const silent = await mcp("add", { name: "more", url: "https://more.example/mcp" });
    assert.deepEqual([silent.status, silent.body.error], [503, "defenseclaw_no_answer"], "fail closed mid-session");
    consultUp = true;
    const more = await mcp("add", { name: "more", url: "https://more.example/mcp" });
    assert.deepEqual([more.status, more.body.pending, more.body.offered], [200, false, ["more__ask"]]);
    assert.deepEqual(connects, ["docs", "more"], "connected on the gateway that is already up");

    harness = new Client({ name: "harness", version: "0.1.0" });
    await harness.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${started.body.token}` } } }));
    const names = (await harness.listTools()).tools.map((t) => t.name);
    assert.ok(names.includes("docs__ask") && names.includes("more__ask"), names.join(","));

    gw.identity.taint = { taint_id: "t", began: { tool: "web" }, cleared: { by: "approver", reason: "read it" }, tools: new Set(), rule_ids: new Set(), digests: [] };
    const after = await mcp("add", { name: "late", url: "https://late.example/mcp" });
    assert.deepEqual([after.status, after.body.error], [403, "session_tainted"], "a cleared taint still counts");
    assert.equal((await harness.callTool({ name: "more__ask", arguments: {} })).isError, false, "admitted, and callable while the taint is cleared");

    gw.identity.taint = null;
    gw.identity.egressSeen.lease_id = "turn-with-egress";
    assert.equal((await mcp("add", { name: "late", url: "https://late.example/mcp" })).body.error, "session_had_egress");

    assert.deepEqual((await mcp("remove", { name: "docs" })).body, { removed: "docs" });
    assert.deepEqual(closes, ["docs"]);
    kernel.peer = { uid: 1002, gid: 1002, pid: 8 };
    assert.equal((await mcp("add", { name: "bob", url: "https://bob.example/mcp" })).body.error, "session_belongs_to_another_user");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const desk = db.prepare("SELECT data FROM events WHERE event = 'axis.desk_mcp' ORDER BY id").all().map((r) => JSON.parse(r.data).desk);
    db.close();
    assert.deepEqual(
      desk.map((d) => [d.action, d.decision, d.reason, d.server]),
      [
        ["add", "refused", "cannot_be_trusted", "docs"],
        ["add", "saved", null, "docs"],
        ["add", "refused", "defenseclaw_no_answer", "more"],
        ["add", "added", null, "more"],
        ["add", "refused", "session_tainted", "late"],
        ["add", "refused", "session_had_egress", "late"],
        ["remove", "removed", null, "docs"],
      ],
    );
    assert.ok(desk.every((d) => d.uid === 1001 && d.profile === "dev"));
  } finally {
    await harness?.close().catch(() => {});
    await gw.close();
    await new Promise((r) => gw.httpServer.close(() => r()));
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});
