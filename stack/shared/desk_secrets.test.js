// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A desk server's header values live in the credential proxy (shared/desk_secrets.js):
// set on the sign-in socket as the uid the kernel names, handed to the gateway
// one request at a time, for that uid's live root and that URL only.

import { test } from "node:test";
import assert from "node:assert/strict";
import { request } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { DeskSecrets, headerNamesOf } from "./desk_secrets.js";
import { deskHeadersHttp, startCredentialProxy } from "./credential_proxy.js";
import { PersonTokenStore } from "./person_signin.js";
import { startFakeBearerMcpServer } from "./testing/fake_bearer_mcp_server.js";
import { createOutsideMcp } from "../gateway/outside_mcp.js";

const URL_ = "https://docs.example/mcp";
const sockPath = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-${name}-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, `${name}.sock`);

function world({ owner = 1001 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "desk-secrets-"));
  const store = new PersonTokenStore(join(dir, "cred", "tokens.json"));
  const logs = [];
  const asks = [];
  const broker = async (msg) => {
    asks.push(msg);
    return msg.lease_id === "root-live" ? { ok: true, uid: owner } : { ok: false, error: "lease_not_active" };
  };
  const desk = new DeskSecrets({ store, broker, log: (m) => logs.push(m) });
  return { dir, store, desk, logs, asks, close: () => rmSync(dir, { recursive: true, force: true }) };
}

test("headerNamesOf: a list of unique names; values, reserved and repeated names are refused", () => {
  assert.deepEqual(headerNamesOf(undefined), []);
  assert.deepEqual(headerNamesOf(["Authorization", "X-Api-Key"]), ["Authorization", "X-Api-Key"]);
  assert.throws(() => headerNamesOf({ Authorization: "x" }), (e) => e.code === "header_values_here");
  for (const bad of [["Host"], ["Content-Length"], ["Mcp-Session-Id"], ["a b"], ["X", "x"]]) {
    assert.throws(() => headerNamesOf(bad), (e) => e.code === "bad_headers", JSON.stringify(bad));
  }
});

test("DeskSecrets: set and status name headers, never values; the gateway gets them only for a live root of that uid and that URL", async () => {
  const w = world();
  try {
    assert.equal(w.desk.set(1001, { server: "docs", url: "http://docs.example/mcp", headers: { Authorization: "k" } }).reason, "bad_url");
    assert.equal(w.desk.set(1001, { server: "docs", url: URL_, headers: { Authorization: "a\nb" } }).reason, "bad_header_value");
    assert.equal(w.desk.set(1001, { server: "docs", url: URL_, headers: { Host: "x" } }).reason, "bad_headers");
    const set = w.desk.set(1001, { server: "docs", url: URL_, headers: { Authorization: "Bearer s3cret" } });
    assert.deepEqual({ ...set, set_id: typeof set.set_id }, { ok: true, server: "docs", url: URL_, headers: ["Authorization"], set_id: "string" });
    assert.deepEqual(w.desk.status(1001).map((s) => [s.server, s.url, s.headers]), [["docs", URL_, ["Authorization"]]]);
    assert.deepEqual(w.desk.status(1002), []);
    assert.equal(w.logs.join("\n").includes("s3cret"), false, "a value is never logged");

    const ask = (over) => w.desk.headersFor({ server: "docs", url: URL_, lease_id: "root-live", uid: 1001, session: "s", ...over });
    assert.deepEqual(await ask({}), { ok: true, headers: { Authorization: "Bearer s3cret" } });
    assert.equal(w.asks[0].op, "person.check", "the broker's check a person's sign-in uses");
    assert.equal((await ask({ lease_id: "root-revoked" })).reason, "lease_not_active");
    assert.equal((await ask({ uid: 1002 })).reason, "uid_mismatch", "another uid's session gets nothing");
    assert.equal((await ask({ url: "https://evil.example/mcp" })).reason, "url_mismatch");
    assert.equal((await ask({ server: "other" })).reason, "secret_missing");
    assert.equal((await new DeskSecrets({ store: w.store }).headersFor({ server: "docs", url: URL_, lease_id: "root-live", uid: 1001 })).reason, "no_broker");

    assert.deepEqual(w.desk.remove(1001, "docs"), { ok: true, server: "docs", had: true });
    assert.equal((await ask({})).reason, "secret_missing");
  } finally {
    w.close();
  }
});

test("DeskSecrets: an undo takes back only its own set and restores what it replaced; a commit drops that", async () => {
  const w = world();
  try {
    const value = async () => (await w.desk.headersFor({ server: "docs", url: URL_, lease_id: "root-live", uid: 1001 })).headers?.Authorization ?? null;
    const first = w.desk.set(1001, { server: "docs", url: URL_, headers: { Authorization: "working" } });
    assert.equal(w.desk.commit(1001, "docs", first.set_id).committed, true);
    const second = w.desk.set(1001, { server: "docs", url: URL_, headers: { Authorization: "attempt" } });
    assert.equal(await value(), "attempt");
    assert.deepEqual(w.desk.undo(1001, "docs", second.set_id), { ok: true, server: "docs", undone: true });
    assert.equal(await value(), "working", "the value that was working is back");
    assert.equal(w.desk.undo(1001, "docs", second.set_id).undone, false, "an undo is once");
    assert.equal(w.desk.undo(1001, "docs", first.set_id).undone, false, "a committed set is not taken back");
    assert.equal(w.desk.undo(1001, "docs", undefined).undone, false);

    const a = w.desk.set(1001, { server: "docs", url: URL_, headers: { Authorization: "a" } });
    const b = w.desk.set(1001, { server: "docs", url: URL_, headers: { Authorization: "b" } });
    assert.equal(w.desk.undo(1001, "docs", a.set_id).undone, false, "a later set stands: an older attempt's undo does nothing");
    assert.equal(w.desk.commit(1001, "docs", a.set_id).committed, false);
    assert.equal(w.desk.undo(1001, "docs", b.set_id).undone, true);
    assert.equal(await value(), "a");

    const fresh = w.desk.set(1001, { server: "new", url: URL_, headers: { Authorization: "n" } });
    assert.equal(w.desk.undo(1001, "new", fresh.set_id).undone, true);
    assert.deepEqual(w.desk.status(1001).map((s) => s.server), ["docs"], "a set with nothing before it is undone to nothing");
    assert.equal(JSON.stringify(w.desk.status(1001)).includes("working"), false);
  } finally {
    w.close();
  }
});

function askSock(sock, method, path, body = null) {
  const text = body === null ? "" : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = request(
      { socketPath: sock, method, path, agent: false, ...(text ? { headers: { "content-type": "application/json", "content-length": Buffer.byteLength(text) } } : {}) },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") }));
      },
    );
    req.on("error", reject);
    req.end(text || undefined);
  });
}

test("the credential proxy: a desk user sets values on the sign-in socket as their uid; the gateway asks on the ticket socket", async () => {
  const w = world();
  let peer = { uid: 1001, pid: 4242 };
  const proxy = await startCredentialProxy({
    ticketSockPath: sockPath(w.dir, "ticket"),
    person: { signin: null, desk: w.desk, sockPath: sockPath(w.dir, "signin"), peerOf: () => peer, ownUid: 985, gatewayUid: 990, log: () => {} },
  });
  try {
    assert.equal(proxy.url, null, "no App, no git hop");
    const set = await askSock(proxy.signinSock, "POST", "/desk/secret", { server: "docs", url: URL_, headers: { Authorization: "Bearer s3cret" } });
    assert.deepEqual([set.status, set.body.uid, set.body.headers], [200, 1001, ["Authorization"]]);
    const status = await askSock(proxy.signinSock, "GET", "/desk/status");
    assert.equal(JSON.stringify(status.body).includes("s3cret"), false);
    assert.equal((await askSock(proxy.signinSock, "POST", "/signin/start", { server: "docs" })).status, 404, "no person servers here");

    peer = { uid: 0, pid: 1 };
    assert.equal((await askSock(proxy.signinSock, "POST", "/desk/secret", { server: "docs", url: URL_, headers: { Authorization: "x" } })).body.reason, "peer_is_root");
    peer = { uid: 990, pid: 2 };
    assert.equal((await askSock(proxy.signinSock, "GET", "/desk/status")).body.reason, "peer_is_the_gateway", "the gateway's account cannot read or set them");

    const got = await deskHeadersHttp(proxy.ticketSock, { server: "docs", url: URL_, lease_id: "root-live", uid: 1001, session: "s" });
    assert.deepEqual(got, { ok: true, headers: { Authorization: "Bearer s3cret" } });
    assert.equal((await deskHeadersHttp(proxy.ticketSock, { server: "docs", url: URL_, lease_id: "root-live", uid: 1002 })).reason, "uid_mismatch");
    assert.equal((await deskHeadersHttp("", { server: "docs" })).reason, "no_proxy");
    const raw = readFileSync(w.store.path, "utf8");
    assert.ok(raw.includes("desk:docs"), "kept in the proxy's own store");
  } finally {
    await proxy.close();
    w.close();
  }
});

test("end to end: a desk server's MCP requests carry the value the proxy hands out, and none once the root is not live", async () => {
  const w = world();
  let resource = null;
  const mcp = await startFakeBearerMcpServer({
    authorizationServer: { issuer: "https://as.example", introspect: (t) => (t === "s3cret" ? { resource, subject: "alice" } : null) },
  });
  resource = mcp.url;
  // The fixture speaks plain http on loopback, which a desk entry refuses, so
  // its row is put in the store directly and the transport is a plain fetch.
  w.store.put(1001, "desk:docs", { url: mcp.url, headers: { Authorization: "Bearer s3cret" }, set_at: 0 });
  const proxy = await startCredentialProxy({
    ticketSockPath: sockPath(w.dir, "ticket"),
    person: { signin: null, desk: w.desk, sockPath: sockPath(w.dir, "signin"), peerOf: () => null, log: () => {} },
  });
  let lease = "root-live";
  const outside = createOutsideMcp({
    servers: [],
    consult: null,
    deskTransport: () => fetch,
    deskHeaders: ({ server, url }) => deskHeadersHttp(proxy.ticketSock, { server, url, lease_id: lease, uid: 1001, session: "s" }),
  });
  const entry = { name: "docs", url: mcp.url, desk: true, headerNames: ["Authorization"], headers: null, trusted: false, auth: null, oauth: null };
  try {
    await outside.start();
    const added = await outside.add(entry);
    assert.deepEqual(added.offered, ["docs__whoami"]);
    const r = await outside.call("docs__whoami", {});
    assert.deepEqual([r.isError, r.content[0].text], [false, "alice"]);
    assert.ok(mcp.seen.length > 0 && mcp.seen.every((s) => s.authorization === "Bearer s3cret"));
    lease = "root-revoked";
    const after = await outside.call("docs__whoami", {});
    assert.equal(after.isError, true, "the root is no longer live: the proxy hands out nothing, and nothing is sent");
    assert.match(after.content[0].text, /lease_not_active/);
  } finally {
    await outside.close();
    await proxy.close();
    await mcp.close();
    w.close();
  }
});
