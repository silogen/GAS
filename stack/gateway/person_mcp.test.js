// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-person sign-in to an outside MCP server, end to end in one process:
// people sign in on the credential proxy's sign-in socket, each person's
// gateway starts its session at its session door, and the gateways share one
// ledger, which the proxy's broker check reads (broker/checks.js). The
// authorization server and the MCP server are stand-ins; the MCP server takes
// only tokens issued for it and answers whose they are.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { request } from "node:http";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { askSessionDoor } from "./session_door.js";
import { createUnifiedGateway } from "./unified_server.js";
import { retireLeaseCone } from "./tool_plane/broker.js";
import { checkPersonLease } from "../broker/checks.js";
import { personTokenHttp, startCredentialProxy } from "../shared/credential_proxy.js";
import { readPeerCred } from "../shared/peercred.js";
import { personServersFromEnv, productionPersonReasons } from "../shared/person_auth.js";
import { PersonSignin, PersonTokenStore } from "../shared/person_signin.js";
import { startFakeAuthorizationServer } from "../shared/testing/fake_authorization_server.js";
import { startFakeBearerMcpServer } from "../shared/testing/fake_bearer_mcp_server.js";

const ACCOUNTS = { 1001: "alice", 1002: "bob", 1003: "carol" };
const lookupAccount = (uid) => (ACCOUNTS[uid] ? { name: ACCOUNTS[uid], uid } : null);
const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
const GATEWAY_UID = 990;
const PROXY_UID = 985;

const sockPath = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-${name}-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, `${name}.sock`);
const script = (name) => fileURLToPath(new URL(`../scripts/${name}`, import.meta.url));

/** Runs a script; `onOut` sees its stdout as it comes, `env` is added to this process's. Resolves { code, stdout, stderr }. */
function run(file, args, { onOut = () => {}, env = {} } = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [file, ...args], { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => {
      stdout += c;
      onOut(stdout);
    });
    child.stderr.on("data", (c) => (stderr += c));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.end();
  });
}

/** One ask on the sign-in socket, as scripts/gas_signin.mjs makes it. */
function askSignin(sock, method, path, body = null) {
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

function filesUnder(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...filesUnder(p));
    else if (st.isFile()) out.push(p);
  }
  return out;
}

async function world() {
  const dir = mkdtempSync(join(tmpdir(), "person-mcp-"));
  const as = await startFakeAuthorizationServer();
  const mcp = await startFakeBearerMcpServer({ authorizationServer: as });
  const servers = JSON.stringify([
    { name: "docs", url: mcp.url, auth: "person", oauth: { authorization_server: as.issuer, client_id: "gas-test", scopes: ["read"] } },
  ]);
  const auditDb = join(dir, "audit.db");
  const gateways = [];
  const clients = [];
  const logs = [];
  let signer = null;
  // The broker's answer, from the gateways' shared ledger.
  const broker = async (msg) => {
    const out = checkPersonLease(gateways[0].gw.sink, msg);
    return out.ok ? { ok: true, uid: out.uid } : { ok: false, error: out.reason };
  };
  const store = new PersonTokenStore(join(dir, "cred", "tokens.json"));
  const signin = new PersonSignin({ servers: personServersFromEnv({ GAS_MCP_SERVERS: servers }), store, broker, log: (m) => logs.push(m), minPollMs: 5 });
  const proxy = await startCredentialProxy({
    ticketSockPath: sockPath(dir, "ticket"),
    person: {
      signin,
      sockPath: sockPath(dir, "signin"),
      peerOf: () => (signer === null ? null : { uid: signer, pid: 4242 }),
      ownUid: PROXY_UID,
      gatewayUid: GATEWAY_UID,
      log: (m) => logs.push(m),
    },
  });
  assert.equal(proxy.url, null, "no App, no git hop");

  async function signIn(uid, subject) {
    signer = uid;
    const s = await askSignin(proxy.signinSock, "POST", "/signin/start", { server: "docs" });
    assert.equal(s.status, 200, JSON.stringify(s.body));
    const done = askSignin(proxy.signinSock, "POST", "/signin/finish", { signin_id: s.body.signin_id });
    as.approve(s.body.user_code, subject);
    const f = await done;
    assert.deepEqual([f.status, f.body.uid, f.body.server], [200, uid, "docs"], JSON.stringify(f.body));
  }

  async function gateway(uid, session, extra = {}) {
    const env = {
      AUDIT_DB: auditDb,
      GAS_POLICY_ENGINES: "none",
      GAS_LAYOUT: "user",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: session,
      LEMON_CLASSIFY: "off",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GATEWAY_MCP_TOKEN: "tok",
      GATEWAY_SESSION_DOOR: sockPath(dir, `door-${session}`),
      GATEWAY_CREDENTIAL_TICKET_SOCK: proxy.ticketSock,
      GAS_MCP_SERVERS: servers,
      ...extra,
    };
    for (const [k, v] of Object.entries(env)) if (v === null) delete env[k];
    const gw = createUnifiedGateway({ env, exec: okExec, sessionDoor: { readPeer: () => ({ uid, gid: uid, pid: uid + 1 }), lookupAccount } });
    gateways.push({ gw });
    if (gw.door) await gw.door.listen();
    await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
    const started = gw.door ? await askSessionDoor(gw.door.path, { start: true, newWork: true }) : null;
    await gw.outsideReady();
    await gw.personReady();
    const harness = new Client({ name: "harness", version: "0.1.0" });
    await harness.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
        requestInit: { headers: { Authorization: `Bearer ${started?.body?.token ?? "tok"}` } },
      }),
    );
    clients.push(harness);
    const call = async () => {
      const res = await harness.callTool({ name: "docs__whoami", arguments: {} });
      return { isError: res.isError === true, text: res.content.map((b) => b.text).join("") };
    };
    const tools = async () => (await harness.listTools()).tools.map((t) => t.name);
    return { gw, env, started, call, tools, root: started?.body?.lease_id ?? null };
  }

  const rows = (event, session) => {
    const db = new Database(auditDb, { readonly: true });
    try {
      return db
        .prepare("SELECT data FROM events WHERE event = ? ORDER BY id")
        .all(event)
        .map((r) => JSON.parse(r.data))
        .filter((r) => !session || r.identity?.session === session);
    } finally {
      db.close();
    }
  };

  const close = async () => {
    for (const c of clients) await c.close().catch(() => {});
    for (const { gw } of [...gateways].reverse()) {
      await new Promise((r) => gw.httpServer.close(() => r()));
      await gw.close();
    }
    await proxy.close();
    await mcp.close();
    await as.close();
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  };
  return { dir, as, mcp, proxy, store, signin, logs, signIn, gateway, rows, close, setSigner: (uid) => (signer = uid) };
}

test("two people's sessions each reach the server as themselves, and one's session cannot get the other's token", async () => {
  const w = await world();
  try {
    await w.signIn(1001, "alice");
    await w.signIn(1002, "bob");
    const a = await w.gateway(1001, "s-alice");
    const b = await w.gateway(1002, "s-bob");
    assert.equal(a.started.body.signin_required, undefined);
    assert.ok((await a.tools()).includes("docs__whoami"));
    assert.deepEqual(await a.call(), { isError: false, text: "alice" });
    assert.deepEqual(await b.call(), { isError: false, text: "bob" });

    const ask = (lease_id, uid) => personTokenHttp(w.proxy.ticketSock, { server: "docs", url: w.mcp.url, lease_id, uid, session: "s-x" });
    assert.equal((await ask(a.root, 1002)).reason, "uid_mismatch", "bob's uid under alice's root");
    assert.equal((await ask(b.root, 1001)).reason, "uid_mismatch", "alice's uid under bob's root");
    assert.equal((await personTokenHttp(w.proxy.ticketSock, { server: "docs", url: `${w.mcp.base}/elsewhere`, lease_id: a.root, uid: 1001 })).reason, "url_mismatch");

    const load = w.rows("axis.outside_tools", "s-alice").find((r) => r.outside.server === "docs");
    assert.deepEqual([load.outside.auth, load.outside.uid, load.outside.offered.map((o) => o.offered)], ["person", 1001, ["docs__whoami"]]);
    const sent = w.rows("axis.outside_call", "s-bob").find((r) => r.call.server === "docs");
    assert.deepEqual([sent.call.auth, sent.call.uid, sent.call.decision], ["person", 1002, "sent"]);
  } finally {
    await w.close();
  }
});

test("no token reaches the ledger, a file the gateway writes or its environment; each went only to the server it was issued for", async () => {
  const w = await world();
  try {
    await w.signIn(1001, "alice");
    const a = await w.gateway(1001, "s-alice");
    assert.equal((await a.call()).text, "alice");
    const secrets = [...w.as.accessTokens(), ...w.as.refreshTokens()];
    assert.ok(secrets.length >= 2);
    const store = w.store.path;
    for (const file of filesUnder(w.dir)) {
      if (file === store) continue;
      const bytes = readFileSync(file, "latin1");
      for (const s of secrets) assert.ok(!bytes.includes(s), `${file} holds a token`);
    }
    assert.ok(!secrets.some((s) => JSON.stringify(a.env).includes(s) || JSON.stringify(process.env).includes(s)));
    for (const line of w.logs) assert.ok(!secrets.some((s) => line.includes(s)), line);
    const sentWith = w.mcp.seen.map((r) => r.authorization.replace(/^Bearer /, ""));
    assert.ok(sentWith.length > 0 && sentWith.every((t) => w.as.introspect(t)?.resource === w.mcp.url));
  } finally {
    await w.close();
  }
});

test("a person who has not signed in gets none of the server's tools, a row that says signin_required, and the door names the command", async () => {
  const w = await world();
  try {
    const c = await w.gateway(1003, "s-carol");
    assert.equal(c.started.status, 200);
    const [needed] = c.started.body.signin_required;
    assert.equal(needed.server, "docs");
    assert.match(needed.command, /gas_signin\.mjs docs$/);
    assert.deepEqual((await askSessionDoor(c.gw.door.path)).body.signin_required, c.started.body.signin_required, "the session's view says so too");
    assert.ok(!(await c.tools()).includes("docs__whoami"));
    const load = w.rows("axis.outside_tools", "s-carol").find((r) => r.outside.server === "docs");
    assert.deepEqual(
      [load.outside.auth, load.outside.uid, load.outside.signin_required, load.outside.error, load.outside.offered],
      ["person", 1003, true, "signin_required", []],
    );
    assert.equal(w.mcp.seen.length, 0, "nothing was sent to the server without a token");
  } finally {
    await w.close();
  }
});

test("revoking the session's root stops the token's use", async () => {
  const w = await world();
  try {
    await w.signIn(1001, "alice");
    const a = await w.gateway(1001, "s-alice");
    assert.equal((await a.call()).text, "alice");
    const seen = w.mcp.seen.length;
    retireLeaseCone(a.gw.sink, a.root);
    const after = await a.call();
    assert.equal(after.isError, true);
    assert.match(after.text, /not available to this session \(lease_not_active\)/);
    assert.equal(w.mcp.seen.length, seen, "the request never left");
    const failed = w.rows("axis.outside_call", "s-alice").at(-1);
    assert.deepEqual([failed.call.decision, failed.call.reason, failed.call.uid], ["failed", "lease_not_active", 1001]);
  } finally {
    await w.close();
  }
});

test("a token the server refuses is refreshed once; when the refresh is refused too, the call names the sign-in command", async () => {
  const w = await world();
  try {
    await w.signIn(1001, "alice");
    const a = await w.gateway(1001, "s-alice");
    assert.equal((await a.call()).text, "alice");
    for (const t of w.as.accessTokens()) w.as.revokeAccess(t);
    assert.deepEqual(await a.call(), { isError: false, text: "alice" }, "refreshed and resent");
    assert.ok(w.logs.some((l) => /person token: uid 1001 docs: refreshed \(the server refused it\)/.test(l)));

    w.as.revokeAllFor("alice");
    const expired = await a.call();
    assert.equal(expired.isError, true);
    assert.match(expired.text, /not signed in to it, or the sign-in expired\. They sign in on the host with: .*gas_signin\.mjs docs/);
    const failed = w.rows("axis.outside_call", "s-alice").at(-1);
    assert.deepEqual([failed.call.decision, failed.call.reason], ["failed", "signin_required"]);
    assert.equal(w.store.get(1001, "docs"), null);
  } finally {
    await w.close();
  }
});

test("the sign-in socket: only a person signs in, as the uid the kernel names; status and sign-out are theirs alone", async () => {
  const w = await world();
  try {
    for (const [uid, why] of [[0, "peer_is_root"], [GATEWAY_UID, "peer_is_the_gateway"], [PROXY_UID, "peer_is_the_proxy"], [null, "peer_unreadable"]]) {
      w.setSigner(uid);
      const r = await askSignin(w.proxy.signinSock, "POST", "/signin/start", { server: "docs" });
      assert.deepEqual([r.status, r.body.reason], [403, why]);
    }
    await w.signIn(1001, "alice");
    w.setSigner(1002);
    const bob = await askSignin(w.proxy.signinSock, "GET", "/signin/status");
    assert.deepEqual([bob.body.uid, bob.body.servers.map((s) => [s.server, s.signed_in])], [1002, [["docs", false]]]);
    assert.equal((await askSignin(w.proxy.signinSock, "POST", "/signout", { server: "docs" })).body.was_signed_in, false, "bob cannot sign alice out");
    w.setSigner(1001);
    assert.deepEqual((await askSignin(w.proxy.signinSock, "GET", "/signin/status")).body.servers.map((s) => [s.server, s.signed_in, s.scope]), [["docs", true, "read"]]);
    assert.equal((await askSignin(w.proxy.signinSock, "POST", "/signout", { server: "docs" })).body.was_signed_in, true);
    assert.ok(w.logs.some((l) => /person sign-in: refused uid 0 \(pid 4242\): peer_is_root/.test(l)));
  } finally {
    await w.close();
  }
});

test("gas_signin.mjs signs the person in by the device flow, shows what they are signed in to, and signs them out", async () => {
  const w = await world();
  try {
    w.setSigner(1001);
    let approved = false;
    const signedIn = await run(script("gas_signin.mjs"), ["docs", "--sock", w.proxy.signinSock], {
      onOut: (out) => {
        const code = /enter the code\n\n {4}(\S+)/.exec(out)?.[1];
        if (code && !approved) {
          approved = true;
          w.as.approve(code, "alice");
        }
      },
    });
    assert.equal(signedIn.code, 0, signedIn.stderr);
    assert.match(signedIn.stdout, /open http:\/\/127\.0\.0\.1:\d+\/oauth\/activate on any machine/);
    assert.match(signedIn.stdout, /Signed in to docs as uid 1001 \(scope read\)\. Sessions you start from now on reach docs as you\./);
    const status = await run(script("gas_signin.mjs"), ["--status", "--sock", w.proxy.signinSock]);
    assert.equal(status.code, 0, status.stderr);
    assert.match(status.stdout, /uid 1001:\n {2}docs {2}signed in, scope read, token until \S+, refreshable/);
    const out = await run(script("gas_signin.mjs"), ["--signout", "docs", "--sock", w.proxy.signinSock]);
    assert.match(out.stdout, /Signed out of docs/);
    const refused = await run(script("gas_signin.mjs"), ["nope", "--sock", w.proxy.signinSock]);
    assert.deepEqual([refused.code, refused.stderr.trim()], [1, "[gas-signin] refused: unknown_server"]);
    const usage = await run(script("gas_signin.mjs"), ["--status", "docs"]);
    assert.equal(usage.code, 2);
  } finally {
    await w.close();
  }
});

test("session_door.mjs names, on stderr, each server the session goes without and the command that signs the person in", async () => {
  const w = await world();
  try {
    const c = await w.gateway(1003, "s-carol");
    const again = await run(script("session_door.mjs"), ["start", "--door", c.gw.door.path, "--token-file", join(w.dir, "session-token")]);
    assert.equal(again.code, 0, again.stderr);
    assert.match(again.stderr, /\[session-door\] docs: not offered in this session, you have not signed in to it; sign in with: .*gas_signin\.mjs docs/);
  } finally {
    await w.close();
  }
});

test("session_door.mjs keeps the session's token in the home file when $XDG_RUNTIME_DIR is set but does not exist", async () => {
  const w = await world();
  try {
    const c = await w.gateway(1003, "s-carol-home");
    const home = join(w.dir, "home");
    mkdirSync(home);
    const again = await run(script("session_door.mjs"), ["start", "--door", c.gw.door.path], {
      env: { XDG_RUNTIME_DIR: join(w.dir, "no-such-runtime-dir"), HOME: home, USERPROFILE: home, GAS_SESSION_TOKEN_FILE: "" },
    });
    assert.equal(again.code, 0, again.stderr);
    const file = join(home, ".gas-session-token");
    assert.equal(readFileSync(file, "utf8").trim(), c.started.body.token);
    if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.ok(!again.stdout.includes(c.started.body.token), "the token is never printed");
  } finally {
    await w.close();
  }
});

const runs = (cmd, args) => {
  if (process.platform !== "linux") return false;
  try {
    execFileSync(cmd, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
};
const hasCc = runs("cc", ["--version"]);
const hasPython = runs("python3", ["--version"]);
// Without a C compiler, the same read as peercred.c: SO_PEERCRED on stdin, printed as `uid gid pid`.
const PEERCRED_PY = `#!/usr/bin/env python3
import socket, struct
s = socket.socket(fileno=0)
pid, uid, gid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
s.detach()
print(uid, gid, pid)
`;

test("the sign-in socket's caller is the uid the kernel names (SO_PEERCRED)", { skip: !hasCc && !hasPython && "needs Linux, and a C compiler or python3" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "person-kernel-"));
  let bin;
  if (hasCc) {
    const { compilePeercred } = await import("../shared/peercred.js");
    bin = compilePeercred(join(dir, "peercred"));
  } else {
    bin = join(dir, "peercred.py");
    writeFileSync(bin, PEERCRED_PY, { mode: 0o700 });
  }
  const signin = new PersonSignin({ servers: [], store: new PersonTokenStore(join(dir, "cred", "tokens.json")) });
  const proxy = await startCredentialProxy({
    ticketSockPath: join(dir, "ticket.sock"),
    person: { signin, sockPath: join(dir, "signin.sock"), peerOf: (s) => readPeerCred(s, bin) },
  });
  try {
    const r = await askSignin(proxy.signinSock, "GET", "/signin/status");
    assert.equal(r.status, process.getuid() === 0 ? 403 : 200, JSON.stringify(r.body));
    if (process.getuid() !== 0) assert.equal(r.body.uid, process.getuid());
  } finally {
    await proxy.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("without a session door, or without the credential proxy, a person server is not started and its row says why; production refuses both", async () => {
  const w = await world();
  try {
    const doorless = await w.gateway(1001, "s-doorless", { GATEWAY_SESSION_DOOR: null });
    assert.ok(!(await doorless.tools()).includes("docs__whoami"));
    const noProxy = await w.gateway(1001, "s-noproxy", { GATEWAY_CREDENTIAL_TICKET_SOCK: null });
    assert.ok(!(await noProxy.tools()).includes("docs__whoami"));
    const reasons = (s) => w.rows("axis.outside_tools", s).filter((r) => r.outside.server === "docs").map((r) => [r.outside.auth, r.outside.error]);
    assert.deepEqual(reasons("s-doorless"), [["person", "needs_session_door"]]);
    assert.deepEqual(reasons("s-noproxy"), [["person", "no_credential_proxy"]]);
    const servers = doorless.env.GAS_MCP_SERVERS;
    assert.equal(productionPersonReasons({ GAS_MCP_SERVERS: servers }).length, 2);
    assert.deepEqual(productionPersonReasons({ GAS_MCP_SERVERS: servers, GATEWAY_SESSION_DOOR: "/run/gas-session/door.sock", GATEWAY_CREDENTIAL_TICKET_SOCK: "/run/gas-cred/ticket.sock" }), []);
  } finally {
    await w.close();
  }
});
