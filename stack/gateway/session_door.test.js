// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The session door: the session is the account the kernel names for whoever
// starts it there, nothing in the session runs before that, and the session
// and its leases record that account as verified.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { request } from "node:http";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { askSessionDoor, createSessionDoor, sessionDoorFromEnv } from "./session_door.js";
import { createUnifiedGateway } from "./unified_server.js";
import { SessionIdentity } from "./tool_plane/identity.js";

const ACCOUNTS = { 0: "root", 990: "gas", 1001: "alice", 1002: "bob" };
const lookupAccount = (uid) => (ACCOUNTS[uid] ? { name: ACCOUNTS[uid], uid } : null);

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

function doorPath(dir) {
  return process.platform === "win32"
    ? `\\\\.\\pipe\\gas-door-${process.pid}-${Math.random().toString(16).slice(2)}`
    : join(dir, "door.sock");
}

/** The kernel's answer for the next connection, set by the test before it knocks. */
function fakeKernel() {
  let next = null;
  return { set: (peer) => { next = peer; }, readPeer: () => next };
}

async function withDoor(fn, { env = {}, ownUid = 990 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "session-door-"));
  const kernel = fakeKernel();
  const identity = new SessionIdentity({ AXIS_SESSION: "s-door", ...env });
  const refused = [];
  let starts = 0;
  const door = createSessionDoor({
    config: sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: doorPath(dir), ...env }),
    identity,
    start: async () => {
      starts += 1;
    },
    record: (r) => refused.push(r),
    readPeer: kernel.readPeer,
    lookupAccount,
    ownUid,
    env,
  });
  await door.listen();
  try {
    await fn({ door, identity, kernel, refused, starts: () => starts, ask: (start) => askSessionDoor(door.path, { start }) });
  } finally {
    await door.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("sessionDoorFromEnv: off without GATEWAY_SESSION_DOOR; AXIS_USER names the desk; the system layout keeps the gateway's own account out", () => {
  assert.equal(sessionDoorFromEnv({}), null);
  assert.deepEqual(sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: "/run/gas-session/door.sock", GATEWAY_SESSION_DOOR_GID: "977", AXIS_USER: "alice" }), {
    path: "/run/gas-session/door.sock", gid: 977, deskUser: "alice", refuseOwnUid: true,
  });
  const dev = sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: "/tmp/d.sock", GAS_LAYOUT: "user" });
  assert.equal(dev.gid, null);
  assert.equal(dev.deskUser, null);
  assert.equal(dev.refuseOwnUid, false);
  assert.throws(() => sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: "/tmp/d.sock", GATEWAY_SESSION_DOOR_GID: "gas-session" }), /not a gid/);
});

test("the first caller owns the session; the same uid gets it again; another uid is refused and recorded", async () => {
  await withDoor(async ({ door, identity, kernel, refused, starts, ask }) => {
    kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
    let r = await ask(false);
    assert.deepEqual(r.body, { started: false, session: "s-door", you: { uid: 1001, user: "alice" } });
    assert.equal(door.isBound(), false, "looking changes nothing");
    assert.equal(starts(), 0);

    r = await ask(true);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { session: "s-door", user: "alice", uid: 1001, user_source: "kernel", lease_id: null, campaign_id: null });
    assert.deepEqual(await door.bound, { uid: 1001, user: "alice", pid: 4242 });
    assert.equal(identity.userSource, "kernel");
    assert.equal(identity.uid, 1001);

    assert.equal((await ask(true)).status, 200, "the same uid gets the same session");
    assert.equal(starts(), 2);

    kernel.set({ uid: 1002, gid: 1002, pid: 5151 });
    r = await ask(true);
    assert.equal(r.status, 403);
    assert.equal(r.body.error, "session_belongs_to_another_user");
    assert.deepEqual(refused, [{ reason: "session_belongs_to_another_user", peer_uid: 1002, peer_pid: 5151, peer_user: "bob" }]);
    assert.equal(identity.uid, 1001);
    r = await ask(false);
    assert.equal(r.body.started, true);
    assert.deepEqual(r.body.you, { uid: 1002, user: "bob" });
  });
});

test("root, the gateway's own account, an unknown uid, an unreadable peer and anyone but AXIS_USER are refused, and bind nothing", async () => {
  await withDoor(async ({ door, kernel, refused, starts, ask }) => {
    const cases = [
      [{ uid: 0, pid: 1 }, "peer_is_root"],
      [{ uid: 990, pid: 2 }, "peer_is_the_gateway"],
      [{ uid: 4040, pid: 3 }, "peer_has_no_account"],
      [null, "peer_unreadable"],
      [{ uid: 1002, pid: 4 }, "user_mismatch"],
    ];
    for (const [peer, reason] of cases) {
      kernel.set(peer);
      const r = await ask(true);
      assert.equal(r.status, 403, reason);
      assert.equal(r.body.error, reason);
    }
    assert.deepEqual(refused.map((x) => x.reason), cases.map(([, reason]) => reason));
    assert.equal(door.isBound(), false);
    assert.equal(starts(), 0);
    kernel.set({ uid: 1001, pid: 5 });
    assert.equal((await ask(true)).status, 200, "AXIS_USER's own account may");
  }, { env: { AXIS_USER: "alice" } });
});

test("in the user layout the gateway's own account is the person who started it", async () => {
  await withDoor(async ({ kernel, ask }) => {
    kernel.set({ uid: 1001, pid: 6 });
    const r = await ask(true);
    assert.equal(r.status, 200);
    assert.equal(r.body.uid, 1001);
  }, { env: { GAS_LAYOUT: "user" }, ownUid: 1001 });
});

test("a start takes no arguments: what the session works on is the gateway's configuration", async () => {
  await withDoor(async ({ door, kernel }) => {
    kernel.set({ uid: 1001, pid: 7 });
    const post = (body) =>
      new Promise((resolve, reject) => {
        const req = request({ socketPath: door.path, method: "POST", path: "/session/start" }, (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
        });
        req.on("error", reject);
        req.end(body);
      });
    assert.deepEqual(await post('{"lease_id":"someone-elses-root"}'), { status: 400, body: { error: "unknown_field" } });
    assert.equal((await post("x".repeat(2048))).status, 413);
    assert.equal(door.isBound(), false);
    assert.equal((await post("{}")).status, 200);
  });
});

test("the door is the gateway's own socket: 0600, or 0660 under GATEWAY_SESSION_DOOR_GID", { skip: process.platform === "win32" }, async () => {
  await withDoor(async ({ door }) => {
    assert.equal(statSync(door.path).mode & 0o777, 0o600);
  });
  const gid = process.getgid();
  await withDoor(async ({ door }) => {
    const st = statSync(door.path);
    assert.equal(st.mode & 0o777, 0o660);
    assert.equal(st.gid, gid);
  }, { env: { GATEWAY_SESSION_DOOR_GID: String(gid) } });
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

test("the kernel's answer: SO_PEERCRED names this process's own uid", { skip: !hasCc && !hasPython && "needs Linux, and a C compiler or python3" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-kernel-"));
  const identity = new SessionIdentity({ AXIS_SESSION: "s-kernel" });
  const env = {};
  if (!hasCc) {
    env.GAS_PEERCRED_BIN = join(dir, "peercred.py");
    writeFileSync(env.GAS_PEERCRED_BIN, PEERCRED_PY, { mode: 0o700 });
  }
  const door = createSessionDoor({
    config: sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: join(dir, "door.sock"), GAS_LAYOUT: "user" }),
    identity,
    start: async () => {},
    env,
  });
  await door.listen();
  try {
    const me = { uid: process.getuid(), user: userInfo().username };
    assert.deepEqual((await askSessionDoor(door.path)).body.you, me);
    const r = await askSessionDoor(door.path, { start: true });
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.uid, r.body.user, r.body.user_source], [me.uid, me.user, "kernel"]);
    assert.equal((await door.bound).pid > 0, true, "the caller's pid, from the kernel");
  } finally {
    await door.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the gateway runs nothing until the session's user is bound, then records them as the kernel named them", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-gw-"));
  const kernel = fakeKernel();
  const auditDb = join(dir, "audit.db");
  const env = {
    AUDIT_DB: auditDb,
    GAS_POLICY_AUTHORITY: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-door",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "off",
    GATEWAY_MCP_TOKEN: "tok",
    GATEWAY_SESSION_DOOR: doorPath(dir),
  };
  const gw = createUnifiedGateway({ env, exec: okExec, sessionDoor: { readPeer: kernel.readPeer, lookupAccount } });
  await gw.door.listen();
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.httpServer.address().port}`;
  let closed = false;
  try {
    const mcp = (headers = {}) =>
      fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
    assert.equal((await mcp()).status, 401, "without the token, the token is what is missing");
    const early = await mcp({ authorization: "Bearer tok" });
    assert.equal(early.status, 403);
    assert.equal((await early.json()).error, "session_not_started");
    const model = await fetch(`${base}/v1/messages`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    assert.equal(model.status, 403, "no model call before the start either");

    kernel.set({ uid: 1001, gid: 1001, pid: 777 });
    const started = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(started.status, 200);
    assert.deepEqual([started.body.user, started.body.uid, started.body.user_source], ["alice", 1001, "kernel"]);
    assert.ok(started.body.lease_id);
    assert.equal(started.body.campaign_id, started.body.lease_id);
    assert.notEqual((await mcp({ authorization: "Bearer tok" })).status, 403);
    assert.equal(gw.identity.uid, 1001);

    kernel.set({ uid: 1002, gid: 1002, pid: 888 });
    assert.equal((await askSessionDoor(gw.door.path, { start: true })).body.error, "session_belongs_to_another_user");

    // A classified turn, as the inference plane records one, so the call mints its turn's lease.
    gw.turnState.set(gw.identity.session, 0, { envelope: "ReadOnly", category: "Investigation" });
    const run = await gw.runTool("echo hi");
    assert.equal(run.ran, true);
    await gw.close();
    closed = true;

    const db = new Database(auditDb, { readonly: true });
    const event = (name) => JSON.parse(db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id LIMIT 1").get(name).data);
    const start = event("axis.session_start");
    assert.deepEqual(start.identity, { session: "gw-door", user: "alice", user_source: "kernel", uid: 1001, tenant: "client-deskside", device_id: start.identity.device_id });
    assert.deepEqual(start.session_door, { pid: 777 });
    const call = event("axis.toolcall");
    assert.equal(call.identity.uid, 1001);
    assert.equal(call.principal, "alice");
    const refusedRow = event("axis.session_door");
    assert.deepEqual(refusedRow.refused, { reason: "session_belongs_to_another_user", peer_uid: 1002, peer_pid: 888, peer_user: "bob" });
    assert.equal(refusedRow.identity.uid, 1001, "recorded under the session's own user");
    const leases = db.prepare("SELECT lease_id, parent_lease_id, principal_user, principal_uid, principal_source FROM leases").all();
    assert.ok(leases.length >= 2, "the root and the turn under it");
    for (const l of leases) assert.deepEqual([l.principal_user, l.principal_uid, l.principal_source], ["alice", 1001, "kernel"], l.lease_id);
    assert.ok(leases.some((l) => l.lease_id === started.body.lease_id && l.parent_lease_id === null));
    db.close();
  } finally {
    if (!closed) await gw.close();
    await new Promise((r) => gw.httpServer.close(() => r()));
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});
