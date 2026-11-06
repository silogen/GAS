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
import { connect as connectSocket, createServer as createTcpServer } from "node:net";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { askSessionDoor, createSessionDoor, openDoorTerminal, sessionDoorFromEnv } from "./session_door.js";
import { encodeFrame, FRAME, FrameReader, readAnswer } from "../isolation_sandbox/client/terminal.js";
import { createDoorTerminal } from "./door_terminal.js";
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

async function withDoor(fn, { env = {}, ownUid = 990, onStart = null, terminal = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "session-door-"));
  const kernel = fakeKernel();
  const identity = new SessionIdentity({ AXIS_SESSION: "s-door", ...env });
  const refused = [];
  const asks = [];
  let starts = 0;
  const door = createSessionDoor({
    config: sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: doorPath(dir), ...env }),
    identity,
    start: async (a) => {
      starts += 1;
      asks.push(a);
      return onStart ? onStart(a, identity) : undefined;
    },
    record: (r) => refused.push(r),
    terminal,
    readPeer: kernel.readPeer,
    lookupAccount,
    ownUid,
    env,
  });
  await door.listen();
  try {
    await fn({
      door, identity, kernel, refused, asks,
      starts: () => starts,
      ask: (start, newWork = false, resume = null) => askSessionDoor(door.path, { start, newWork, resume }),
    });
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

test("the session's terminal opens at the door only for the uid that started it, once the gateway lets it in", { skip: process.platform === "win32" }, async () => {
  const opened = [];
  const terminal = {
    open: async ({ peer, size }) => {
      opened.push({ uid: peer.uid, size });
      if (size.rows === 13) return { ok: false, error: "not_the_owner" };
      return {
        ok: true,
        // The answer line, then what comes back, as frames.
        run: async (socket) => {
          socket.write(`${JSON.stringify({ status: "ok", body: { sandbox_id: "sbx-1", pid: 7 } })}\n`);
          socket.on("data", (c) => socket.write(c));
          socket.on("end", () => socket.end());
          await new Promise((resolve) => socket.on("close", resolve));
        },
      };
    },
  };
  await withDoor(
    async ({ door, kernel, refused, ask }) => {
      const knock = (rows = 24) => openDoorTerminal(door.path, { rows, cols: 80, timeoutMs: 5000 });
      kernel.set({ uid: 1001, gid: 1001, pid: 11 });
      await assert.rejects(knock(), (e) => e.status === 403 && e.code === "session_not_started");
      assert.equal((await ask(true)).status, 200);
      kernel.set({ uid: 1002, gid: 1002, pid: 12 });
      await assert.rejects(knock(), (e) => e.status === 403 && e.code === "session_belongs_to_another_user");
      kernel.set({ uid: 1001, gid: 1001, pid: 13 });
      await assert.rejects(knock(0), (e) => e.status === 400 && e.code === "bad_size");
      await assert.rejects(knock(13), (e) => e.status === 409 && e.code === "not_the_owner");

      const { socket, head } = await knock();
      const attached = await readAnswer(socket, { initial: head, who: "gateway" });
      assert.deepEqual([attached.sandboxId, attached.pid], ["sbx-1", 7]);
      socket.write(encodeFrame(FRAME.DATA, Buffer.from("hi")));
      const back = await new Promise((resolve) => socket.once("data", (c) => resolve(attached.reader.push(c))));
      assert.deepEqual(back.map((f) => [f.kind, f.bytes.toString()]), [["data", "hi"]]);
      socket.destroy();

      assert.deepEqual(
        refused.map((r) => [r.route, r.reason, r.peer_uid]),
        [
          ["terminal", "session_not_started", 1001],
          ["terminal", "session_belongs_to_another_user", 1002],
          ["terminal", "not_the_owner", 1001],
        ],
      );
      assert.deepEqual(opened.map((o) => o.size.rows), [13, 24], "the gateway is asked only once the door's own checks pass");
    },
    { terminal },
  );
});

test("a person who leaves while the terminal opens: the relay still lets the helper's attach go and records the end, and the door keeps serving", { skip: process.platform === "win32" }, async () => {
  const until = async (cond) => {
    for (let i = 0; i < 200 && !cond(); i++) await new Promise((resolve) => setTimeout(resolve, 10));
    assert.ok(cond(), "timed out");
  };
  // The helper's end of the terminal, on a loopback pair.
  const [relaySide, helperSide] = await new Promise((resolve) => {
    let ours;
    const server = createTcpServer((theirs) => {
      server.close();
      resolve([ours, theirs]);
    });
    server.listen(0, "127.0.0.1", () => {
      ours = connectSocket(server.address().port, "127.0.0.1");
    });
  });
  let helperGone = false;
  helperSide.on("close", () => {
    helperGone = true;
  });
  helperSide.on("error", () => {});
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  let opening = false;
  const calls = [];
  const sink = {
    brokerRemote: {
      attachTerminal: (a) => (calls.push(["attach", a]), { ok: true, reason: null, lease_id: a.lease_id, lease_epoch: 1 }),
      checkTerminal: () => ({ ok: true, reason: null }),
      detachTerminal: (a) => (calls.push(["detach", a]), { ok: true, reason: null }),
    },
  };
  const terminal = createDoorTerminal({
    sink,
    identity: { session: "s-door", lineageBound: true, lineage: { lease_id: "L-root", campaign_id: "L-root" } },
    terminalSandbox: async () => "sbx-0123456789abcdef",
    socketPath: "/helper.sock",
    attachHelper: async () => {
      opening = true;
      await gate;
      return { socket: relaySide, reader: new FrameReader(), sandboxId: "sbx-0123456789abcdef", pid: 9, frames: [] };
    },
  });
  await withDoor(
    async ({ door, kernel, ask }) => {
      kernel.set({ uid: 1001, gid: 1001, pid: 11 });
      await ask(true);
      const client = connectSocket(door.path);
      await new Promise((resolve) => client.once("connect", resolve));
      client.on("error", () => {});
      client.write(
        "POST /session/terminal?rows=24&cols=80 HTTP/1.1\r\nhost: door\r\nconnection: Upgrade\r\n" +
          "upgrade: gas-terminal\r\ncontent-length: 0\r\n\r\n",
      );
      await until(() => opening);
      // The person leaves, as a client that exits does: its end, before the relay listens.
      client.end();
      await new Promise((resolve) => setTimeout(resolve, 50));
      release();
      await until(() => calls.some(([op]) => op === "detach"));
      assert.equal(calls.find(([op]) => op === "detach")[1].reason, "client_left");
      await until(() => helperGone);
      assert.equal((await ask(false)).status, 200, "the door still answers");
      client.destroy();
    },
    { terminal },
  );
});

test("a door without a terminal refuses one", { skip: process.platform === "win32" }, async () => {
  await withDoor(async ({ door, kernel, ask }) => {
    kernel.set({ uid: 1001, gid: 1001, pid: 11 });
    await ask(true);
    await assert.rejects(openDoorTerminal(door.path, { rows: 24, cols: 80, timeoutMs: 5000 }), (e) => e.code === "no_terminal");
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

test("a start takes new_work or resume, not both, and nothing else", async () => {
  await withDoor(async ({ door, kernel, asks }) => {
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
    assert.deepEqual(await post('{"new_work":"yes"}'), { status: 400, body: { error: "bad_body" } });
    assert.deepEqual(await post("new work"), { status: 400, body: { error: "bad_body" } });
    assert.deepEqual(await post("[]"), { status: 400, body: { error: "bad_body" } });
    for (const resume of ['""', '"a/b"', "5", "null"]) {
      assert.deepEqual(await post(`{"resume":${resume}}`), { status: 400, body: { error: "bad_body" } }, resume);
    }
    assert.deepEqual(await post('{"new_work":true,"resume":"R1"}'), { status: 400, body: { error: "conflicting_intent" } });
    assert.equal((await post("x".repeat(2048))).status, 413);
    assert.equal(door.isBound(), false);
    assert.equal((await post("{}")).status, 200);
    assert.deepEqual(asks, [{ newWork: false, resume: null, first: true }]);
    assert.deepEqual(door.firstAsk(), { newWork: false, resume: null });
  });
});

test("resume is the start's own ask too: it names a lease of the caller's work; a session that has other work refuses it", async () => {
  const theirs = { ok: false, code: "principal_mismatch", candidates: null };
  const onStart = ({ resume }, identity) => {
    if (identity.lineageBound) return { ok: true, minted: false };
    if (resume !== "R-mine") return theirs;
    identity.bindLease({ lease_id: "R-mine", parent_lease_id: null, lease_epoch: 1, campaign_id: "R-mine" });
    return { ok: true, minted: false, lookup: true };
  };
  await withDoor(async ({ door, kernel, asks, ask }) => {
    kernel.set({ uid: 1001, pid: 11 });
    let r = await ask(true, false, "R-theirs");
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.unbound, { code: "principal_mismatch", candidates: [] });
    assert.deepEqual(door.firstAsk(), { newWork: false, resume: "R-theirs" });
    r = await ask(true, false, "R-mine");
    assert.equal(r.body.campaign_id, "R-mine");
    assert.equal((await ask(true, false, "R-mine")).status, 200, "the same work again");
    assert.deepEqual(await ask(true, false, "R-other"), { status: 409, body: { error: "session_has_work", lease_id: "R-mine" } });
    assert.deepEqual(asks.map((a) => [a.resume, a.first]), [["R-theirs", true], ["R-mine", false], ["R-mine", false]]);
  }, { onStart });
});

test("new work is the start's own ask: a start that bound no work names the live work and binds new work when asked again; a session that has its work refuses it", async () => {
  const live = { ok: false, code: "resume_unresolved", candidates: [{ lease_id: "R-old", campaign_id: "R-old" }] };
  const onStart = ({ newWork }, identity) => {
    if (identity.lineageBound) return { ok: true, minted: false };
    if (!newWork) return live;
    identity.bindLease({ lease_id: "R-new", parent_lease_id: null, lease_epoch: 1, campaign_id: "R-new" });
    return { ok: true, minted: true };
  };
  await withDoor(async ({ door, kernel, asks, ask }) => {
    kernel.set({ uid: 1001, pid: 8 });
    let r = await ask(true);
    assert.equal(r.status, 200);
    assert.equal(r.body.lease_id, null);
    assert.deepEqual(r.body.unbound, { code: "resume_unresolved", candidates: ["R-old"] });
    assert.deepEqual((await ask(false)).body.unbound, r.body.unbound, "and says so when asked how the session is");

    kernel.set({ uid: 1002, pid: 9 });
    assert.equal((await ask(true, true)).body.error, "session_belongs_to_another_user", "another uid cannot ask for it");

    kernel.set({ uid: 1001, pid: 8 });
    r = await ask(true, true);
    assert.equal(r.status, 200);
    assert.equal(r.body.lease_id, "R-new");
    assert.equal("unbound" in r.body, false);
    assert.deepEqual(asks, [{ newWork: false, resume: null, first: true }, { newWork: true, resume: null, first: false }]);
    assert.deepEqual(door.firstAsk(), { newWork: false, resume: null }, "the start that bound the session did not ask for it");

    assert.deepEqual(await ask(true, true), { status: 409, body: { error: "session_has_work", lease_id: "R-new" } });
    assert.equal(asks.length, 2, "a refused ask starts nothing");
    assert.equal((await ask(true)).status, 200, "without it, the same session again");
  }, { onStart });

  await withDoor(async ({ door, kernel, asks, ask }) => {
    kernel.set({ uid: 1001, pid: 10 });
    const r = await ask(true, true);
    assert.equal(r.status, 200);
    assert.equal(r.body.lease_id, "R-new");
    assert.deepEqual(door.firstAsk(), { newWork: true, resume: null }, "the start that binds the session can ask for it");
    assert.deepEqual(asks, [{ newWork: true, resume: null, first: true }]);
  }, { onStart });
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
    GAS_POLICY_ENGINES: "none",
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

test("beside live work of the user's the start binds none and names it; new work at the door mints a root the kernel's uid owns", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-work-"));
  const auditDb = join(dir, "audit.db");
  const base = {
    AUDIT_DB: auditDb,
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "off",
    GATEWAY_MCP_TOKEN: "tok",
  };
  const open = [];
  const gateway = (session, { door = true } = {}) => {
    const kernel = fakeKernel();
    kernel.set({ uid: 1001, gid: 1001, pid: 900 + open.length });
    const gw = createUnifiedGateway({
      env: { ...base, AXIS_SESSION: session, ...(door ? { GATEWAY_SESSION_DOOR: doorPath(dir) } : {}) },
      exec: okExec,
      sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
    });
    open.push(gw);
    return gw;
  };
  const shut = async (gw) => {
    open.splice(open.indexOf(gw), 1);
    await gw.close();
  };
  try {
    // alice's earlier work, from before the door (an asserted user), still live.
    const before = gateway("gw-before", { door: false });
    await before.ensureSession();
    const old = before.identity.lineage.lease_id;
    assert.ok(old);
    await shut(before);

    const later = gateway("gw-later");
    await later.door.listen();
    let r = await askSessionDoor(later.door.path, { start: true });
    assert.equal(r.status, 200);
    assert.equal(r.body.lease_id, null);
    assert.deepEqual(r.body.unbound, { code: "resume_unresolved", candidates: [old] });
    assert.equal((await later.runTool("echo hi")).ran, false, "and the session runs nothing");
    r = await askSessionDoor(later.door.path, { start: true, newWork: true });
    assert.equal(r.status, 200);
    const root = r.body.lease_id;
    assert.ok(root && root !== old);
    assert.equal(r.body.campaign_id, root);
    assert.equal("unbound" in r.body, false);
    assert.equal((await later.runTool("echo hi")).ran, true, "it runs under the new root");
    assert.equal((await askSessionDoor(later.door.path, { start: true, newWork: true })).body.error, "session_has_work");
    await shut(later);

    const fresh = gateway("gw-fresh");
    await fresh.door.listen();
    r = await askSessionDoor(fresh.door.path, { start: true, newWork: true });
    assert.equal(r.status, 200);
    const freshRoot = r.body.lease_id;
    assert.ok(freshRoot && ![old, root].includes(freshRoot), "the start that binds the session can ask for it");
    await shut(fresh);

    const db = new Database(auditDb, { readonly: true });
    const row = (id) => ({ ...db.prepare("SELECT parent_lease_id, principal_user, principal_uid, principal_source FROM leases WHERE lease_id = ?").get(id) });
    assert.deepEqual(row(old), { parent_lease_id: null, principal_user: "alice", principal_uid: null, principal_source: null });
    for (const id of [root, freshRoot]) {
      assert.deepEqual(row(id), { parent_lease_id: null, principal_user: "alice", principal_uid: 1001, principal_source: "kernel" }, id);
    }
    const offers = (session) =>
      db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.resume_offer' AND json_extract(data, '$.identity.session') = ?").get(session).n;
    assert.ok(offers("gw-later") >= 1);
    assert.equal(offers("gw-fresh"), 0, "new work offers nothing to resume");
    db.close();
  } finally {
    for (const gw of [...open]) await shut(gw).catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("the person resumes their own work at the door; another account's is refused and recorded, and that start can still ask for new work", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-resume-"));
  const auditDb = join(dir, "audit.db");
  const base = {
    AUDIT_DB: auditDb,
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "",
    LEMON_CLASSIFY: "off",
    GATEWAY_MCP_TOKEN: "tok",
  };
  const open = [];
  const gateway = (session, uid, env = {}) => {
    const kernel = fakeKernel();
    kernel.set({ uid, gid: uid, pid: 700 + open.length });
    const gw = createUnifiedGateway({
      env: { ...base, AXIS_SESSION: session, GATEWAY_SESSION_DOOR: doorPath(dir), ...env },
      exec: okExec,
      sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
    });
    open.push(gw);
    return gw;
  };
  const started = async (session, uid, ask, env) => {
    const gw = gateway(session, uid, env);
    await gw.door.listen();
    return { gw, r: await askSessionDoor(gw.door.path, { start: true, ...ask }) };
  };
  const shut = async (gw) => {
    open.splice(open.indexOf(gw), 1);
    await gw.close();
  };
  try {
    let { gw, r } = await started("gw-alice-1", 1001, { newWork: true });
    const root = r.body.lease_id;
    assert.ok(root);
    await shut(gw);

    ({ gw, r } = await started("gw-bob", 1002, { resume: root }));
    assert.equal(r.status, 200);
    assert.deepEqual([r.body.user, r.body.uid, r.body.lease_id], ["bob", 1002, null]);
    assert.deepEqual(r.body.unbound, { code: "principal_mismatch", candidates: [] });
    r = await askSessionDoor(gw.door.path, { start: true, newWork: true });
    assert.ok(r.body.lease_id && r.body.lease_id !== root, "bob's own new work");
    await shut(gw);

    ({ gw, r } = await started("gw-alice-2", 1001, { resume: root }));
    assert.equal(r.status, 200);
    assert.equal(r.body.campaign_id, root);
    assert.equal((await gw.runTool("echo hi")).ran, true, "it runs under alice's root");
    await shut(gw);

    ({ gw, r } = await started("gw-alice-3", 1001, { resume: "another-root" }, { AXIS_LEASE_ID: root }));
    assert.deepEqual(r.body.unbound, { code: "conflicting_intent", candidates: [] }, "the configuration names other work");
    await shut(gw);

    const db = new Database(auditDb, { readonly: true });
    const refusals = db.prepare("SELECT data FROM events WHERE event = 'axis.lineage.principal_mismatch'").all().map((x) => JSON.parse(x.data));
    db.close();
    assert.equal(refusals.length, 1);
    assert.deepEqual(
      [refusals[0].identity.session, refusals[0].identity.uid, refusals[0].acting_uid, refusals[0].lease_id],
      ["gw-bob", 1002, 1002, root],
    );
    assert.deepEqual(refusals[0].owner, { user: "alice", uid: 1001, source: "kernel" });
  } finally {
    for (const gw of [...open]) await shut(gw).catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});
