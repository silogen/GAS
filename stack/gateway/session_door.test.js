// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The session door: the session is the account the kernel names for whoever
// starts it there, nothing in the session runs before that, and the session
// and its leases record that account as verified.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createServer, request } from "node:http";
import { connect as connectSocket, createServer as createNetServer } from "node:net";
import { chmodSync, existsSync, linkSync, mkdtempSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { askDeskMcp, askSessionDoor, createSessionDoor, deskUserNames, doorNotices, holdKey, holdLine, holdTitle, keptLine, loadDeskUsers, openDoorTerminal, sessionDoorFromEnv } from "./session_door.js";
import { encodeFrame, FRAME, FrameReader, readAnswer } from "../isolation_sandbox/client/terminal.js";
import { createDoorTerminal } from "./door_terminal.js";
import { createUnifiedGateway } from "./unified_server.js";
import { outsideServersFromEnv } from "./outside_mcp.js";
import { SessionIdentity } from "./tool_plane/identity.js";
import { retireLeaseCone } from "./tool_plane/broker.js";
import { entryDigest } from "../shared/outside_containment.js";
import { startFakeMcpLauncher } from "../shared/testing/fake_mcp_launcher.js";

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

async function withDoor(fn, { env = {}, ownUid = 990, onStart = null, terminal = null, signinRequired = undefined, deskMcp = null, hold = undefined, classification = undefined, listWork = undefined, workEnded = undefined, endsWithHarness = false } = {}) {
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
    ...(signinRequired ? { signinRequired } : {}),
    ...(deskMcp ? { deskMcp } : {}),
    ...(hold ? { hold } : {}),
    ...(classification ? { classification } : {}),
    ...(listWork ? { listWork } : {}),
    ...(workEnded ? { workEnded } : {}),
    endsWithHarness,
  });
  await door.listen();
  try {
    await fn({
      door, identity, kernel, refused, asks,
      starts: () => starts,
      ask: (start, newWork = false, resume = null) => askSessionDoor(door.path, { start, newWork, resume }),
      askWork: () => askSessionDoor(door.path, { work: true }),
    });
  } finally {
    await door.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("sessionDoorFromEnv: off without GATEWAY_SESSION_DOOR; AXIS_USER names the desk; the system layout keeps the gateway's own account out", () => {
  assert.equal(sessionDoorFromEnv({}), null);
  assert.deepEqual(sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: "/run/gas-session/door.sock", GATEWAY_SESSION_DOOR_GID: "977", AXIS_USER: "alice" }), {
    path: "/run/gas-session/door.sock", gid: 977, deskUser: "alice", deskUsersFile: null, refuseOwnUid: true,
  });
  const dev = sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: "/tmp/d.sock", GAS_LAYOUT: "user" });
  assert.equal(dev.gid, null);
  assert.equal(dev.deskUser, null);
  assert.equal(dev.deskUsersFile, null);
  assert.equal(dev.refuseOwnUid, false);
  assert.equal(
    sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: "/d.sock", GATEWAY_DESK_USERS_FILE: "  /etc/gas/desk-users  " }).deskUsersFile,
    "/etc/gas/desk-users",
  );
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
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { started: true, you: { uid: 1002, user: "bob" } }, "another uid sees that it started, not whose it is");
  });
});

test("once started, only the uid that started the session reads its state", async () => {
  await withDoor(async ({ kernel, ask }) => {
    kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
    assert.equal((await ask(true)).status, 200);

    let r = await ask(false);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, {
      started: true, session: "s-door", user: "alice", uid: 1001, user_source: "kernel", lease_id: null, campaign_id: null,
      you: { uid: 1001, user: "alice" },
    });

    kernel.set({ uid: 0, gid: 0, pid: 1 });
    r = await ask(false);
    assert.deepEqual(r.body, { started: true, you: { uid: 0, user: "root" } });

    kernel.set(null);
    r = await ask(false);
    assert.deepEqual(r.body, { started: true, you: { uid: null, user: null } });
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
    const server = createNetServer((theirs) => {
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

test("both answers list the outside servers the session goes without until its user signs in, and what they run to sign in", async () => {
  let needed = [];
  await withDoor(
    async ({ kernel, ask }) => {
      kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
      assert.equal((await ask(true)).body.signin_required, undefined, "with none, the answer leaves it out");
      needed = [{ server: "github", command: "/opt/gas/bin/node /opt/gas/stack/scripts/gas_signin.mjs github" }];
      assert.deepEqual((await ask(true)).body.signin_required, needed);
      assert.deepEqual((await ask(false)).body.signin_required, needed);
    },
    { signinRequired: () => needed },
  );
});

test("both answers say ends_with_harness only when the session ends with its harness", async () => {
  for (const endsWithHarness of [false, true]) {
    await withDoor(
      async ({ kernel, ask }) => {
        kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
        assert.equal((await ask(true)).body.ends_with_harness, endsWithHarness || undefined);
        assert.equal((await ask(false)).body.ends_with_harness, endsWithHarness || undefined);
      },
      { endsWithHarness },
    );
  }
});

test("the interactive exit hint resumes the work root, not the current turn lease", async () => {
  const terminal = {
    open: async () => ({
      ok: true,
      run: (socket) => new Promise((resolve) => {
        socket.on("error", () => {});
        socket.once("close", resolve);
        socket.resume();
        socket.end(Buffer.concat([
          Buffer.from('{"status":"ok","body":{"sandbox_id":"sbx-exit","pid":7}}\n'),
          encodeFrame(FRAME.EXIT, Buffer.alloc(4)),
        ]));
      }),
    }),
  };
  await withDoor(async ({ door, kernel }) => {
    kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
    const r = await new Promise((resolve) => {
      execFile(
        process.execPath,
        [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), "start", "--interactive", "--quiet", "--door", door.path],
        { timeout: 10_000, env: { ...process.env, GAS_DETACH_KEY: "" } },
        (error, stdout, stderr) => resolve({ error, stderr }),
      );
    });
    assert.ifError(r.error);
    assert.match(r.stderr, /the harness exited with 0/);
    assert.match(r.stderr, /gas claude --resume L-root goes back to this one/);
    assert.doesNotMatch(r.stderr, /gas claude --resume L-turn/);
  }, {
    terminal,
    endsWithHarness: true,
    onStart: (_, identity) => {
      identity.bindLease({ lease_id: "L-turn", campaign_id: "L-root" });
      identity.lineageBound = true;
      return { ok: true };
    },
  });
});

test("both answers carry the current turn's hold while there is one", async () => {
  let current = null;
  await withDoor(
    async ({ kernel, ask }) => {
      kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
      assert.equal((await ask(true)).body.held, undefined, "with none, the answer leaves it out");
      current = { turn: 2, envelope: "WriteCapable", category: "Remediation", state: "pending", waiting: 0 };
      assert.deepEqual((await ask(true)).body.held, current);
      assert.deepEqual((await ask(false)).body.held, current);
    },
    { hold: () => current },
  );
});

test("holdLine words the hold for the session's user", () => {
  const h = { turn: 3, envelope: "WriteCapable", category: "Remediation", since: "2026-11-12T12:01:07Z" };
  assert.equal(holdLine(null), "no turn is held for approval");
  assert.equal(
    holdLine({ ...h, state: "pending", waiting: 2 }),
    "turn 3 asks for WriteCapable (Remediation): held for approval since 2026-11-12T12:01:07Z; 2 calls waiting for the decision",
  );
  assert.equal(
    holdLine({ ...h, state: "approved", decided_by: "bob", decided_at: "2026-11-12T12:01:38Z" }),
    "turn 3: WriteCapable (Remediation) approved by bob at 2026-11-12T12:01:38Z",
  );
  assert.equal(
    holdLine({ ...h, state: "denied", decided_by: "bob", decided_at: "2026-11-12T12:01:38Z" }),
    "turn 3: WriteCapable (Remediation) denied by bob at 2026-11-12T12:01:38Z: the turn stays ReadOnly",
  );
  assert.equal(
    holdLine({ ...h, category: null, state: "no_approver" }),
    "turn 3 asks for WriteCapable, which needs an approver, and no approver service is set: the turn stays ReadOnly",
  );
  assert.equal(
    holdLine({ ...h, state: "expired", decided_at: "2026-11-12T12:11:07Z" }),
    "turn 3: WriteCapable (Remediation) not approved (expired) at 2026-11-12T12:11:07Z: the turn stays ReadOnly",
  );
});

test("deskUserNames and loadDeskUsers: comments and blanks ignored, a bad line or a missing file refuses", () => {
  assert.deepEqual(deskUserNames("# desk\n\nalice\nbob\nalice\n"), { names: ["alice", "bob"] });
  assert.deepEqual(deskUserNames(""), { error: "desk_users_missing" });
  assert.deepEqual(deskUserNames("# only a comment\n"), { error: "desk_users_missing" });
  assert.deepEqual(deskUserNames("alice bob\n"), { error: "desk_users_unreadable" });
  const dir = mkdtempSync(join(tmpdir(), "desk-users-"));
  try {
    assert.equal(loadDeskUsers(join(dir, "missing")).error, "desk_users_missing");
    const file = join(dir, "desk-users");
    writeFileSync(file, "alice\n");
    assert.deepEqual(loadDeskUsers(file), { names: ["alice"] });
    if (process.platform !== "win32" && typeof process.getuid === "function" && process.getuid() !== 0) {
      chmodSync(file, 0);
      try {
        assert.equal(loadDeskUsers(file).error, "desk_users_unreadable");
      } finally {
        chmodSync(file, 0o644);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a desk-users file names every account that may start, and the next start reads a rewrite", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desk-users-"));
  const file = join(dir, "desk-users");
  writeFileSync(file, "alice\n");
  try {
    await withDoor(async ({ door, kernel, ask }) => {
      kernel.set({ uid: 1002, pid: 4 });
      let r = await ask(true);
      assert.equal(r.status, 403);
      assert.equal(r.body.error, "user_mismatch", "AXIS_USER does not add an account the file leaves out");
      assert.equal(door.isBound(), false);
      writeFileSync(file, "# desk users\n\nalice\nbob\n");
      r = await ask(true);
      assert.equal(r.status, 200);
      assert.equal(r.body.user, "bob");
      assert.equal(r.body.uid, 1002);
    }, { env: { AXIS_USER: "alice", GATEWAY_DESK_USERS_FILE: file } });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a second listed desk user is refused while the first caller's session is live", async () => {
  const dir = mkdtempSync(join(tmpdir(), "desk-users-"));
  const file = join(dir, "desk-users");
  writeFileSync(file, "alice\nbob\n");
  try {
    await withDoor(async ({ kernel, ask }) => {
      kernel.set({ uid: 1001, pid: 5 });
      assert.equal((await ask(true)).status, 200);
      kernel.set({ uid: 1002, pid: 6 });
      const r = await ask(true);
      assert.equal(r.status, 403);
      assert.equal(r.body.error, "session_belongs_to_another_user");
    }, { env: { GATEWAY_DESK_USERS_FILE: file } });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a missing desk-users file refuses the start, including AXIS_USER", async () => {
  await withDoor(async ({ door, kernel, ask }) => {
    kernel.set({ uid: 1001, pid: 7 });
    const r = await ask(true);
    assert.equal(r.status, 403);
    assert.equal(r.body.error, "desk_users_missing");
    assert.equal(door.isBound(), false);
  }, { env: { AXIS_USER: "alice", GATEWAY_DESK_USERS_FILE: join(tmpdir(), `no-desk-users-${process.pid}`) } });
});

test("an attached terminal titles a hold only while it waits, and says each decision once", () => {
  const h = { turn: 3, envelope: "WriteCapable", approval_id: "ap-1" };
  assert.equal(holdTitle({ ...h, state: "pending", waiting: 1 }), "turn 3 held for approval of WriteCapable, 1 waiting");
  assert.equal(holdTitle({ ...h, state: "pending" }), "turn 3 held for approval of WriteCapable");
  for (const state of ["approved", "denied", "expired", "no_approver"]) assert.equal(holdTitle({ ...h, state }), null, state);
  assert.equal(holdTitle(null), null);
  // More calls waiting is the same hold; a decision, or the next turn's hold, is a new one.
  assert.equal(holdKey({ ...h, state: "pending", waiting: 1 }), holdKey({ ...h, state: "pending", waiting: 4 }));
  assert.notEqual(holdKey({ ...h, state: "pending" }), holdKey({ ...h, state: "approved" }));
  assert.notEqual(holdKey({ ...h, state: "pending" }), holdKey({ ...h, turn: 4, approval_id: "ap-2", state: "pending" }));
  assert.equal(holdKey(null), null);
});

test("both answers carry why the turn runs ReadOnly while the gateway has a reason", async () => {
  let note = null;
  await withDoor(
    async ({ kernel, ask }) => {
      kernel.set({ uid: 1001, gid: 1001, pid: 4242 });
      assert.equal((await ask(true)).body.classification, undefined, "with none, the answer leaves it out");
      note = "turn 2: no catalog row matched what was asked, so this turn is ReadOnly";
      assert.equal((await ask(true)).body.classification, note);
      assert.equal((await ask(false)).body.classification, note);
    },
    { classification: () => note },
  );
});

test("doorNotices: an attached terminal says why a turn runs ReadOnly once a turn, and each hold decision once", () => {
  const why = (turn) => `turn ${turn}: no catalog row matched what was asked, so this turn is ReadOnly`;
  const pending = { turn: 3, envelope: "WriteCapable", category: "Remediation", approval_id: "ap-1", state: "pending" };
  let said = doorNotices({ classification: why(2) }, null, { first: true });
  assert.deepEqual(said.notices, [why(2)], "an attach says it for the turn under way");
  said = doorNotices({ classification: why(2) }, said.seen);
  assert.deepEqual(said.notices, [], "once a turn");
  said = doorNotices({ classification: why(4) }, said.seen);
  assert.deepEqual(said.notices, [why(4)], "the next turn's says it again");
  said = doorNotices({ held: pending }, said.seen);
  assert.deepEqual(said.notices, [holdLine(pending)], "a held turn is told by its hold");
  said = doorNotices({ held: { ...pending, waiting: 2 } }, said.seen);
  assert.deepEqual(said.notices, []);
  said = doorNotices({ held: { ...pending, state: "approved", decided_by: "bob" } }, said.seen);
  assert.deepEqual(said.notices, ["turn 3: WriteCapable (Remediation) approved by bob"]);
  assert.deepEqual(doorNotices({ held: { ...pending, state: "denied" } }, null, { first: true }).notices, [], "an attach leaves out a hold decided before it");
  assert.deepEqual(doorNotices({ held: pending }, null, { first: true }).notices, [holdLine(pending)]);
  assert.deepEqual(doorNotices({}, null).notices, []);
});

test("doorNotices: each service's link once while it is open, and again once it is a new one", () => {
  const web = { service_id: "web", url: "http://127.0.0.1:41234/?gas_service_token=t1", lease_id: "L1", opened_at: 1 };
  let said = doorNotices({ services: [web] }, null, { first: true });
  assert.deepEqual(said.notices, [`service web is open: ${web.url}`], "an attach says a link already open");
  said = doorNotices({ services: [web] }, said.seen);
  assert.deepEqual(said.notices, []);
  said = doorNotices({}, said.seen);
  const again = { ...web, url: "http://127.0.0.1:41999/?gas_service_token=t2" };
  assert.deepEqual(doorNotices({ services: [again] }, said.seen).notices, [`service web is open: ${again.url}`]);
});

test("doorNotices: a turn held because the cross-check did not confirm it says so on the terminal, LAYA's pick or its failure", () => {
  const held = {
    turn: 2, envelope: "ExecuteLocal", category: "Development", approval_id: "ap-2", state: "pending",
    since: "2026-11-26T14:00:00Z", waiting: 1, why: "cross_check", other: "Investigation", failed: false,
  };
  assert.deepEqual(doorNotices({ held }, null, { first: true }).notices, [
    "turn 2 asks for ExecuteLocal (Development): held for approval since 2026-11-26T14:00:00Z, as the cross-check did not confirm Development (it picked Investigation); 1 call waiting for the decision",
  ]);
  assert.deepEqual(doorNotices({ held: { ...held, other: null, failed: true } }, null).notices, [
    "turn 2 asks for ExecuteLocal (Development): held for approval since 2026-11-26T14:00:00Z, as the cross-check of Development failed; 1 call waiting for the decision",
  ]);
  assert.equal(
    holdLine({ ...held, state: "denied", decided_by: "bob", decided_at: "2026-11-26T14:01:00Z" }),
    "turn 2: ExecuteLocal (Development) denied by bob at 2026-11-26T14:01:00Z, as the cross-check did not confirm Development (it picked Investigation): the turn stays ReadOnly",
  );
  assert.equal(holdLine({ ...held, state: "approved", decided_by: "bob" }), "turn 2: ExecuteLocal (Development) approved by bob");
});

test("keptLine names the developer's files a pull left alone, two at most, and the log", () => {
  const c = (path, reason = "changed_in_checkout") => ({ path, reason });
  assert.equal(
    keptLine([c("src/main.c")], "/home/dev/.local/state/gas/projects/x.log"),
    "kept yours: src/main.c (changed_in_checkout), the agent's edit not written; log /home/dev/.local/state/gas/projects/x.log",
  );
  assert.equal(
    keptLine([c("a"), c("githooks/pre-commit", "hooks_path"), c("b"), c("d")]),
    "kept yours: a (changed_in_checkout), githooks/pre-commit (hooks_path) and 2 more, the agent's edit not written",
  );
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

test("a start may name the rows its work asks for: a list of row labels, sorted; anything else is refused", async () => {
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
    for (const ceiling of ['"Testing"', "null", "[5]", '["Re search"]', '["none"]', '[""]', JSON.stringify(Array.from({ length: 65 }, (_, i) => `R${i}`))]) {
      assert.deepEqual(await post(`{"ceiling":${ceiling}}`), { status: 400, body: { error: "bad_body" } }, ceiling);
    }
    assert.equal(door.isBound(), false);
    assert.equal((await post('{"new_work":true,"ceiling":["Testing","Investigation","Testing"]}')).status, 200);
    assert.deepEqual(asks, [{ newWork: true, resume: null, ceiling: ["Investigation", "Testing"], first: true }]);
    assert.deepEqual(door.firstAsk(), { newWork: true, resume: null, ceiling: ["Investigation", "Testing"] });
    assert.equal((await post('{"ceiling":[]}')).status, 200);
    assert.deepEqual(asks.at(-1).ceiling, [], "an empty list asks for no row");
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

test("the caller's own work to resume is listed as a start would offer it, this session's marked; refused as a start would be, recorded nowhere; 503 without a ledger", async () => {
  const asked = [];
  const listWork = (who) => {
    asked.push(who);
    return [
      { lease_id: "R-new", campaign_id: "R-new", started_at: 20, last_active: 50, expires_at: 650, updated_at: 650 },
      { lease_id: "R-old", campaign_id: "R-old", started_at: 10, last_active: 30 },
    ];
  };
  const onStart = ({ newWork }, identity) => {
    if (newWork) identity.bindLease({ lease_id: "R-new", parent_lease_id: null, lease_epoch: 1, campaign_id: "R-new" });
    return { ok: true, minted: newWork };
  };
  await withDoor(async ({ door, kernel, refused, starts, ask, askWork }) => {
    kernel.set({ uid: 1001, pid: 12 });
    let r = await askWork();
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, {
      you: { uid: 1001, user: "alice" },
      work: [
        { lease_id: "R-new", started_at: 20, last_active: 50, expires_at: 650, this_session: false },
        { lease_id: "R-old", started_at: 10, last_active: 30, expires_at: null, this_session: false },
      ],
    });
    assert.deepEqual(asked, [{ uid: 1001, user: "alice" }]);
    assert.equal(door.isBound(), false, "listing starts nothing");
    assert.equal(starts(), 0);

    assert.equal((await ask(true, true)).body.lease_id, "R-new");
    r = await askWork();
    assert.deepEqual(r.body.work.map((w) => [w.lease_id, w.this_session]), [["R-new", true], ["R-old", false]]);

    for (const [peer, error] of [
      [{ uid: 1002, pid: 13 }, "session_belongs_to_another_user"],
      [{ uid: 0, pid: 1 }, "peer_is_root"],
      [null, "peer_unreadable"],
    ]) {
      kernel.set(peer);
      assert.deepEqual(await askWork(), { status: 403, body: { error } });
    }
    assert.deepEqual(refused, [], "a refused listing is recorded nowhere");
    assert.equal(asked.length, 2, "and lists nothing");
  }, { onStart, listWork });

  await withDoor(async ({ kernel, askWork }) => {
    kernel.set({ uid: 1001, pid: 14 });
    assert.deepEqual(await askWork(), { status: 503, body: { error: "work_unavailable" } });
  });
});

test("once the session's work is no longer active, both answers say how it ended, and the start still answers", async () => {
  let ended = null;
  const onStart = ({ newWork }, identity) => {
    if (newWork) identity.bindLease({ lease_id: "R-mine", parent_lease_id: null, lease_epoch: 1, campaign_id: "R-mine" });
    return { ok: true, minted: newWork };
  };
  await withDoor(async ({ kernel, ask }) => {
    kernel.set({ uid: 1001, pid: 15 });
    let r = await ask(true, true);
    assert.equal("work_ended" in r.body, false, "while it is active");
    ended = { lease_id: "R-mine", state: "DRAINING", stopped: { by: "approver-1", reason: "enough", at: 99 } };
    r = await ask(true);
    assert.equal(r.status, 200);
    assert.equal(r.body.lease_id, "R-mine");
    assert.deepEqual(r.body.work_ended, ended);
    assert.deepEqual((await ask(false)).body.work_ended, ended);
    kernel.set({ uid: 1002, pid: 16 });
    assert.deepEqual((await ask(false)).body, { started: true, you: { uid: 1002, user: "bob" } }, "only to the uid that started it");
  }, { onStart, workEnded: () => ended });

  await withDoor(async ({ kernel, ask }) => {
    kernel.set({ uid: 1001, pid: 17 });
    assert.equal("work_ended" in (await ask(true)).body, false, "a session that bound no work has none that ended");
  }, { workEnded: () => ({ lease_id: "R-x", state: "REVOKED" }) });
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

/** A door at `path` for a session of its own, as a second gateway with the same env opens one. */
function doorAt(path, { link } = {}) {
  return createSessionDoor({
    config: sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: path }),
    identity: new SessionIdentity({ AXIS_SESSION: `s-${randomUUID().slice(0, 8)}` }),
    start: async () => {},
    readPeer: () => ({ uid: 1001, gid: 1001, pid: 4242 }),
    lookupAccount,
    ownUid: 990,
    link,
  });
}

/** A socket at `path` that no one listens on, as a gateway that died leaves its door. */
async function leftBehind(path) {
  const server = createNetServer();
  await new Promise((r) => server.listen(`${path}.gone`, r));
  linkSync(`${path}.gone`, path);
  await new Promise((r) => server.close(r));
}

test("a second door on a live door's path is refused, and the first still answers after it closes", { skip: process.platform === "win32" }, async () => {
  await withDoor(async ({ door, ask }) => {
    const second = doorAt(door.path);
    await assert.rejects(second.listen(), /a session door is live at .*: another gateway has that session/);
    await second.close();
    assert.equal((await ask(false)).status, 200);
  });
});

test("a door its gateway left behind is replaced; a path that holds anything else is refused and left as it is", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-path-"));
  try {
    const path = join(dir, "door.sock");
    await leftBehind(path);
    const door = doorAt(path);
    await door.listen();
    assert.equal((await askSessionDoor(path)).status, 200);
    await door.close();
    assert.equal(existsSync(path), false, "closing it removes its own socket");

    writeFileSync(path, "notes\n");
    const refused = doorAt(path);
    await assert.rejects(refused.listen(), /is not a socket/);
    await refused.close();
    assert.equal(readFileSync(path, "utf8"), "notes\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("closing a door leaves the path alone once another door has it", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-path-"));
  try {
    const path = join(dir, "door.sock");
    const first = doorAt(path);
    await first.listen();
    unlinkSync(path);
    const second = doorAt(path);
    await second.listen();
    await first.close();
    assert.equal((await askSessionDoor(path)).status, 200, "the second door still answers");
    await second.close();
    assert.equal(existsSync(path), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("closing a door leaves the path alone when another door took it just after this one linked it", { skip: process.platform === "win32" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-path-"));
  const second = doorAt(join(dir, "second.sock"));
  try {
    await second.listen();
    const path = join(dir, "door.sock");
    const first = doorAt(path, {
      link: (existingPath, newPath) => {
        linkSync(existingPath, newPath);
        unlinkSync(newPath);
        linkSync(second.path, newPath);
      },
    });
    await first.listen();
    await first.close();
    assert.equal((await askSessionDoor(path)).status, 200, "the door that took the path still answers");
  } finally {
    await second.close();
    rmSync(dir, { recursive: true, force: true });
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
    assert.ok(started.body.token && started.body.token !== "tok", "the start gives its owner the session's own token");
    assert.equal((await mcp({ authorization: "Bearer tok" })).status, 401, "once the session starts, the pinned token is not one");
    const own = (await mcp({ authorization: `Bearer ${started.body.token}` })).status;
    assert.ok(own !== 401 && own !== 403, `the session's token is: ${own}`);
    assert.equal(gw.identity.uid, 1001);

    kernel.set({ uid: 1002, gid: 1002, pid: 888 });
    const other = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(other.body.error, "session_belongs_to_another_user");
    assert.equal(other.body.token, undefined);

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

test("another desk user cannot call into a live session: no token at the door, and the pinned one opens neither /mcp nor model calls, under any profile", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-token-"));
  const kernel = fakeKernel();
  const deskUsers = join(dir, "desk-users");
  writeFileSync(deskUsers, "alice\nbob\n");
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-token",
    GATEWAY_MCP_TOKEN: "tok",
    GATEWAY_MODEL_AUTH: "off",
    GATEWAY_DESK_USERS_FILE: deskUsers,
    GATEWAY_SESSION_DOOR: doorPath(dir),
  };
  const gw = createUnifiedGateway({ env, exec: okExec, sessionDoor: { readPeer: kernel.readPeer, lookupAccount } });
  await gw.door.listen();
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${gw.httpServer.address().port}`;
  const mcp = (token) =>
    fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
  const model = (token) =>
    fetch(`${base}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ model: "m", max_tokens: 1, messages: [{ role: "user", content: "hi" }] }),
    });
  try {
    kernel.set({ uid: 1001, gid: 1001, pid: 41 });
    const alice = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(alice.status, 200);
    const token = alice.body.token;
    assert.match(token, /^[A-Za-z0-9_-]{43}$/);
    assert.equal((await askSessionDoor(gw.door.path, { start: true })).body.token, token, "the owner gets the same token again");
    assert.equal((await askSessionDoor(gw.door.path)).body.token, undefined, "show never carries it");

    kernel.set({ uid: 1002, gid: 1002, pid: 42 });
    const bob = await askSessionDoor(gw.door.path, { start: true });
    assert.deepEqual([bob.status, bob.body.error, bob.body.token], [403, "session_belongs_to_another_user", undefined]);
    assert.equal((await askSessionDoor(gw.door.path)).body.token, undefined);

    // Bob holds what a desk user could read before: the pinned token.
    assert.equal((await mcp("tok")).status, 401, "the pinned token does not reach the session's tools");
    assert.equal((await model("tok")).status, 401, "nor its model calls, whatever GATEWAY_MODEL_AUTH says");
    assert.equal((await mcp("")).status, 401);

    const tools = await mcp(token);
    assert.ok(![401, 403].includes(tools.status), `the session's token reaches its tools: ${tools.status}`);
    assert.notEqual((await model(token)).status, 401, "and its model calls");
  } finally {
    await gw.close().catch(() => {});
    await new Promise((r) => gw.httpServer.close(() => r()));
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("the guest harness is launched with the session's token, minted when the door binds the session", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-guest-token-"));
  const kernel = fakeKernel();
  kernel.set({ uid: 1001, gid: 1001, pid: 43 });
  const gw = createUnifiedGateway({
    env: {
      AUDIT_DB: join(dir, "audit.db"),
      GAS_POLICY_ENGINES: "none",
      GAS_LAYOUT: "user",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-guest-token",
      AXIS_USER: "alice",
      GATEWAY_MCP_TOKEN: "tok",
      GATEWAY_MODEL_AUTH: "token",
      GATEWAY_SESSION_DOOR: doorPath(dir),
      SANDBOX_SOCKET: join(dir, "helper.sock"),
      HARNESS_IN_VM: "1",
      HARNESS_ARGV: JSON.stringify(["/harness/bin/claude", "-p", "hi"]),
    },
    exec: okExec,
    sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
  });
  gw.sandbox.warm = async () => null;
  const bearer = () => JSON.parse(gw.sandbox.harnessLaunch.mcpJson).mcpServers.axis.headers.Authorization;
  try {
    assert.equal(bearer(), "Bearer tok", "before the start, the launch has the pinned token, which opens nothing in a session");
    await gw.door.listen();
    const r = await askSessionDoor(gw.door.path, { start: true, newWork: true });
    assert.equal(r.status, 200);
    assert.equal(bearer(), `Bearer ${r.body.token}`);
    assert.equal(gw.sandbox.harnessLaunch.env.ANTHROPIC_API_KEY, r.body.token, "its model calls carry it too");
  } finally {
    await gw.close().catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("outside MCP servers start once the session's user is bound at the door, as that user; a door that never starts launches none", { skip: process.platform !== "linux" && "only Linux contains a stdio server" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-outside-"));
  const entry = { name: "qa", command: "/opt/mcp/qa/bin/node", args: ["/opt/mcp/qa/server.mjs"], read: ["/opt/mcp/qa"] };
  const token = randomUUID().repeat(2);
  const launcher = await startFakeMcpLauncher({
    token,
    entryDigest: entryDigest(outsideServersFromEnv({ GAS_MCP_SERVERS: JSON.stringify([entry]) })[0]),
    serverEnv: { FAKE_MCP_TOOLS: JSON.stringify([{ name: "ask", description: "Ask a programming question.", answer: "an answer" }]) },
  });
  writeFileSync(join(dir, "launcher.token"), `${token}\n`);
  const open = new Set();
  async function gateway(session) {
    const kernel = fakeKernel();
    const auditDb = join(dir, `${session}.db`);
    const gw = createUnifiedGateway({
      env: {
        AUDIT_DB: auditDb,
        GAS_POLICY_ENGINES: "none",
        GAS_LAYOUT: "user",
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, `${session}-state`),
        AXIS_SESSION: session,
        AXIS_USER: "alice",
        GATEWAY_MCP_TOKEN: "tok",
        GATEWAY_SESSION_DOOR: join(dir, `${session}.sock`),
        GAS_MCP_SERVERS: JSON.stringify([entry]),
        GAS_MCP_LAUNCHER_SOCKET: launcher.path,
        GAS_MCP_LAUNCHER_TOKEN_FILE: join(dir, "launcher.token"),
      },
      exec: okExec,
      sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
    });
    open.add(gw);
    await gw.door.listen();
    const loads = () => {
      if (!existsSync(auditDb)) return [];
      const db = new Database(auditDb, { readonly: true });
      try {
        return db.prepare("SELECT data FROM events WHERE event = 'axis.outside_tools' ORDER BY id").all().map((r) => JSON.parse(r.data));
      } finally {
        db.close();
      }
    };
    const close = async () => {
      open.delete(gw);
      await gw.close();
    };
    return { gw, kernel, loads, close };
  }
  try {
    const one = await gateway("door-outside");
    await new Promise((r) => setTimeout(r, 200));
    assert.deepEqual(launcher.starts, [], "nothing is launched while no one has started the session");
    one.kernel.set({ uid: 0, gid: 0, pid: 1 });
    assert.equal((await askSessionDoor(one.gw.door.path, { start: true })).body.error, "peer_is_root");
    await one.gw.outsideReady();
    assert.deepEqual(launcher.starts, [], "nor after a refused start");
    assert.deepEqual(one.loads(), []);

    one.kernel.set({ uid: 1001, gid: 1001, pid: 777 });
    assert.equal((await askSessionDoor(one.gw.door.path, { start: true })).status, 200);
    await one.gw.outsideReady();
    assert.equal(launcher.starts.length, 1, "launched once the session's user is bound");
    const [load] = one.loads();
    assert.deepEqual([load.identity.user, load.identity.uid, load.identity.user_source], ["alice", 1001, "kernel"]);
    assert.deepEqual(load.outside.offered.map((t) => t.offered), ["qa__ask"]);
    await one.close();

    const never = await gateway("door-never");
    await never.close();
    assert.equal(launcher.starts.length, 1, "a door that never starts launches none");
    assert.deepEqual(never.loads(), []);
  } finally {
    for (const gw of open) await gw.close().catch(() => {});
    await launcher.close();
    rmSync(dir, { recursive: true, force: true });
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

test("the session sandbox (and with it a guest harness) boots when the session gets its work, on a later start too", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-warm-"));
  const base = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GATEWAY_MCP_TOKEN: "tok",
  };
  const open = [];
  try {
    const before = createUnifiedGateway({ env: { ...base, AXIS_SESSION: "gw-live" }, exec: okExec });
    open.push(before);
    await before.ensureSession();
    const kernel = fakeKernel();
    kernel.set({ uid: 1001, gid: 1001, pid: 950 });
    const gw = createUnifiedGateway({
      env: { ...base, AXIS_SESSION: "gw-warm", GATEWAY_SESSION_DOOR: doorPath(dir), SANDBOX_SOCKET: join(dir, "helper.sock"), SANDBOX_PREWARM: "1" },
      exec: okExec,
      sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
    });
    open.push(gw);
    let warms = 0;
    gw.sandbox.warm = async () => {
      warms += 1;
      return null;
    };
    await gw.door.listen();
    let r = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(r.body.unbound?.code, "resume_unresolved");
    assert.equal(warms, 0, "no work, no sandbox");
    r = await askSessionDoor(gw.door.path, { start: true, newWork: true });
    assert.ok(r.body.lease_id);
    assert.equal(warms, 1, "the start that bound the work booted it");
  } finally {
    for (const g of open) await g.close().catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("a gateway with its harness on a terminal ends its session with the harness only under GAS_SESSION_ENDS_WITH_HARNESS=on, and its door says so", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-ends-"));
  const base = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GATEWAY_MCP_TOKEN: "tok",
    SANDBOX_SOCKET: join(dir, "helper.sock"),
    HARNESS_IN_VM: "1",
    GATEWAY_CHANNEL: "1",
    HARNESS_TTY: "1",
    HARNESS_ARGV: JSON.stringify(["/harness/bin/claude"]),
    GAS_UNGOVERNED_TOOLS: "refuse",
  };
  const open = [];
  try {
    const answerOf = async (session, env, onHarnessEnded) => {
      const kernel = fakeKernel();
      kernel.set({ uid: 1001, gid: 1001, pid: 950 });
      const gw = createUnifiedGateway({
        env: { ...base, ...env, AXIS_SESSION: session, GATEWAY_SESSION_DOOR: doorPath(mkdtempSync(join(dir, "door-"))) },
        exec: okExec,
        sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
        ...(onHarnessEnded ? { onHarnessEnded } : {}),
      });
      open.push(gw);
      if (gw.sandbox) gw.sandbox.warm = async () => null;
      await gw.door.listen();
      const started = await askSessionDoor(gw.door.path, { start: true, newWork: true });
      assert.equal(started.status, 200, JSON.stringify(started.body));
      return started.body;
    };
    const ended = () => {};
    assert.equal((await answerOf("gw-ends", { GAS_SESSION_ENDS_WITH_HARNESS: "on" }, ended)).ends_with_harness, true);
    assert.equal((await answerOf("gw-stays", {}, ended)).ends_with_harness, undefined, "off by default: a dev run keeps its gateway");
    assert.equal(
      (await answerOf("gw-nobody", { GAS_SESSION_ENDS_WITH_HARNESS: "on" }, null)).ends_with_harness,
      undefined,
      "with no one to end the process, the session does not say it ends",
    );
    const host = await answerOf("gw-host", { GAS_SESSION_ENDS_WITH_HARNESS: "on", HARNESS_IN_VM: "0", HARNESS_TTY: "0", GATEWAY_CHANNEL: "0" }, ended);
    assert.equal(host.ends_with_harness, undefined, "no harness on a terminal, nothing to end with");
  } finally {
    for (const g of open) await g.close().catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("start waits across a gateway shutdown and replacement, but does not retry an ordinary refusal", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-restart-"));
  const path = doorPath(dir);
  const kernel = fakeKernel();
  const alice = { uid: 1001, gid: 1001, pid: 950 };
  kernel.set(alice);
  const gateway = (session) => createUnifiedGateway({
    env: {
      AUDIT_DB: join(dir, "audit.db"),
      GAS_POLICY_ENGINES: "none",
      GAS_LAYOUT: "user",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_USER: "alice",
      AXIS_SESSION: session,
      GATEWAY_SESSION_DOOR: path,
      GATEWAY_MCP_TOKEN: "tok",
    },
    exec: okExec,
    sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
  });
  const start = () => askSessionDoor(path, { start: true, newWork: true });
  const cli = (onStderr) => new Promise((resolve) => {
    const child = execFile(
      process.execPath,
      [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), "start", "--new-work", "--door", path, "--token-file", join(dir, "token")],
      { timeout: 10_000 },
      (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr }),
    );
    if (onStderr) child.stderr.on("data", onStderr);
  });
  let gw;
  let closing;
  const drain = Promise.withResolvers();
  try {
    gw = gateway("gw-before-restart");
    await gw.door.listen();
    assert.deepEqual(await askSessionDoor(path, { checkStart: true }), { status: 200, body: {} });
    assert.equal(gw.door.isBound(), false, "checking readiness does not bind or start work");
    const first = await start();
    assert.equal(first.status, 200);
    assert.ok(first.body.campaign_id);
    const live = await cli();
    assert.equal(live.code, 1, live.stderr);
    assert.match(live.stderr, /refused: session_has_work/);
    assert.doesNotMatch(live.stderr, /waiting/);

    const closeDoor = gw.door.close;
    gw.door.close = async () => {
      await drain.promise;
      await closeDoor();
    };
    closing = gw.close();
    gw = null;
    kernel.set({ uid: 1002, gid: 1002, pid: 951 });
    const refused = await cli();
    assert.equal(refused.code, 1, refused.stderr);
    assert.match(refused.stderr, /refused: session_belongs_to_another_user/);
    assert.doesNotMatch(refused.stderr, /waiting/);
    kernel.set(alice);
    assert.deepEqual(await start(), { status: 503, body: { error: "session_ending" } });

    const waiting = Promise.withResolvers();
    let output = "";
    const next = cli((chunk) => {
      output += chunk;
      if (output.includes("waiting")) waiting.resolve();
    });
    await Promise.race([waiting.promise, next.then((r) => assert.fail(`start exited before retrying: ${r.stderr}`))]);
    drain.resolve();
    await closing;
    gw = gateway("gw-after-restart");
    await gw.door.listen();
    const result = await next;
    assert.equal(result.code, 0, result.stderr);
    const work = JSON.parse(result.stdout);
    assert.equal(work.session, "gw-after-restart");
    assert.ok(work.campaign_id && work.campaign_id !== first.body.campaign_id, "new work starts on the replacement");
  } finally {
    drain.resolve();
    await closing;
    await gw?.close();
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

test("start retries a reset readiness check but never replays a start with an unknown outcome", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-reset-"));
  const path = doorPath(dir);
  const asks = [];
  const server = createServer((req, res) => {
    asks.push([req.method, req.url]);
    if (asks.length === 1 || req.method === "POST") {
      req.socket.destroy();
    } else {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    }
  });
  try {
    await new Promise((resolve) => server.listen(path, resolve));
    const r = await new Promise((resolve) => {
      execFile(
        process.execPath,
        [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), "start", "--new-work", "--door", path, "--token-file", join(dir, "token")],
        { timeout: 10_000 },
        (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stderr }),
      );
    });
    assert.equal(r.code, 2, r.stderr);
    assert.match(r.stderr, /waiting for the gateway/);
    assert.match(r.stderr, /socket hang up/);
    assert.deepEqual(asks, [["GET", "/session/start"], ["GET", "/session/start"], ["POST", "/session/start"]]);
    assert.equal(existsSync(join(dir, "token")), false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a session sandbox that failed to boot after the work was bound boots on the next door start, and only then", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-rewarm-"));
  const base = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GATEWAY_MCP_TOKEN: "tok",
  };
  const open = [];
  try {
    const before = createUnifiedGateway({ env: { ...base, AXIS_SESSION: "gw-live" }, exec: okExec });
    open.push(before);
    await before.ensureSession();
    const kernel = fakeKernel();
    kernel.set({ uid: 1001, gid: 1001, pid: 950 });
    const gw = createUnifiedGateway({
      env: { ...base, AXIS_SESSION: "gw-rewarm", GATEWAY_SESSION_DOOR: doorPath(dir), SANDBOX_SOCKET: join(dir, "helper.sock"), SANDBOX_PREWARM: "1" },
      exec: okExec,
      sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
    });
    open.push(gw);
    let warms = 0;
    gw.sandbox.warm = async () => {
      warms += 1;
      if (warms === 1) throw new Error("the microVM did not boot");
      return null;
    };
    await gw.door.listen();
    let r = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(r.body.unbound?.code, "resume_unresolved");
    r = await askSessionDoor(gw.door.path, { start: true, newWork: true });
    assert.equal(r.body.error, "session_start_failed");
    assert.equal(warms, 1);
    r = await askSessionDoor(gw.door.path, { start: true });
    assert.ok(r.body.lease_id, JSON.stringify(r.body));
    assert.equal(warms, 2, "the next start boots it again");
    r = await askSessionDoor(gw.door.path, { start: true });
    assert.ok(r.body.lease_id);
    assert.equal(warms, 2, "a start after a boot that succeeded boots nothing");
  } finally {
    for (const g of open) await g.close().catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("session_door.mjs says why the gateway could not start the session: a microVM rootfs older than the harness's settings, or the gateway's log", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-start-failed-"));
  const base = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GATEWAY_MCP_TOKEN: "tok",
  };
  const cli = (...args) =>
    new Promise((resolve) => {
      execFile(process.execPath, [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), ...args], { timeout: 30_000 }, (e, stdout, stderr) =>
        resolve({ code: e ? e.code : 0, stdout, stderr }),
      );
    });
  const open = [];
  try {
    for (const [why, said] of [
      [
        'invalid_request: environment variable "DISABLE_INSTALLATION_CHECKS" is not allowed',
        /refused: session_start_failed; the session microVM's rootfs is older than the harness's settings\. An operator rebuilds it with install_microvm\.sh and installs it with install_service_accounts\.sh --upgrade --microvm DIR\n/,
      ],
      ["the microVM did not boot", /refused: session_start_failed; the gateway could not start the session \(detail above\) and restarts \(journalctl -u gas-gateway\)\n/],
    ]) {
      const kernel = fakeKernel();
      kernel.set({ uid: 1001, gid: 1001, pid: 960 + open.length });
      const gw = createUnifiedGateway({
        env: {
          ...base,
          AXIS_SESSION: `gw-start-failed-${open.length}`,
          GATEWAY_SESSION_DOOR: doorPath(mkdtempSync(join(dir, "door-"))),
          SANDBOX_SOCKET: join(dir, "helper.sock"),
          SANDBOX_PREWARM: "1",
        },
        exec: okExec,
        sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
      });
      open.push(gw);
      gw.sandbox.warm = async () => {
        throw new Error(why);
      };
      await gw.door.listen();
      const r = await cli("start", "--new-work", "--interactive", "--quiet", "--door", gw.door.path);
      assert.equal(r.code, 1, r.stderr);
      const answer = JSON.parse(r.stdout);
      assert.equal(answer.error, "session_start_failed");
      assert.match(answer.detail, new RegExp(why.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), "the gateway's own words reach the desk user");
      assert.match(r.stderr, said);
      assert.doesNotMatch(r.stderr, /this session's token is in/, "a start that failed hands out no token");
    }
  } finally {
    for (const g of open) await g.close().catch(() => {});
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

test("a desk user adds an MCP server at the door; root and another user cannot, and the path is unknown without it", async () => {
  await withDoor(async ({ door, kernel }) => {
    kernel.set({ uid: 1001, gid: 1001, pid: 7 });
    assert.equal((await askDeskMcp(door.path, { op: "list" })).status, 404);
  });
  const seen = [];
  await withDoor(
    async ({ door, kernel, refused, ask }) => {
      const mcp = (op, body) => askDeskMcp(door.path, { op, body });
      kernel.set({ uid: 0, gid: 0, pid: 1 });
      assert.equal((await mcp("list")).body.error, "peer_is_root");
      assert.equal(seen.length, 0, "root never reaches the list");

      kernel.set({ uid: 1001, gid: 1001, pid: 7 });
      assert.equal((await mcp("list")).status, 200);
      assert.deepEqual(seen.at(-1), { op: "list", uid: 1001, user: "alice", body: null });
      const added = await mcp("add", { name: "docs", url: "https://docs.example/mcp", trusted: true });
      assert.equal(added.status, 200);
      assert.equal(added.body.op, "add");
      assert.equal(seen.at(-1).body.trusted, true, "the door passes the body; desk_mcp.js is what refuses trusted");

      const bad = await new Promise((resolve, reject) => {
        const req = request(
          { socketPath: door.path, agent: false, method: "POST", path: "/session/mcp", headers: { "content-length": 1 } },
          (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
          },
        );
        req.on("error", reject);
        req.end("{");
      });
      assert.deepEqual([bad.status, bad.body.error], [400, "bad_body"]);
      assert.equal((await mcp("remove", { name: "docs", extra: true })).body.error, "bad_body");

      const wrongVerb = await new Promise((resolve, reject) => {
        const req = request({ socketPath: door.path, agent: false, method: "PUT", path: "/session/mcp" }, (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode));
        });
        req.on("error", reject);
        req.end();
      });
      assert.equal(wrongVerb, 405);

      await ask(true);
      kernel.set({ uid: 1002, gid: 1002, pid: 8 });
      const other = await mcp("add", { name: "x", url: "https://x.example/mcp" });
      assert.equal(other.body.error, "session_belongs_to_another_user");
      assert.equal(refused.at(-1).reason, "session_belongs_to_another_user");
      assert.equal(seen.filter((s) => s.uid === 1002).length, 0);
    },
    {
      deskMcp: async (call) => {
        seen.push(call);
        return { status: 200, body: { ok: true, op: call.op } };
      },
    },
  );
});

test("at the door the person lists their own live work, the last active first; once an approver stops the session's work, its answers say who, and the list drops it", async () => {
  const dir = mkdtempSync(join(tmpdir(), "session-door-work-"));
  const auditDb = join(dir, "audit.db");
  const base = {
    AUDIT_DB: auditDb,
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "",
    GATEWAY_MCP_TOKEN: "tok",
  };
  // As the approver service, a stop reaches every gateway; each acts on its own session's.
  const onStop = [];
  const approvals = { request: async () => ({ approved: false }), onStop: (cb) => onStop.push(cb), close: () => {} };
  const stop = async (msg) => {
    for (const cb of onStop) cb(msg);
  };
  const open = [];
  const gateway = async (session, uid) => {
    const kernel = fakeKernel();
    kernel.set({ uid, gid: uid, pid: 800 + open.length });
    // Its own path: two of these gateways are open at once.
    const gw = createUnifiedGateway({
      env: { ...base, AXIS_SESSION: session, GATEWAY_SESSION_DOOR: doorPath(mkdtempSync(join(dir, "door-"))) },
      exec: okExec,
      approvals,
      sessionDoor: { readPeer: kernel.readPeer, lookupAccount },
    });
    open.push(gw);
    await gw.door.listen();
    return gw;
  };
  const shut = async (gw) => {
    open.splice(open.indexOf(gw), 1);
    await gw.close();
  };
  const cli = (...args) =>
    new Promise((resolve) => {
      execFile(process.execPath, [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), ...args], { timeout: 30_000 }, (e, stdout, stderr) =>
        resolve({ code: e ? e.code : 0, stdout, stderr }),
      );
    });
  const offers = () => {
    const db = new Database(auditDb, { readonly: true });
    const n = db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.resume_offer'").get().n;
    db.close();
    return n;
  };
  try {
    let gw = await gateway("gw-work-1", 1001);
    const older = (await askSessionDoor(gw.door.path, { start: true, newWork: true })).body.lease_id;
    await shut(gw);
    gw = await gateway("gw-work-2", 1001);
    const mine = (await askSessionDoor(gw.door.path, { start: true, newWork: true })).body.lease_id;
    assert.ok(older && mine && older !== mine);
    const before = offers();

    let r = await askSessionDoor(gw.door.path, { work: true });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.you, { uid: 1001, user: "alice" });
    assert.deepEqual(r.body.work.map((w) => [w.lease_id, w.this_session]), [[mine, true], [older, false]]);
    for (const w of r.body.work) {
      assert.ok(Number.isFinite(w.started_at) && w.last_active >= w.started_at && w.expires_at > w.last_active, JSON.stringify(w));
    }
    assert.equal(offers(), before, "listing offers nothing");
    const listed = await cli("work", "--door", gw.door.path);
    assert.equal(listed.code, 0, listed.stderr);
    const lines = listed.stdout.trim().split("\n");
    assert.equal(lines[0], "alice: work you can resume, the last active first:");
    assert.match(lines[1], new RegExp(`^  ${mine}  last active \\d+ s ago  started \\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d  expires in 7 days  \\(this session\\)$`));
    assert.match(lines[2], new RegExp(`^  ${older}  last active `));
    assert.equal(lines[3], "resume one with --resume LEASE, or start new work with --new-work");
    const most = (await cli("work", "--top", "1", "--door", gw.door.path)).stdout.trim().split("\n");
    assert.deepEqual([most.length, most[2]], [4, "  and 1 more, older (gas work lists them all)"]);

    const beside = await gateway("gw-work-3", 1001);
    const unbound = await cli("start", "--door", beside.door.path);
    assert.equal(unbound.code, 1);
    assert.match(unbound.stderr, /the session started without work: resume_unresolved; start new work with --new-work, or resume yours with --resume LEASE\n/);
    assert.doesNotMatch(unbound.stderr, /your live work:/, "the list says which, not a line of ids");
    assert.match(unbound.stderr, new RegExp(`your work you can resume, the last active first:\\n  ${mine}  last active .*\\n  ${older}  last active `));
    await shut(beside);

    const theirs = await gateway("gw-work-bob", 1002);
    assert.deepEqual((await askSessionDoor(theirs.door.path, { work: true })).body, { you: { uid: 1002, user: "bob" }, work: [] });
    await shut(theirs);

    assert.equal("work_ended" in (await askSessionDoor(gw.door.path, {})).body, false, "while it is active");
    await stop({ session: "gw-work-2", approver: "approver-1", reason: "enough" });
    for (const ask of [{ start: true }, {}]) {
      r = await askSessionDoor(gw.door.path, ask);
      assert.equal(r.status, 200);
      assert.equal(r.body.lease_id, mine);
      const { stopped, ...ended } = r.body.work_ended ?? {};
      assert.deepEqual(ended, { lease_id: mine, state: "DRAINING" });
      assert.deepEqual([stopped?.by, stopped?.reason, Number.isFinite(stopped?.at)], ["approver-1", "enough", true]);
    }
    const again = await cli("start", "--door", gw.door.path);
    assert.equal(again.code, 1);
    assert.match(
      again.stderr,
      new RegExp(`your work ${mine} has ended: stopped by approver-1 at \\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d \\(enough\\); this session takes no other work, a new session needs the gateway restarted`),
    );
    r = await askSessionDoor(gw.door.path, { work: true });
    assert.deepEqual(r.body.work.map((w) => w.lease_id), [older], "stopped work is not offered");
    assert.deepEqual(await askSessionDoor(gw.door.path, { start: true, newWork: true }), { status: 409, body: { error: "session_has_work", lease_id: mine } });

    await stop({ session: "gw-work-2", approver: "approver-2", reason: "late" });
    await gw.approvalsSettled();
    const late = (await askSessionDoor(gw.door.path, {})).body.work_ended;
    assert.deepEqual([late.stopped?.by, late.stopped?.reason], ["approver-1", "enough"], "a stop after the work ended does not say it stopped it");

    const ended = await gateway("gw-work-5", 1001);
    const done = (await askSessionDoor(ended.door.path, { start: true, newWork: true })).body.lease_id;
    assert.deepEqual(retireLeaseCone(ended.sink, done).includes(done), true);
    await stop({ session: "gw-work-5", approver: "approver-3", reason: "after" });
    await ended.approvalsSettled();
    const after = (await askSessionDoor(ended.door.path, {})).body.work_ended;
    assert.equal(after.lease_id, done);
    assert.equal("stopped" in after, false, "the work had already ended: nobody stopped it");
    await shut(ended);
  } finally {
    for (const g of [...open]) await shut(g).catch(() => {});
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});
