// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The session door's terminal: the broker checks each attach the helper let
// in and records both ends, the gateway relays only keys and sizes from the
// person, and a lease no longer live closes the terminal.

import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";

import { createDoorTerminal } from "./door_terminal.js";
import { encodeDecoded, encodeFrame, FRAME, FrameReader, readAnswer } from "../isolation_sandbox/client/terminal.js";

const SANDBOX = "sbx-0123456789abcdef";
const identity = { session: "s-door", lineageBound: true, lineage: { lease_id: "L-turn", campaign_id: "L-root" } };

/** Two connected sockets, through a loopback server that is gone once they
 *  are. The second is half open on an end, as the door's own server leaves
 *  its connections. */
function pair() {
  return new Promise((resolve) => {
    const server = net.createServer({ allowHalfOpen: true }, (theirs) => {
      server.close();
      resolve([ours, theirs]);
    });
    let ours;
    server.listen(0, "127.0.0.1", () => {
      ours = net.connect(server.address().port, "127.0.0.1");
    });
  });
}

/** The broker's three answers, recorded: through brokerRemote, as tool_plane/broker.js uses it. */
function fakeLedger({ live = () => true } = {}) {
  const calls = [];
  return {
    calls,
    brokerRemote: {
      attachTerminal: (a) => {
        calls.push(["attach", a]);
        return a.uid === 1001 ? { ok: true, reason: null, lease_id: a.lease_id, lease_epoch: 3 } : { ok: false, reason: "not_the_owner" };
      },
      checkTerminal: (a) => {
        calls.push(["check", a]);
        return live() ? { ok: true, reason: null } : { ok: false, reason: "lease_not_active" };
      },
      detachTerminal: (a) => {
        calls.push(["detach", a]);
        return { ok: true, reason: null };
      },
    },
  };
}

/** A sandbox helper's terminal: frames from the relay are kept; `send` writes frames to it. */
async function fakeHelper({ refuse = null } = {}) {
  const [relaySide, helperSide] = await pair();
  const got = [];
  const reader = new FrameReader();
  let gone = false;
  helperSide.on("data", (c) => got.push(...reader.push(c)));
  // The helper lets the terminal go when the gateway does.
  helperSide.on("end", () => {
    gone = true;
    helperSide.end();
  });
  helperSide.on("close", () => {
    gone = true;
  });
  helperSide.on("error", () => {});
  const attach = async (socketPath, { sandboxId, size }) => {
    if (refuse) throw new Error(refuse);
    attach.asked = { socketPath, sandboxId, size };
    return { socket: relaySide, reader: new FrameReader(), sandboxId, pid: 9, frames: [] };
  };
  return {
    attach,
    got,
    gone: () => gone,
    send: (frame) => helperSide.write(encodeDecoded(frame)),
    close: () => helperSide.end(),
    destroy: () => {
      relaySide.destroy();
      helperSide.destroy();
    },
  };
}

const until = async (cond) => {
  for (let i = 0; i < 200 && !cond(); i++) await new Promise((r) => setTimeout(r, 10));
  assert.ok(cond(), "timed out");
};

test("an attach the broker lets in relays keys and sizes in, the screen out, and records both ends", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/run/helper.sock", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  assert.equal(opened.ok, true);
  assert.deepEqual(sink.calls[0], ["attach", { session: "s-door", lease_id: "L-root", uid: 1001, sandbox_id: SANDBOX, rows: 24, cols: 80 }]);
  assert.deepEqual(helper.attach.asked, { socketPath: "/run/helper.sock", sandboxId: SANDBOX, size: { rows: 24, cols: 80 } });

  const [person, doorSide] = await pair();
  const running = opened.run(doorSide, Buffer.alloc(0));
  const attached = await readAnswer(person, { who: "gateway" });
  assert.deepEqual([attached.sandboxId, attached.pid], [SANDBOX, 9]);
  const screen = [];
  person.on("data", (c) => screen.push(...attached.reader.push(c)));

  person.write(encodeFrame(FRAME.DATA, Buffer.from("ab")));
  person.write(encodeDecoded({ kind: "resize", rows: 40, cols: 120 }));
  await until(() => helper.got.length === 2);
  assert.deepEqual(helper.got, [{ kind: "data", bytes: Buffer.from("ab") }, { kind: "resize", rows: 40, cols: 120 }]);

  helper.send({ kind: "data", bytes: Buffer.from("screen") });
  helper.send({ kind: "refused", count: 2 });
  helper.send({ kind: "report", report: { bytes_out: 6, bytes_in: 2, dropped: { osc: 1 } } });
  helper.send({ kind: "exit", code: 0 });
  helper.close();
  await running;
  await until(() => screen.some((f) => f.kind === "exit"));
  assert.deepEqual(screen.map((f) => f.kind), ["data", "refused", "report", "exit"], "the harness's last frames reach the person before the close");
  assert.equal(screen.find((f) => f.kind === "refused").count, 2, "a refused process start reaches the person through the door");
  const [, detach] = sink.calls.at(-1);
  assert.deepEqual(detach, {
    session: "s-door",
    lease_id: "L-root",
    uid: 1001,
    sandbox_id: SANDBOX,
    bytes_out: 6,
    bytes_in: 2,
    dropped: { osc: 1 },
    reason: "harness_ended",
  });
  person.destroy();
});

test("a lease no longer live closes the attached terminal, says so, and the detach says why", async () => {
  let live = true;
  const sink = fakeLedger({ live: () => live });
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach, checkMs: 20 });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  const [person, doorSide] = await pair();
  const running = opened.run(doorSide, Buffer.alloc(0));
  const attached = await readAnswer(person, { who: "gateway" });
  const screen = [];
  person.on("data", (c) => screen.push(...attached.reader.push(c)));
  await until(() => sink.calls.some(([op]) => op === "check"));
  live = false;
  await running;
  await until(() => screen.length > 0);
  assert.match(screen.map((f) => f.bytes?.toString() ?? "").join(""), /no longer confirms the session's lease: this terminal is closed/);
  assert.equal(sink.calls.at(-1)[1].reason, "lease_not_active");
  assert.deepEqual(sink.calls.find(([op]) => op === "check")[1].lease_id, "L-root");
  person.destroy();
});

test("the gateway closing closes an attached terminal, says so, and records why", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  const [person, doorSide] = await pair();
  const running = opened.run(doorSide, Buffer.alloc(0));
  const attached = await readAnswer(person, { who: "gateway" });
  const screen = [];
  person.on("data", (c) => screen.push(...attached.reader.push(c)));
  term.close();
  await running;
  await until(() => screen.length > 0 && helper.gone());
  assert.match(screen.map((f) => f.bytes?.toString() ?? "").join(""), /the gateway is closing/);
  assert.equal(sink.calls.at(-1)[1].reason, "gateway_closing");
  term.close();
  assert.equal(sink.calls.filter(([op]) => op === "detach").length, 1, "an end is recorded once");
  person.destroy();
});

test("a terminal that opened while the gateway closed ends as soon as it runs, and no later attach opens", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  term.close();
  const [person, doorSide] = await pair();
  const running = opened.run(doorSide, Buffer.alloc(0));
  const attached = await readAnswer(person, { who: "gateway" });
  // The notice can come in the answer's own chunk.
  const screen = [...attached.frames];
  person.on("data", (c) => screen.push(...attached.reader.push(c)));
  await running;
  await until(() => screen.length > 0 && helper.gone());
  assert.match(screen.map((f) => f.bytes?.toString() ?? "").join(""), /the gateway is closing/);
  assert.equal(sink.calls.at(-1)[1].reason, "gateway_closing");
  assert.deepEqual(await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } }), { ok: false, error: "gateway_closing" });
  person.destroy();
});

test("refused: no work, no terminal, not the owner, or the helper's own refusal; the broker records no attach for any", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const open = (over = {}, peer = { uid: 1001 }) =>
    createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach, ...over }).open({
      peer,
      size: { rows: 24, cols: 80 },
    });
  assert.deepEqual(await open({ identity: { ...identity, lineageBound: false } }), { ok: false, error: "session_has_no_work" });
  assert.deepEqual(await open({ terminalSandbox: async () => null }), { ok: false, error: "no_terminal" });
  const busy = await fakeHelper({ refuse: "rejected: another client is attached to this terminal" });
  assert.deepEqual(await open({ attachHelper: busy.attach }), { ok: false, error: "terminal_in_use" });
  const gone = await fakeHelper({ refuse: "unavailable: connect ENOENT" });
  assert.deepEqual(await open({ attachHelper: gone.attach }), { ok: false, error: "terminal_unavailable" });
  assert.deepEqual(sink.calls, [], "a terminal the helper refused never reaches the broker");

  assert.deepEqual(await open({}, { uid: 1002 }), { ok: false, error: "not_the_owner" });
  assert.deepEqual(sink.calls.map(([op]) => op), ["attach"], "the broker's refusal is its answer, with no end to record");
  await until(() => helper.gone());
  helper.destroy();
  busy.destroy();
  gone.destroy();
});

test("the person leaving ends the attach: the helper's terminal is let go and the detach recorded", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  const [person, doorSide] = await pair();
  const running = opened.run(doorSide, Buffer.alloc(0));
  await readAnswer(person, { who: "gateway" });
  person.write(encodeFrame(FRAME.DATA, Buffer.from("x")));
  await until(() => helper.got.length === 1);
  person.end();
  await running;
  await until(() => helper.gone());
  const [op, detach] = sink.calls.at(-1);
  assert.equal(op, "detach");
  assert.equal(detach.reason, "client_left");
  assert.equal(detach.bytes_in, 1);
});

test("a person gone while the terminal opened: run lets the helper's attach go at once and records the end", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  const [person, doorSide] = await pair();
  // Its close comes before the relay listens for it.
  doorSide.destroy();
  await new Promise((resolve) => doorSide.once("close", resolve));
  await opened.run(doorSide, Buffer.alloc(0));
  await until(() => helper.gone());
  const [op, detach] = sink.calls.at(-1);
  assert.equal(op, "detach");
  assert.deepEqual([detach.reason, detach.bytes_out, detach.bytes_in], ["client_left", 0, 0]);
  person.destroy();
});

test("a person who ended the connection while the terminal opened: its end came first, and the attach is let go at once", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  const [person, doorSide] = await pair();
  person.end();
  await until(() => doorSide.readableEnded);
  await opened.run(doorSide, Buffer.alloc(0));
  await until(() => helper.gone());
  assert.equal(sink.calls.at(-1)[1].reason, "client_left");
  person.destroy();
});

test("the person sends keys and sizes only: any other frame ends the attach", async () => {
  const sink = fakeLedger();
  const helper = await fakeHelper();
  const term = createDoorTerminal({ sink, identity, terminalSandbox: async () => SANDBOX, socketPath: "/s", attachHelper: helper.attach });
  const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
  const [person, doorSide] = await pair();
  const running = opened.run(doorSide, Buffer.alloc(0));
  await readAnswer(person, { who: "gateway" });
  person.write(encodeDecoded({ kind: "exit", code: 0 }));
  await running;
  assert.deepEqual(helper.got, [], "nothing but keys and sizes reaches the harness");
  assert.equal(sink.calls.at(-1)[1].reason, "client_left");
  person.destroy();
});

test("the harness exiting is told to onHarnessEnded once, after the detach is recorded; a person leaving or a forged exit is not", async () => {
  const ends = [];
  const attachOnce = async (finishIt) => {
    const sink = fakeLedger();
    const helper = await fakeHelper();
    const term = createDoorTerminal({
      sink,
      identity,
      terminalSandbox: async () => SANDBOX,
      socketPath: "/s",
      attachHelper: helper.attach,
      onHarnessEnded: (ended) => ends.push({ ended, recorded: sink.calls.at(-1)?.[0] }),
    });
    const opened = await term.open({ peer: { uid: 1001 }, size: { rows: 24, cols: 80 } });
    const [person, doorSide] = await pair();
    const running = opened.run(doorSide, Buffer.alloc(0));
    await readAnswer(person, { who: "gateway" });
    await finishIt({ helper, person });
    await running;
    person.destroy();
  };

  await attachOnce(async ({ helper }) => {
    helper.send({ kind: "exit", code: 0 });
    helper.close();
  });
  assert.deepEqual(ends, [{ ended: { lease_id: "L-root", sandbox_id: SANDBOX }, recorded: "detach" }]);

  await attachOnce(async ({ person }) => person.end());
  await attachOnce(async ({ person }) => person.write(encodeDecoded({ kind: "exit", code: 0 })));
  assert.equal(ends.length, 1, "only the helper's exit frame is the harness ending");
});
