// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { SandboxError } from "./isolation_sandbox.js";
import {
  FRAME,
  FrameReader,
  MAX_FRAME,
  ModeTracker,
  NoticeBoard,
  attachTerminal,
  detachKey,
  encodeFrame,
  keyFrames,
  noticeLine,
  plainText,
  refusedNotice,
  resizeFrame,
  terminalSize,
  titleSequences,
  userInput,
} from "./terminal.js";

const report = { bytes_out: 9, bytes_in: 3, dropped: { osc: 1 } };
const exitFrame = (code) => {
  const b = Buffer.alloc(4);
  b.writeInt32BE(code, 0);
  return encodeFrame(FRAME.EXIT, b);
};

test("frames read back whole, however the stream is cut", () => {
  const stream = Buffer.concat([
    encodeFrame(FRAME.DATA, Buffer.from("hi \x1b[31mred")),
    resizeFrame({ rows: 40, cols: 120 }),
    encodeFrame(FRAME.REFUSED, Buffer.from([0, 0, 0, 2])),
    exitFrame(-1),
    encodeFrame(FRAME.REPORT, Buffer.from(JSON.stringify(report))),
    encodeFrame(FRAME.DATA),
  ]);
  const want = [
    { kind: "data", bytes: Buffer.from("hi \x1b[31mred") },
    { kind: "resize", rows: 40, cols: 120 },
    { kind: "refused", count: 2 },
    { kind: "exit", code: -1 },
    { kind: "report", report },
    { kind: "data", bytes: Buffer.alloc(0) },
  ];
  for (let cut = 0; cut <= stream.length; cut++) {
    const reader = new FrameReader();
    const got = [...reader.push(stream.subarray(0, cut)), ...reader.push(stream.subarray(cut))];
    assert.deepEqual(got, want, `cut at ${cut}`);
  }
});

test("an oversized or unknown frame is refused, and keys are split to the frame limit", () => {
  const header = Buffer.alloc(5);
  header.writeUInt8(FRAME.DATA, 0);
  header.writeUInt32BE(MAX_FRAME + 1, 1);
  assert.throws(() => new FrameReader().push(header), /terminal frame of/);
  assert.throws(() => new FrameReader().push(Buffer.from([9, 0, 0, 0, 0])), /unknown terminal frame kind 9/);
  assert.throws(() => new FrameReader().push(Buffer.from([FRAME.REFUSED, 0, 0, 0, 1, 0])), /refused frame needs 4 bytes/);
  assert.throws(() => encodeFrame(FRAME.DATA, Buffer.alloc(MAX_FRAME + 1)), RangeError);
  const frames = keyFrames(Buffer.alloc(MAX_FRAME * 2 + 1, 0x61));
  assert.equal(frames.length, 3);
  assert.deepEqual(
    frames.flatMap((f) => new FrameReader().push(f)).map((f) => f.bytes.length),
    [MAX_FRAME, MAX_FRAME, 1],
  );
});

test("a terminal size stays within what the helper accepts", () => {
  assert.deepEqual(terminalSize(50, 200), { rows: 50, cols: 200 });
  assert.deepEqual(terminalSize(undefined, undefined), { rows: 24, cols: 80 });
  assert.deepEqual(terminalSize(0, 1001), { rows: 24, cols: 80 });
});

function fakeHelper(onConnection) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sbx-terminal-"));
  const socketPath = path.join(dir, "helper.sock");
  const server = net.createServer(onConnection);
  return new Promise((resolve) =>
    server.listen(socketPath, () =>
      resolve({
        socketPath,
        close: () => {
          server.close();
          fs.rmSync(dir, { recursive: true, force: true });
        },
      }),
    ),
  );
}

test("attach sends the size and sandbox, and frames that come with the answer are kept", async () => {
  let request;
  const keys = [];
  const helper = await fakeHelper((socket) => {
    let buffered = Buffer.alloc(0);
    const reader = new FrameReader();
    socket.on("data", (chunk) => {
      if (!request) {
        buffered = Buffer.concat([buffered, chunk]);
        const newline = buffered.indexOf(0x0a);
        if (newline === -1) return;
        request = JSON.parse(buffered.subarray(0, newline).toString());
        const answer = { status: "ok", version: 1, body: { kind: "terminal_attached", sandbox_id: "sbx-1", pid: 7 } };
        // The answer and the first output in one write, as a TCP-like stream may deliver them.
        socket.write(Buffer.concat([Buffer.from(JSON.stringify(answer) + "\n"), encodeFrame(FRAME.DATA, Buffer.from("$ "))]));
        chunk = buffered.subarray(newline + 1);
      }
      for (const frame of reader.push(chunk)) {
        keys.push(frame);
        if (frame.kind === "data") socket.end(Buffer.concat([exitFrame(0), encodeFrame(FRAME.REPORT, Buffer.from(JSON.stringify(report)))]));
      }
    });
  });
  try {
    const attached = await attachTerminal(helper.socketPath, { sandboxId: "sbx-1", size: { rows: 30, cols: 100 } });
    assert.deepEqual(request.op, { operation: "attach_terminal", size: { rows: 30, cols: 100 }, sandbox_id: "sbx-1" });
    assert.equal(attached.sandboxId, "sbx-1");
    assert.equal(attached.pid, 7);
    assert.deepEqual(attached.frames, [{ kind: "data", bytes: Buffer.from("$ ") }]);
    attached.socket.write(resizeFrame({ rows: 31, cols: 101 }));
    for (const f of keyFrames(Buffer.from("ls\r"))) attached.socket.write(f);
    const rest = await new Promise((resolve) => {
      const frames = [];
      attached.socket.on("data", (chunk) => frames.push(...attached.reader.push(chunk)));
      attached.socket.on("end", () => resolve(frames));
    });
    assert.deepEqual(rest, [{ kind: "exit", code: 0 }, { kind: "report", report }]);
    assert.deepEqual(keys, [{ kind: "resize", rows: 31, cols: 101 }, { kind: "data", bytes: Buffer.from("ls\r") }]);
  } finally {
    helper.close();
  }
});

test("a refusal reaches the caller with the helper's kind and reason", async () => {
  const helper = await fakeHelper((socket) => {
    socket.once("data", () =>
      socket.end(
        JSON.stringify({ status: "error", version: 1, error: { kind: "rejected", message: "another client is attached to this terminal" } }) + "\n",
      ),
    );
  });
  try {
    await assert.rejects(attachTerminal(helper.socketPath), (e) => {
      assert.ok(e instanceof SandboxError);
      assert.equal(e.kind, "rejected");
      assert.match(e.message, /another client/);
      return true;
    });
  } finally {
    helper.close();
  }
});

test("the window title names GAS while attached, and the old one comes back on leaving", () => {
  const title = titleSequences("sbx-1a2b");
  assert.equal(title.attach, "\x1b[22;0t\x1b]0;GAS: sbx-1a2b (Ctrl-Space detaches)\x07");
  assert.equal(title.leave, "\x1b]0;GAS: detached from sbx-1a2b\x07\x1b[23;0t");
  assert.equal(title.refused, "\x1b]0;GAS: sbx-1a2b: refused a process start (Ctrl-Space detaches)\x07");
  // A sandbox id from the helper never brings a sequence of its own.
  const odd = titleSequences("sbx\x07\x1b]52;c;eA==\x07");
  assert.equal(odd.attach, "\x1b[22;0t\x1b]0;GAS: sbx52ceA (Ctrl-Space detaches)\x07");
  assert.equal(titleSequences("sbx-1a2b", "Ctrl-X").attach, "\x1b[22;0t\x1b]0;GAS: sbx-1a2b (Ctrl-X detaches)\x07", "the detach key in use");
  assert.equal(title.plain, "\x1b]0;GAS: sbx-1a2b (Ctrl-Space detaches)\x07", "no second push on the title stack");
  assert.equal(title.note("turn 3 held for approval of WriteCapable"), "\x1b]0;GAS: sbx-1a2b: turn 3 held for approval of WriteCapable (Ctrl-Space detaches)\x07");
  // What the gateway words never ends the title early or starts a sequence of its own.
  assert.equal(title.note("by bob\x07\x1b]52;c;eA==\x07"), "\x1b]0;GAS: sbx-1a2b: by bob ]52;c;eA== (Ctrl-Space detaches)\x07");
  assert.equal(title.note("x".repeat(500)).length, title.note("x".repeat(120)).length, "a title note is cut");
});

test("a notice from the client's caller is one row, with no control character", () => {
  assert.equal(noticeLine("[session-door]", "kept yours: src/main.c (changed_in_checkout)", 200), "[session-door] kept yours: src/main.c (changed_in_checkout)");
  assert.equal(noticeLine("[session-door]", "a\r\nb\x1b[2Jc\x9b", 200), "[session-door] a b [2Jc");
  const cut = noticeLine("[session-door]", "y".repeat(200), 40);
  assert.equal(cut.length, 39);
  assert.match(cut, /…$/);
  assert.equal(plainText(null), "");
});

/** A NoticeBoard on a clock the test moves: `screen` is what was drawn and taken off, in order. */
function noticeBoard(opts = {}) {
  let now = 0;
  let timers = [];
  let seq = 0;
  const screen = [];
  const board = new NoticeBoard({
    show: (line) => screen.push(line()),
    hide: () => screen.push("-"),
    now: () => now,
    setTimer: (fn, ms) => {
      const t = { fn, at: now + ms, id: (seq += 1) };
      timers.push(t);
      return t;
    },
    clearTimer: (t) => {
      timers = timers.filter((x) => x !== t);
    },
    quietMs: 300,
    waitMs: 10_000,
    holdMs: 2_000,
    ...opts,
  });
  const advance = (ms) => {
    const until = now + ms;
    for (;;) {
      const due = timers.filter((t) => t.at <= until).sort((a, b) => a.at - b.at || a.id - b.id)[0];
      if (!due) break;
      timers = timers.filter((t) => t !== due);
      now = due.at;
      due.fn();
    }
    now = until;
  };
  return { board, screen, advance };
}

test("notices close together wait in turn: none takes the place of another", () => {
  const { board, screen, advance } = noticeBoard();
  board.raise(() => "held: the turn waits for an approver");
  advance(100);
  board.raise(() => "approved: the turn goes on");
  advance(300);
  assert.deepEqual(screen, ["held: the turn waits for an approver"], "the first is drawn once the screen is still");
  advance(1_700);
  assert.deepEqual(screen, ["held: the turn waits for an approver"], "and stays its time on the screen");
  advance(300 + 300);
  assert.deepEqual(screen, ["held: the turn waits for an approver", "-", "approved: the turn goes on"], "then the second takes its turn");
  assert.equal(board.busy, true);

  const keyed = noticeBoard();
  keyed.board.raise(() => "a");
  keyed.advance(300);
  keyed.board.raise(() => "b");
  keyed.board.key();
  keyed.advance(300);
  assert.deepEqual(keyed.screen, ["a", "b"], "a key after the first is drawn moves on to the next");
  keyed.board.key();
  assert.equal(keyed.board.busy, false);

  const busy = noticeBoard();
  busy.board.raise(() => "a");
  busy.board.still();
  busy.advance(200);
  busy.board.raise(() => "b");
  busy.board.still();
  busy.advance(200);
  assert.deepEqual(busy.screen, [], "nothing is drawn while the harness writes");
  busy.advance(100);
  assert.deepEqual(busy.screen, ["a"]);

  const many = noticeBoard({ max: 2 });
  for (const n of ["1", "2", "3", "4"]) many.board.raise(() => n);
  many.advance(60_000);
  assert.deepEqual(many.screen.filter((s) => s !== "-"), ["1", "3", "4"], "past the cap the oldest waiting is dropped");
});

test("a pinned notice is drawn over a screen that never goes still, and again after each write, until a key or its time", () => {
  const { board, screen, advance } = noticeBoard();
  board.raise(() => "turn 1 held for an approver", { pinMs: 30_000 });
  advance(0);
  assert.deepEqual(screen, ["turn 1 held for an approver"], "drawn at once, not after a still screen");
  for (let i = 0; i < 5; i += 1) {
    board.still();
    advance(100);
  }
  assert.equal(screen.filter((s) => s === "turn 1 held for an approver").length, 6, "drawn again after each of the spinner's writes");
  board.raise(() => "later");
  advance(2_000);
  assert.equal(screen.includes("later"), false, "one raised behind it waits past holdMs");
  advance(28_000);
  board.still();
  advance(300);
  assert.equal(screen.at(-1), "later", "and takes its turn once the pin's time is up");

  const keyed = noticeBoard();
  keyed.board.raise(() => "pinned", { pinMs: 30_000 });
  keyed.advance(0);
  keyed.board.key();
  assert.equal(keyed.board.busy, false, "a key once it is drawn takes it off");

  const ahead = noticeBoard();
  ahead.board.raise(() => "waiting for a still screen");
  ahead.board.raise(() => "pinned", { pinMs: 30_000 });
  ahead.advance(0);
  assert.deepEqual(ahead.screen, ["pinned"], "it goes before one not yet drawn");
});

test("a notice pinned with no end stays over the spinner until drop(id), and the next then takes its turn", () => {
  const { board, screen, advance } = noticeBoard();
  board.raise(() => "turn 0 held for an approver", { pinMs: Infinity, id: "a-1" });
  advance(0);
  board.raise(() => "behind it");
  for (let i = 0; i < 20; i += 1) {
    advance(60_000);
    board.still();
  }
  advance(0);
  assert.equal(screen.includes("behind it"), false, "ten minutes on, still up and the other still waits");
  assert.equal(screen.at(-1), "turn 0 held for an approver");
  board.key();
  assert.equal(board.pinned()?.(80), "turn 0 held for an approver", "a key, or a terminal's reply read as one, leaves it up");
  const before = screen.length;
  board.still({ drawn: true });
  advance(0);
  assert.equal(screen.length, before, "drawn by the caller with the harness's output: not drawn a second time");
  board.drop("other");
  board.drop("a-1");
  assert.equal(screen.at(-1), "-", "taken off");
  advance(300);
  assert.equal(screen.at(-1), "behind it");
  assert.equal(board.pinned(), null, "one not pinned is not drawn with the harness's output");

  const queued = noticeBoard();
  queued.board.raise(() => "a");
  queued.advance(300);
  queued.board.raise(() => "b", { pinMs: Infinity, id: "b" });
  queued.board.drop("b");
  queued.board.key();
  assert.equal(queued.board.busy, false, "one dropped while it waited is never drawn");
});

test("the refused notice names the client it came through and fits on one row", () => {
  assert.equal(
    refusedNotice("[session-door]", 200),
    "[session-door] refused a process start: in the session VM a ! command, a hook or the status line does not run",
  );
  assert.match(refusedNotice("[gas-terminal]", 200), /^\[gas-terminal\] refused a process start: /);
  const cut = refusedNotice("[session-door]", 60);
  assert.equal(cut.length, 59, "one column short of the row, so the terminal never wraps it");
  assert.match(cut, /^\[session-door\] refused a process start: .*…$/);
  assert.equal(refusedNotice("[session-door]", 1), "…");
});

test("the developer's input is anything the terminal sends but its own focus reports", () => {
  for (const focus of ["\x1b[I", "\x1b[O", "\x1b[O\x1b[I"]) assert.equal(userInput(Buffer.from(focus)), false, JSON.stringify(focus));
  const input = {
    keys: ["!", "\r", "\x1b", "\x1b[A", "\x03"],
    paste: ["\x1b[200~!id\r\x1b[201~", "echo pasted\r"],
    mouse: ["\x1b[<0;10;5M", "\x1b[M #!"],
    "focus, then a key": ["\x1b[Ia"],
  };
  for (const [kind, all] of Object.entries(input)) {
    for (const bytes of all) assert.equal(userInput(Buffer.from(bytes)), true, `${kind}: ${JSON.stringify(bytes)}`);
  }
  assert.equal(userInput(Buffer.alloc(0)), false);
});

test("the detach key: Ctrl-Space unless GAS_DETACH_KEY names another, never one the keyboard needs", () => {
  assert.deepEqual(detachKey(undefined), { byte: 0x00, name: "Ctrl-Space" });
  assert.deepEqual(detachKey(" "), { byte: 0x00, name: "Ctrl-Space" });
  assert.deepEqual(detachKey("Ctrl-Space"), { byte: 0x00, name: "Ctrl-Space" });
  assert.deepEqual(detachKey("ctrl-@"), { byte: 0x00, name: "Ctrl-Space" }, "the same byte");
  assert.deepEqual(detachKey("ctrl-]"), { byte: 0x1d, name: "Ctrl-]" });
  assert.deepEqual(detachKey("ctrl-x"), { byte: 0x18, name: "Ctrl-X" });
  assert.deepEqual(detachKey("Ctrl-G"), { byte: 0x07, name: "Ctrl-G" });
  assert.deepEqual(detachKey("ctrl-\\"), { byte: 0x1c, name: "Ctrl-\\" });
  for (const [spec, why] of [
    ["ctrl-[", /give ctrl-space, or ctrl- and a letter/],
    ["ctrl-i", /Tab/],
    ["ctrl-j", /Enter/],
    ["ctrl-m", /Enter/],
    ["ctrl-c", /interrupt/],
    ["x", /give ctrl-/],
    ["ctrl-xy", /give ctrl-/],
    ["alt-x", /give ctrl-/],
  ]) {
    const k = detachKey(spec);
    assert.equal(k.byte, undefined, spec);
    assert.match(k.error, why, spec);
    assert.match(k.error, /^GAS_DETACH_KEY=/, spec);
  }
});

test("the modes output leaves changed are undone on leaving, even when a sequence is cut", () => {
  const modes = new ModeTracker();
  modes.push(Buffer.from("\x1b[?25l\x1b[?2004h\x1b[?10"));
  modes.push(Buffer.from("49h text \x1b[?1000;1006h\x1b[?1000l"));
  assert.deepEqual([...modes.modes].sort((a, b) => a[0] - b[0]), [
    [25, false],
    [1000, false],
    [1006, true],
    [1049, true],
    [2004, true],
  ]);
  assert.equal(modes.restore(), "\x1b[0m\x1b[?2004l\x1b[?1049l\x1b[?1006l\x1b[?25h");
  // Modes back to usual need nothing.
  const quiet = new ModeTracker();
  quiet.push(Buffer.from("\x1b[?2004h\x1b[?2004l\x1b[?7l\x1b[?7h"));
  assert.equal(quiet.restore(), "\x1b[0m");
});
