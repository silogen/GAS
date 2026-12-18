// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The client's end of a harness's terminal (sandbox-protocol's terminal.rs).
// attach_terminal on the helper's control socket; after its ok line the
// connection carries frames: a kind byte, a big-endian u32 length and the
// payload. Keys (DATA) and sizes (RESIZE) go to the helper; the harness's
// output (DATA, as the helper's filter passed it), the new processes its
// profile refused it (REFUSED, a count), its exit (EXIT) and what passed
// through the terminal (REPORT) come back, and then the end.

import net from "node:net";

import { CONTROL_PROTOCOL_VERSION, SandboxError } from "./isolation_sandbox.js";

export const FRAME = Object.freeze({ DATA: 1, RESIZE: 2, EXIT: 3, REPORT: 4, REFUSED: 5 });

/**
 * What the client says when the harness was refused a new process, cut to
 * one row of `cols`: a line that wraps scrolls the harness's screen under it.
 */
export function refusedNotice(label, cols = 80) {
  return noticeLine(label, "refused a process start: in the session VM a ! command, a hook or the status line does not run", cols);
}

/** `text` with no control character, one line: what the gateway words never moves the cursor or sets a title. */
export function plainText(text) {
  return String(text ?? "").replace(/[\x00-\x1f\x7f-\x9f]+/g, " ").trim();
}

/** `label` and `text` as one row of `cols`, cut as refusedNotice is. */
export function noticeLine(label, text, cols = 80) {
  const line = `${label} ${plainText(text)}`;
  const room = Math.max(cols - 1, 1);
  return line.length <= room ? line : `${line.slice(0, Math.max(room - 1, 0))}…`;
}

/**
 * The notices on the harness's bottom row: one at a time, the others in the
 * order they came. A notice waits until the screen is still (still() after
 * each write of the harness's, quietMs of nothing), is drawn again each time
 * it is still after that, and goes on a key once drawn, or once waitMs has
 * passed. One that others wait behind gives way after holdMs on the screen,
 * so a hold and the decision on it both reach the developer. At most `max`
 * wait; past that the oldest waiting is dropped.
 * A notice raised with pinMs is drawn at once and again after each write of
 * the harness's, still or not (a spinner never is), and stays until a key or
 * pinMs, the others waiting behind it until then; it goes before one not yet drawn.
 * pinMs Infinity: until drop(id) of the id it was raised with, not on a key
 * (a terminal's own replies to the harness's queries read as keys).
 * pinned() is the pinned notice on the screen, for the caller to draw again
 * in the same write as the harness's output, so it does not flicker.
 * show(line) draws one ((cols) => text); hide() takes it off.
 */
export class NoticeBoard {
  #show;
  #hide;
  #now;
  #setTimer;
  #clearTimer;
  #quietMs;
  #waitMs;
  #holdMs;
  #max;
  #current = null;
  #queue = [];
  #yield = null;

  constructor({ show, hide, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout, quietMs = 300, waitMs = 10_000, holdMs = 2_000, max = 8 }) {
    this.#show = show;
    this.#hide = hide;
    this.#now = now;
    this.#setTimer = setTimer;
    this.#clearTimer = clearTimer;
    this.#quietMs = quietMs;
    this.#waitMs = waitMs;
    this.#holdMs = holdMs;
    this.#max = max;
  }

  /** Whether a notice is up or waiting for the screen. */
  get busy() {
    return this.#current !== null;
  }

  raise(line, { pinMs = 0, id = null } = {}) {
    const notice = { line, since: this.#now(), timer: null, shown: false, shownAt: null, pinMs, id };
    if (!this.#current || (pinMs && !this.#current.shown)) {
      if (this.#current) {
        this.#clearTimer(this.#current.timer);
        this.#queue.unshift(this.#current);
      }
      this.#current = notice;
      this.still();
      return;
    }
    this.#queue.push(notice);
    if (this.#queue.length > this.#max) this.#queue.shift();
    if (this.#current.shown) this.#yieldLater();
  }

  /**
   * The harness wrote: the notice is drawn again once the screen is still.
   * drawn: the caller drew the pinned notice again with the harness's output.
   */
  still({ drawn = false } = {}) {
    const notice = this.#current;
    if (!notice) return;
    this.#clearTimer(notice.timer);
    if (notice.pinMs) {
      if (this.#now() - notice.since >= notice.pinMs) this.#next();
      else if (!drawn) notice.timer = this.#setTimer(() => this.#draw(), 0);
      return;
    }
    const left = this.#waitMs - (this.#now() - notice.since);
    if (left <= 0 && notice.shown) {
      this.#next();
      return;
    }
    notice.timer = this.#setTimer(() => this.#draw(), Math.max(Math.min(this.#quietMs, left), 0));
  }

  /** The pinned notice on the screen ((cols) => text), or null. */
  pinned() {
    return this.#current?.shown && this.#current.pinMs ? this.#current.line : null;
  }

  /** The developer typed: a notice already drawn has been seen. */
  key() {
    if (this.#current?.shown && Number.isFinite(this.#current.pinMs)) this.#next();
  }

  /** The notice raised with `id` no longer holds: taken off, or out of the queue. */
  drop(id) {
    if (id === null || id === undefined) return;
    this.#queue = this.#queue.filter((n) => n.id !== id);
    if (this.#current?.id !== id) return;
    if (this.#current.shown) this.#hide();
    this.#next();
  }

  stop() {
    this.#clearTimer(this.#current?.timer);
    this.#clearTimer(this.#yield);
    this.#yield = null;
    this.#current = null;
    this.#queue = [];
  }

  #draw() {
    const notice = this.#current;
    if (!notice) return;
    notice.shown = true;
    notice.shownAt ??= this.#now();
    this.#show(notice.line);
    if (this.#queue.length) this.#yieldLater();
  }

  #yieldLater() {
    if (this.#yield) return;
    const current = this.#current;
    const wait = current.pinMs
      ? Math.max(current.pinMs - (this.#now() - current.since), 0)
      : Math.max(this.#holdMs - (this.#now() - current.shownAt), 0);
    if (!Number.isFinite(wait)) return;
    this.#yield = this.#setTimer(() => {
      this.#yield = null;
      this.#hide();
      this.#next();
    }, wait);
  }

  #next() {
    this.#clearTimer(this.#current?.timer);
    this.#clearTimer(this.#yield);
    this.#yield = null;
    this.#current = this.#queue.shift() ?? null;
    if (!this.#current) return;
    this.#current.since = this.#now();
    this.still();
  }
}

/**
 * Whether `bytes` from the developer's terminal are input the developer made:
 * keys, a paste, mouse reports, anything written to it. Not the focus reports
 * (CSI I, CSI O) a terminal sends on its own once the harness sets mode 1004.
 */
export function userInput(bytes) {
  return Buffer.from(bytes).toString("latin1").replace(/\x1b\[[IO]/g, "").length > 0;
}
export const MAX_FRAME = 64 * 1024;
export const MAX_TTY_SIDE = 1000;
const MAX_ANSWER_BYTES = 64 * 1024;

/**
 * The key that detaches a terminal, from GAS_DETACH_KEY's text: ctrl-space
 * (also ctrl-@, the same byte), or ctrl- and a letter or one of \ ] ^ _;
 * Ctrl-Space when empty. Claude Code has a use for Ctrl and almost every
 * letter, and for Ctrl-] and Ctrl-_, not for Ctrl-Space, which no keyboard
 * layout needs AltGr for. Not Ctrl-[ (Escape begins the arrow keys' own
 * sequences), Ctrl-I, Ctrl-J or Ctrl-M (Tab and Enter), or Ctrl-C (the
 * harness's interrupt). The key never reaches the harness.
 * Returns { byte, name }, or { error }.
 */
export function detachKey(spec) {
  const text = String(spec ?? "").trim();
  const m = /^ctrl-(space|[a-z@\\\]^_])$/i.exec(text || "ctrl-space");
  const why = !m
    ? "give ctrl-space, or ctrl- and a letter or one of \\ ] ^ _"
    : { i: "Ctrl-I is Tab", j: "Ctrl-J is Enter", m: "Ctrl-M is Enter", c: "Ctrl-C is the harness's interrupt" }[m[1].toLowerCase()];
  if (why) return { error: `GAS_DETACH_KEY=${text}: ${why} (unset, it is ctrl-space)` };
  const key = m[1].toUpperCase();
  if (key === "SPACE" || key === "@") return { byte: 0x00, name: "Ctrl-Space" };
  return { byte: key.charCodeAt(0) & 0x1f, name: `Ctrl-${key}` };
}

/** `rows` and `cols` as a terminal size, each 1..MAX_TTY_SIDE; else 24x80. */
export function terminalSize(rows, cols) {
  const side = (n, dflt) => (Number.isInteger(n) && n >= 1 && n <= MAX_TTY_SIDE ? n : dflt);
  return { rows: side(rows, 24), cols: side(cols, 80) };
}

export function encodeFrame(kind, payload = Buffer.alloc(0)) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  if (body.length > MAX_FRAME) throw new RangeError(`a terminal frame carries at most ${MAX_FRAME} bytes`);
  const header = Buffer.alloc(5);
  header.writeUInt8(kind, 0);
  header.writeUInt32BE(body.length, 1);
  return Buffer.concat([header, body]);
}

/** Keys as DATA frames, split to MAX_FRAME. */
export function keyFrames(bytes) {
  const frames = [];
  for (let at = 0; at < bytes.length; at += MAX_FRAME) frames.push(encodeFrame(FRAME.DATA, bytes.subarray(at, at + MAX_FRAME)));
  return frames;
}

export function resizeFrame({ rows, cols }) {
  const size = Buffer.alloc(4);
  size.writeUInt16BE(rows, 0);
  size.writeUInt16BE(cols, 2);
  return encodeFrame(FRAME.RESIZE, size);
}

/** Frames out of chunks as they arrive: push() returns those now whole. */
export class FrameReader {
  #pending = Buffer.alloc(0);

  push(chunk) {
    this.#pending = this.#pending.length ? Buffer.concat([this.#pending, chunk]) : chunk;
    const frames = [];
    while (this.#pending.length >= 5) {
      const kind = this.#pending.readUInt8(0);
      const len = this.#pending.readUInt32BE(1);
      if (len > MAX_FRAME) throw new SandboxError("protocol", `terminal frame of ${len} bytes`);
      if (this.#pending.length < 5 + len) break;
      const payload = this.#pending.subarray(5, 5 + len);
      this.#pending = this.#pending.subarray(5 + len);
      frames.push(decode(kind, payload));
    }
    return frames;
  }
}

function decode(kind, payload) {
  switch (kind) {
    case FRAME.DATA:
      return { kind: "data", bytes: Buffer.from(payload) };
    case FRAME.EXIT:
      if (payload.length !== 4) throw new SandboxError("protocol", "exit frame needs 4 bytes");
      return { kind: "exit", code: payload.readInt32BE(0) };
    case FRAME.REPORT:
      return { kind: "report", report: JSON.parse(payload.toString("utf8")) };
    case FRAME.REFUSED:
      if (payload.length !== 4) throw new SandboxError("protocol", "refused frame needs 4 bytes");
      return { kind: "refused", count: payload.readUInt32BE(0) };
    case FRAME.RESIZE:
      if (payload.length !== 4) throw new SandboxError("protocol", "resize frame needs 4 bytes");
      return { kind: "resize", rows: payload.readUInt16BE(0), cols: payload.readUInt16BE(2) };
    default:
      throw new SandboxError("protocol", `unknown terminal frame kind ${kind}`);
  }
}

/** A frame FrameReader decoded, as bytes again, for a relay that reads what it passes on. */
export function encodeDecoded(frame) {
  switch (frame.kind) {
    case "data":
      return encodeFrame(FRAME.DATA, frame.bytes);
    case "resize":
      return resizeFrame(frame);
    case "exit": {
      const code = Buffer.alloc(4);
      code.writeInt32BE(frame.code, 0);
      return encodeFrame(FRAME.EXIT, code);
    }
    case "report":
      return encodeFrame(FRAME.REPORT, Buffer.from(JSON.stringify(frame.report)));
    case "refused": {
      const count = Buffer.alloc(4);
      count.writeUInt32BE(frame.count, 0);
      return encodeFrame(FRAME.REFUSED, count);
    }
    default:
      throw new SandboxError("protocol", `unknown terminal frame ${frame.kind}`);
  }
}

/**
 * The answer that opens a terminal on `socket`: one JSON line, then frames.
 * Resolves { socket, reader, sandboxId, pid, frames }: `frames` came with the
 * answer, and the rest arrive on `socket`, for `reader`. Rejects with the
 * refusal. `initial` is what was already read from `socket`; `who` names the
 * other end in errors.
 */
export function readAnswer(socket, { initial = Buffer.alloc(0), timeoutMs = 15_000, who = "helper" } = {}) {
  return new Promise((resolve, reject) => {
    let answer = Buffer.alloc(0);
    let settled = false;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(error);
    };
    const timer = setTimeout(() => fail(new SandboxError("timeout", `${who} did not answer in ${timeoutMs} ms`)), timeoutMs);
    const onData = (chunk) => {
      answer = Buffer.concat([answer, chunk]);
      const newline = answer.indexOf(0x0a);
      if (newline === -1) {
        if (answer.length > MAX_ANSWER_BYTES) fail(new SandboxError("protocol", `${who} answer too large`));
        return;
      }
      let response;
      try {
        response = JSON.parse(answer.subarray(0, newline).toString("utf8"));
      } catch (e) {
        fail(new SandboxError("protocol", `bad ${who} answer: ${e.message}`));
        return;
      }
      if (response.status !== "ok") {
        fail(new SandboxError(response.error?.kind || "unknown", response.error?.message || ""));
        return;
      }
      settled = true;
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("end", onEnd);
      const reader = new FrameReader();
      const body = response.body ?? {};
      resolve({ socket, reader, sandboxId: body.sandbox_id, pid: body.pid, frames: reader.push(answer.subarray(newline + 1)) });
    };
    const onEnd = () => fail(new SandboxError("protocol", `${who} closed the connection without an answer`));
    socket.on("data", onData);
    socket.on("error", (e) => fail(new SandboxError("unavailable", e.message)));
    socket.on("end", onEnd);
    if (initial.length) onData(initial);
  });
}

/**
 * Attaches to the terminal of the harness in `sandboxId`, or in the
 * caller's only sandbox with one, on the helper's control socket. Resolves
 * as readAnswer does; rejects with the helper's refusal.
 */
export function attachTerminal(socketPath, { sandboxId, size = terminalSize(), timeoutMs = 15_000 } = {}) {
  const socket = net.createConnection(socketPath);
  socket.on("connect", () => {
    const op = { operation: "attach_terminal", size, ...(sandboxId ? { sandbox_id: sandboxId } : {}) };
    socket.write(JSON.stringify({ version: CONTROL_PROTOCOL_VERSION, op }) + "\n");
  });
  return readAnswer(socket, { timeoutMs });
}

/**
 * What the client writes to the developer's window title while attached, and
 * when it leaves. The harness cannot set a title (the helper's filter drops
 * it), so a title naming GAS is this client's, whatever the screen shows. The
 * title in use is pushed on the terminal's title stack and popped on leaving;
 * a terminal with no stack is left saying the client detached.
 */
export function titleSequences(sandboxId, key = "Ctrl-Space") {
  const id = String(sandboxId ?? "").replace(/[^\w.-]/g, "");
  return {
    attach: `\x1b[22;0t\x1b]0;GAS: ${id} (${key} detaches)\x07`,
    plain: `\x1b]0;GAS: ${id} (${key} detaches)\x07`,
    refused: `\x1b]0;GAS: ${id}: refused a process start (${key} detaches)\x07`,
    note: (text) => `\x1b]0;GAS: ${id}: ${plainText(text).slice(0, 120)} (${key} detaches)\x07`,
    leave: `\x1b]0;GAS: detached from ${id}\x07\x1b[23;0t`,
  };
}

/**
 * The DEC private modes output leaves set, read the way the helper's filter
 * passes them (`CSI ? Pm h` and `l`), so the client can undo them when it
 * leaves. Sequences split across chunks are carried over.
 */
export class ModeTracker {
  #carry = "";
  modes = new Map();

  push(bytes) {
    const text = this.#carry + bytes.toString("latin1");
    const re = /\x1b\[\?([\d;]+)([hl])/g;
    let m;
    let end = 0;
    while ((m = re.exec(text))) {
      for (const mode of m[1].split(";")) if (mode) this.modes.set(Number(mode), m[2] === "h");
      end = re.lastIndex;
    }
    // A sequence cut off at the end of this chunk.
    const tail = text.slice(Math.max(end, text.length - 32));
    const open = tail.lastIndexOf("\x1b");
    this.#carry = open >= 0 && !/[hl]/.test(tail.slice(open + 1)) ? tail.slice(open) : "";
  }

  /** What returns the terminal to its usual state: each mode left changed,
   *  undone. The cursor (25) and autowrap (7) are on by default, the rest off. */
  restore() {
    let out = "\x1b[0m";
    for (const [mode, set] of [...this.modes].sort((a, b) => b[0] - a[0])) {
      const usual = mode === 25 || mode === 7;
      if (set !== usual) out += `\x1b[?${mode}${usual ? "h" : "l"}`;
    }
    return out;
  }
}
