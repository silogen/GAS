#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Attach this terminal to the harness running on a terminal in the session VM
// (the gateway's HARNESS_TTY=1).
//
//   node scripts/gas_terminal.mjs attach [--socket PATH] [--sandbox ID]
//
// --socket defaults to SANDBOX_SOCKET, the sandbox helper's control socket,
// and --sandbox to your only sandbox with a harness on a terminal. The helper
// reads who you are from the kernel: only the sandbox's owner attaches, one
// client at a time. What the harness draws reaches this terminal only as the
// helper's filter passed it.
//
// Ctrl-] detaches, and the harness goes on; attach again to come back. While
// attached the window title names GAS and the sandbox: the harness cannot set
// a title, so a screen that says you have left it, under that title, is the
// harness's. When the harness is refused a new process (a `!` command, a hook,
// the status line), this says so on a line of its own and in the title.
// Exits with the harness's exit code when it ends, 0 on a detach, 1
// when the helper refuses or the terminal closes, 2 when the helper cannot be
// reached.

import {
  attachTerminal,
  keyFrames,
  ModeTracker,
  REFUSED_NOTICE,
  resizeFrame,
  terminalSize,
  titleSequences,
} from "../isolation_sandbox/client/terminal.js";

const DETACH = 0x1d;
// One notice for a burst of refusals (a hook, retried; a command's pipeline).
const NOTICE_EVERY_MS = 2_000;

const [cmd, ...rest] = process.argv.slice(2);
const valueOf = (flag) => {
  const at = rest.indexOf(flag);
  return at >= 0 ? String(rest[at + 1] || "").trim() : null;
};
const socketPath = (valueOf("--socket") ?? process.env.SANDBOX_SOCKET ?? "").trim();
const sandboxId = valueOf("--sandbox");
if (cmd !== "attach" || !socketPath || sandboxId === "") {
  console.error("usage: node gas_terminal.mjs attach [--socket PATH] [--sandbox ID]  (or set SANDBOX_SOCKET)");
  process.exit(2);
}

const sizeNow = () => terminalSize(process.stdout.rows, process.stdout.columns);

let attached;
try {
  attached = await attachTerminal(socketPath, { sandboxId: sandboxId ?? undefined, size: sizeNow() });
} catch (e) {
  // The helper's message already starts with its kind.
  console.error(`[gas-terminal] ${e.message.replace(/^(\w+): \1: /, "$1: ")}`);
  process.exit(e.kind === "unavailable" ? 2 : 1);
}

const { socket, reader } = attached;
const modes = new ModeTracker();
const title = titleSequences(attached.sandboxId);
const raw = process.stdin.isTTY === true;
let code = null;
let detached = false;
let report = null;
let done = false;
let refused = 0;
let noticed = 0;

process.stdout.write(title.attach);
process.stderr.write(
  `[gas-terminal] attached to ${attached.sandboxId} (harness pid ${attached.pid}); Ctrl-] detaches; the window title says GAS while you are attached\r\n`,
);

function show(frames) {
  for (const frame of frames) {
    if (frame.kind === "data") {
      modes.push(frame.bytes);
      process.stdout.write(frame.bytes);
    } else if (frame.kind === "refused") {
      // Claude Code shows only "Interrupted"; this says why, on a line and
      // in the title, which the harness cannot set.
      refused += frame.count;
      process.stdout.write(title.refused);
      if (Date.now() - noticed >= NOTICE_EVERY_MS) {
        noticed = Date.now();
        process.stderr.write(`\r\n${REFUSED_NOTICE}\r\n`);
      }
    } else if (frame.kind === "exit") {
      code = frame.code;
    } else if (frame.kind === "report") {
      report = frame.report;
    }
  }
}

function leave() {
  if (done) return;
  done = true;
  if (raw) process.stdin.setRawMode(false);
  process.stdin.pause();
  process.stdout.write(modes.restore() + title.leave);
  const dropped = Object.entries(report?.dropped ?? {}).map(([kind, n]) => `${n} ${kind}`).join(", ");
  const total = report?.refused ?? refused;
  const note =
    (dropped ? `; the filter dropped ${dropped}` : "") +
    (total ? `; the harness was refused ${total} process start${total === 1 ? "" : "s"}` : "");
  if (code !== null) console.error(`\n[gas-terminal] the harness exited with ${code}${note}`);
  else if (detached) console.error("\n[gas-terminal] detached; the harness goes on");
  else console.error(`\n[gas-terminal] the terminal closed${note}`);
  process.exit(code !== null ? (code >= 0 && code <= 255 ? code : 1) : detached ? 0 : 1);
}

show(attached.frames);
socket.on("data", (chunk) => {
  try {
    show(reader.push(chunk));
  } catch (e) {
    console.error(`\n[gas-terminal] ${e.message}`);
    socket.destroy();
  }
});
socket.on("close", leave);
socket.on("error", () => socket.destroy());

if (raw) process.stdin.setRawMode(true);
process.stdin.on("data", (chunk) => {
  const at = chunk.indexOf(DETACH);
  const keys = at >= 0 ? chunk.subarray(0, at) : chunk;
  for (const frame of keyFrames(keys)) socket.write(frame);
  if (at >= 0) {
    detached = true;
    socket.end();
  }
});
process.stdin.on("end", () => socket.end());
process.stdout.on("resize", () => socket.write(resizeFrame(sizeNow())));
for (const signal of ["SIGTERM", "SIGHUP"]) process.on(signal, () => socket.destroy());
