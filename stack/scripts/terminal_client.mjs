// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// This terminal on a harness's terminal, once attached: by gas_terminal.mjs
// on the sandbox helper's socket, or by session_door.mjs through the
// session door. Raw mode, the size and every resize; Ctrl-] detaches, or the
// key GAS_DETACH_KEY names (ctrl-x, say, where ] needs AltGr). While
// attached the window title names GAS and the sandbox: the harness cannot set
// a title, so a screen that says you have left it, under that title, is the
// harness's. On leaving, the modes the harness left changed are undone. A
// refused process start is said on a line of its own and in the title.

import { detachKey, keyFrames, ModeTracker, REFUSED_NOTICE, resizeFrame, terminalSize, titleSequences } from "../isolation_sandbox/client/terminal.js";

// One notice for a burst of refusals (a hook, retried; a command's pipeline).
const NOTICE_EVERY_MS = 2_000;
// How long the harness has to take the size one row short before the real one.
const REDRAW_MS = 150;

export const sizeNow = () => terminalSize(process.stdout.rows, process.stdout.columns);

/** GAS_DETACH_KEY's key ({ byte, name }); a key it cannot be exits 2, before anything attaches. */
export function detachKeyOrExit(label) {
  const key = detachKey(process.env.GAS_DETACH_KEY);
  if (key.error) {
    console.error(`${label} ${key.error}`);
    process.exit(2);
  }
  return key;
}

/**
 * Runs the terminal `attached` names ({ socket, reader, sandboxId, pid,
 * frames }) until it ends, and exits: with the harness's exit code when it
 * ends, 0 on a detach, 1 when the terminal closes.
 */
export function runTerminal(attached, { label = "[gas-terminal]", detach = detachKeyOrExit(label) } = {}) {
  const { socket, reader } = attached;
  const modes = new ModeTracker();
  const title = titleSequences(attached.sandboxId, detach.name);
  const raw = process.stdin.isTTY === true;
  let code = null;
  let detached = false;
  let report = null;
  let done = false;
  let refused = 0;
  let noticed = 0;

  process.stdout.write(title.attach);
  process.stderr.write(
    `${label} attached to ${attached.sandboxId} (harness pid ${attached.pid}); ${detach.name} detaches; the window title says GAS while you are attached\r\n`,
  );
  // The pty keeps its size between attaches, so an attach at the size it has
  // tells the harness nothing and its screen stays blank: one row short, then
  // the real size, and it draws it again.
  const size = sizeNow();
  socket.write(resizeFrame({ rows: size.rows > 1 ? size.rows - 1 : size.rows + 1, cols: size.cols }));
  const redraw = setTimeout(() => socket.write(resizeFrame(sizeNow())), REDRAW_MS);

  const show = (frames) => {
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
  };

  const leave = () => {
    if (done) return;
    done = true;
    clearTimeout(redraw);
    if (raw) process.stdin.setRawMode(false);
    process.stdin.pause();
    process.stdout.write(modes.restore() + title.leave);
    const dropped = Object.entries(report?.dropped ?? {}).map(([kind, n]) => `${n} ${kind}`).join(", ");
    const total = report?.refused ?? refused;
    const note =
      (dropped ? `; the filter dropped ${dropped}` : "") +
      (total ? `; the harness was refused ${total} process start${total === 1 ? "" : "s"}` : "");
    if (code !== null) console.error(`\n${label} the harness exited with ${code}${note}`);
    else if (detached) console.error(`\n${label} detached; the harness goes on`);
    else console.error(`\n${label} the terminal closed${note}`);
    process.exit(code !== null ? (code >= 0 && code <= 255 ? code : 1) : detached ? 0 : 1);
  };

  show(attached.frames);
  socket.on("data", (chunk) => {
    try {
      show(reader.push(chunk));
    } catch (e) {
      console.error(`\n${label} ${e.message}`);
      socket.destroy();
    }
  });
  socket.on("close", leave);
  socket.on("error", () => socket.destroy());

  if (raw) process.stdin.setRawMode(true);
  process.stdin.on("data", (chunk) => {
    const at = chunk.indexOf(detach.byte);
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
}
