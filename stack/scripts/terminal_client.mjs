// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// This terminal on a harness's terminal, once attached: by gas_terminal.mjs
// on the sandbox helper's socket, or by session_door.mjs through the
// session door. Raw mode, the size and every resize; Ctrl-] detaches, or the
// key GAS_DETACH_KEY names (ctrl-x, say, where ] needs AltGr). While
// attached the window title names GAS and the sandbox: the harness cannot set
// a title, so a screen that says you have left it, under that title, is the
// harness's. On leaving, the modes the harness left changed are undone, and
// what the client says goes below the harness's screen. A refused process
// start, once the developer has made input since the attach, is said in the
// title and, once the harness's screen is still, on its bottom row: taken off
// before the harness draws, put back once it is still again, until input.
// Written at the cursor once, a repaint would draw over it. What the caller
// has to say (a hold, a file kept) goes the same way, through the handle
// runTerminal returns.

import { detachKey, keyFrames, ModeTracker, noticeLine, refusedNotice, resizeFrame, terminalSize, titleSequences, userInput } from "../isolation_sandbox/client/terminal.js";

// One notice for a burst of refusals (a hook, retried; a command's pipeline).
const NOTICE_EVERY_MS = 2_000;
// The harness's screen is still once it has written nothing for this long.
// A notice waits for that, at most NOTICE_WAIT_MS, and is drawn again each
// time the screen is still after a repaint, until a key or NOTICE_WAIT_MS.
const NOTICE_QUIET_MS = 300;
const NOTICE_WAIT_MS = 10_000;
const ALT_SCREENS = [47, 1047, 1049];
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
 * ends, 0 on a detach, 1 when the terminal closes. Returns { notify(text),
 * titleNote(text) }: a notice on the bottom row, as a refusal's, and what the
 * title says until titleNote(null).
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
  let notice = null;
  let typed = false;
  let titled = null;
  let refusedTitle = false;
  const titleNow = () => (titled ? title.note(titled) : refusedTitle ? title.refused : title.plain);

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

  // The cursor and its attributes are saved and put back, so the harness
  // draws on from where it was. The harness does not know the notice is
  // there: it is erased before anything of the harness's is written, or a
  // scroll carries it into what the harness draws next.
  let drawn = false;
  const bottomRow = (text) => `\x1b7\x1b[${sizeNow().rows};1H\x1b[2K\x1b[0m${text}\x1b8`;
  const showNotice = () => {
    if (!notice) return;
    notice.shown = true;
    drawn = true;
    process.stdout.write(bottomRow(notice.line(sizeNow().cols)));
  };
  const eraseNotice = () => {
    if (!drawn) return;
    drawn = false;
    process.stdout.write(bottomRow(""));
  };
  // A new notice takes the place of one not yet taken off.
  const raise = (line) => {
    eraseNotice();
    clearTimeout(notice?.timer);
    notice = { line, since: Date.now(), timer: null, shown: false };
    awaitStill();
  };
  const awaitStill = () => {
    if (!notice) return;
    clearTimeout(notice.timer);
    const left = NOTICE_WAIT_MS - (Date.now() - notice.since);
    if (left <= 0 && notice.shown) notice = null;
    else notice.timer = setTimeout(showNotice, Math.max(Math.min(NOTICE_QUIET_MS, left), 0));
  };
  const keyPressed = () => {
    eraseNotice();
    if (!notice?.shown) return;
    clearTimeout(notice.timer);
    notice = null;
  };

  const show = (frames) => {
    for (const frame of frames) {
      if (frame.kind === "data") {
        eraseNotice();
        modes.push(frame.bytes);
        process.stdout.write(frame.bytes);
        awaitStill();
      } else if (frame.kind === "refused") {
        // Claude Code shows only "Interrupted"; this says why, in the title,
        // which the harness cannot set, and on its bottom row.
        // Before any input, a refusal is Claude Code's own start-up (git,
        // npm root -g, dpkg -S, rg), nothing the developer did.
        refused += frame.count;
        if (!typed) continue;
        refusedTitle = true;
        process.stdout.write(titleNow());
        if (!notice && Date.now() - noticed >= NOTICE_EVERY_MS) {
          noticed = Date.now();
          raise((cols) => refusedNotice(label, cols));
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
    clearTimeout(notice?.timer);
    if (raw) process.stdin.setRawMode(false);
    process.stdin.pause();
    // Leaving an alternate screen puts the cursor back where it was before
    // the attach; on the main screen, the line goes under the harness's last row.
    const onAlt = ALT_SCREENS.some((mode) => modes.modes.get(mode) === true);
    const below = process.stdout.isTTY && !onAlt ? `\x1b[${sizeNow().rows};1H` : "";
    process.stdout.write(modes.restore() + title.leave + below);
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
    if (userInput(keys)) {
      typed = true;
      keyPressed();
    }
    for (const frame of keyFrames(keys)) socket.write(frame);
    if (at >= 0) {
      detached = true;
      socket.end();
    }
  });
  process.stdin.on("end", () => socket.end());
  process.stdout.on("resize", () => socket.write(resizeFrame(sizeNow())));
  for (const signal of ["SIGTERM", "SIGHUP"]) process.on(signal, () => socket.destroy());

  return {
    notify(text) {
      if (!done) raise((cols) => noticeLine(label, text, cols));
    },
    titleNote(text) {
      if (done) return;
      titled = text || null;
      process.stdout.write(titleNow());
    },
  };
}
