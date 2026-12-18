// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// This terminal on a harness's terminal, once attached: by gas_terminal.mjs
// on the sandbox helper's socket, or by session_door.mjs through the
// session door. Raw mode, the size and every resize; Ctrl-Space detaches, or
// the key GAS_DETACH_KEY names (ctrl-], say). While
// attached the window title names GAS and the sandbox: the harness cannot set
// a title, so a screen that says you have left it, under that title, is the
// harness's. On leaving, the modes the harness left changed are undone, and
// what the client says goes below the harness's screen. A refused process
// start, once the developer has made input since the attach, is said in the
// title and, once the harness's screen is still, on its bottom row: taken off
// before the harness draws, put back once it is still again, until input.
// Written at the cursor once, a repaint would draw over it. What the caller
// has to say (a hold, a file kept) goes the same way, through the handle
// runTerminal returns. The handle also opens a question over the harness's
// screen (approver/terminal_ask.js): while it is up, every key but the detach
// key goes to the question and none to the harness, the harness's output is
// held back, and once it closes the screen is given back and the harness is
// made to draw it again.

import { detachKey, keyFrames, ModeTracker, NoticeBoard, noticeLine, refusedNotice, resizeFrame, terminalSize, titleSequences, userInput } from "../isolation_sandbox/client/terminal.js";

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
// The harness's output held back while a question is up; past this it is
// dropped, and the redraw after the question gives the screen back.
const HELD_OUTPUT_BYTES = 1 << 20;

export const sizeNow = () => terminalSize(process.stdout.rows, process.stdout.columns);

/**
 * Where a chunk of the host terminal's keys goes: all of it before the
 * detach key to the open question, or with none open to the harness; the
 * detach key and what follows it to neither.
 */
export function routeKeys(chunk, detachByte, asking) {
  const at = chunk.indexOf(detachByte);
  const keys = at >= 0 ? chunk.subarray(0, at) : chunk;
  return { prompt: asking ? keys : null, harness: asking ? null : keys, detach: at >= 0 };
}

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
 * ends, 0 on a detach, 1 when the terminal closes. `exitNote`, when given, is
 * said after the harness's exit. Returns { notify(text, { pinMs, id }),
 * unnotify(id), titleNote(text), openPrompt({ onKeys, onResize }) }: a notice
 * on the bottom row, as a refusal's, or with pinMs drawn over a busy screen
 * until a key, pinMs or unnotify(id) (NoticeBoard); what the title says until titleNote(null); and a
 * question over the harness's screen, { write(text), close() }, or null when
 * one is up already or the terminal has closed.
 */
export function runTerminal(attached, { label = "[gas-terminal]", detach = detachKeyOrExit(label), exitNote = null } = {}) {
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
  let prompt = null;
  const bottomRow = (text) => `\x1b7\x1b[${sizeNow().rows};1H\x1b[2K\x1b[0m${text}\x1b8`;
  const eraseNotice = () => {
    if (!drawn) return;
    drawn = false;
    process.stdout.write(bottomRow(""));
  };
  // A notice raised while another is up waits behind it.
  const notices = new NoticeBoard({
    show: (line) => {
      if (prompt) return;
      drawn = true;
      process.stdout.write(bottomRow(line(sizeNow().cols)));
    },
    hide: eraseNotice,
    quietMs: NOTICE_QUIET_MS,
    waitMs: NOTICE_WAIT_MS,
  });
  const keyPressed = () => {
    eraseNotice();
    notices.key();
  };

  const show = (frames) => {
    for (const frame of frames) {
      if (frame.kind === "data") {
        modes.push(frame.bytes);
        if (prompt) {
          prompt.bytes += frame.bytes.length;
          if (prompt.bytes <= HELD_OUTPUT_BYTES) prompt.held.push(frame.bytes);
          continue;
        }
        const pin = notices.pinned();
        if (pin && drawn) {
          // One write: the terminal never shows the row without it.
          process.stdout.write(Buffer.concat([Buffer.from(bottomRow("")), frame.bytes, Buffer.from(bottomRow(pin(sizeNow().cols)))]));
          notices.still({ drawn: true });
          continue;
        }
        eraseNotice();
        process.stdout.write(frame.bytes);
        notices.still();
      } else if (frame.kind === "refused") {
        // Claude Code shows only "Interrupted"; this says why, in the title,
        // which the harness cannot set, and on its bottom row.
        // Before any input, a refusal is Claude Code's own start-up (git,
        // npm root -g, dpkg -S, rg), nothing the developer did.
        refused += frame.count;
        if (!typed) continue;
        refusedTitle = true;
        process.stdout.write(titleNow());
        if (!notices.busy && Date.now() - noticed >= NOTICE_EVERY_MS) {
          noticed = Date.now();
          notices.raise((cols) => refusedNotice(label, cols));
        }
      } else if (frame.kind === "exit") {
        code = frame.code;
      } else if (frame.kind === "report") {
        report = frame.report;
      }
    }
  };

  const onAlt = () => ALT_SCREENS.some((mode) => modes.modes.get(mode) === true);
  // The question goes on a screen of its own: the alternate screen when the
  // harness draws on the main one, else the harness's alternate screen,
  // cleared, with the cursor saved. Either way the harness draws it again after.
  let redrawAgain = null;
  const nudge = () => {
    const now = sizeNow();
    socket.write(resizeFrame({ rows: now.rows > 1 ? now.rows - 1 : now.rows + 1, cols: now.cols }));
    clearTimeout(redrawAgain);
    redrawAgain = setTimeout(() => socket.write(resizeFrame(sizeNow())), REDRAW_MS);
  };
  const closePrompt = (p, { leaving = false } = {}) => {
    if (prompt !== p) return;
    prompt = null;
    let out = p.alt ? "\x1b[0m\x1b[H\x1b[2J\x1b8" : "\x1b[0m\x1b[?1049l";
    if (modes.modes.get(25) === false) out += "\x1b[?25l";
    process.stdout.write(out);
    for (const bytes of p.held) process.stdout.write(bytes);
    if (p.bytes > HELD_OUTPUT_BYTES) {
      process.stdout.write([...modes.modes].map(([mode, set]) => `\x1b[?${mode}${set ? "h" : "l"}`).join(""));
    }
    if (!leaving) nudge();
  };
  const openPrompt = ({ onKeys, onResize }) => {
    if (done || prompt) return null;
    eraseNotice();
    const p = { onKeys, onResize, alt: onAlt(), held: [], bytes: 0 };
    prompt = p;
    process.stdout.write(p.alt ? "\x1b7" : "\x1b[?1049h");
    return {
      write: (text) => {
        if (prompt === p) process.stdout.write(text);
      },
      close: () => closePrompt(p),
    };
  };

  const leave = () => {
    if (done) return;
    if (prompt) closePrompt(prompt, { leaving: true });
    done = true;
    clearTimeout(redraw);
    clearTimeout(redrawAgain);
    notices.stop();
    if (raw) process.stdin.setRawMode(false);
    process.stdin.pause();
    // Leaving an alternate screen puts the cursor back where it was before
    // the attach; on the main screen, the line goes under the harness's last row.
    const below = process.stdout.isTTY && !onAlt() ? `\x1b[${sizeNow().rows};1H` : "";
    process.stdout.write(modes.restore() + title.leave + below);
    const dropped = Object.entries(report?.dropped ?? {}).map(([kind, n]) => `${n} ${kind}`).join(", ");
    const total = report?.refused ?? refused;
    const note =
      (dropped ? `; the filter dropped ${dropped}` : "") +
      (total ? `; the harness was refused ${total} process start${total === 1 ? "" : "s"}` : "");
    if (code !== null) {
      console.error(`\n${label} the harness exited with ${code}${note}`);
      if (exitNote) console.error(`${label} ${exitNote}`);
    } else if (detached) console.error(`\n${label} detached; the harness goes on`);
    else console.error(`\n${label} the terminal closed${note}`);
    process.exit(code !== null ? (code >= 0 && code <= 255 ? code : 1) : detached ? 0 : 1);
  };

  // The line on stderr is under the harness's screen at once, and not every
  // terminal shows a title: the bottom row says it too.
  notices.raise((cols) => noticeLine(label, `${detach.name} detaches; the harness goes on`, cols));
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
    const keys = routeKeys(chunk, detach.byte, prompt !== null);
    if (keys.prompt?.length) prompt.onKeys(keys.prompt);
    if (keys.harness) {
      if (userInput(keys.harness)) {
        typed = true;
        keyPressed();
      }
      for (const frame of keyFrames(keys.harness)) socket.write(frame);
    }
    if (keys.detach) {
      detached = true;
      socket.end();
    }
  });
  process.stdin.on("end", () => socket.end());
  process.stdout.on("resize", () => {
    socket.write(resizeFrame(sizeNow()));
    prompt?.onResize();
  });
  for (const signal of ["SIGTERM", "SIGHUP"]) process.on(signal, () => socket.destroy());

  return {
    notify(text, { pinMs = 0, id = null } = {}) {
      if (!done) notices.raise((cols) => noticeLine(label, text, cols), { pinMs, id });
    },
    unnotify(id) {
      if (!done) notices.drop(id);
    },
    titleNote(text) {
      if (done) return;
      titled = text || null;
      process.stdout.write(titleNow());
    },
    openPrompt,
  };
}
