#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Types tasks into Claude Code's own interface in the session VM, as a person
// would at gas.ps1 claude, and waits for each to finish: Windows has no pty
// for scripts/terminal_drive.py, so this speaks the helper's terminal frames
// itself (isolation_sandbox/client/terminal.js).
//
//   node terminal_task.mjs --socket PIPE --db AUDIT_DB --tasks FILE [--log FILE] [--require-toolcall]
//
// FILE is a JSON array of the tasks, as UTF-8: Windows PowerShell does not
// pass a double quote in an argument to a program intact.
// Before the first task it answers Claude Code's first-run screens, then
// waits until /mcp lists the gateway's server connected: a prompt sent before
// that goes without the gateway's tools. A task is done once the ledger has
// a turn more classified (with --require-toolcall, a run call more too), the
// prompt is back, and the screen has been still for --quiet seconds (Claude
// Code redraws its spinner while it works). It then leaves; the harness goes
// on. Exits 0 when every task is done, 1 when one is not in --timeout
// seconds, its model calls fail (a refusal, three failures, or the error
// Claude Code shows) or the harness ends, 2 when the helper refuses the
// attach.

import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { StringDecoder } from "node:string_decoder";

import { attachTerminal, keyFrames, resizeFrame } from "../../isolation_sandbox/client/terminal.js";

const require = createRequire(import.meta.url);
const Database = require("better-sqlite3");

const args = process.argv.slice(2);
const opts = {};
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--require-toolcall") opts.requireToolcall = true;
  else if (["--socket", "--db", "--tasks", "--log", "--timeout", "--quiet"].includes(a)) opts[a.slice(2)] = args[++i];
  else opts.bad = a;
}
let tasks = [];
try {
  tasks = JSON.parse(readFileSync(opts.tasks, "utf8").replace(/^\uFEFF/, ""));
} catch {}
if (!opts.socket || !opts.db || opts.bad || !Array.isArray(tasks) || !tasks.length || !tasks.every((t) => typeof t === "string" && t.trim())) {
  console.error("usage: node terminal_task.mjs --socket PIPE --db AUDIT_DB --tasks FILE [--log FILE] [--require-toolcall]  (FILE: a JSON array of tasks)");
  process.exit(2);
}
const timeoutMs = Number(opts.timeout || 600) * 1000;
const quietMs = Number(opts.quiet || 8) * 1000;
const say = (m) => console.log(`[gas] ${m}`);

// Under its prompt Claude Code shows "? for shortcuts" in its default mode,
// and the mode with "(shift+tab to cycle)" in the others.
const PROMPT = /for shortcuts|shift\+tab to cycle/i;
const FIRST_RUN = [
  [/text style|dark mode/i, "\r"],
  [/trust (the files|this folder)/i, "\r"],
  [/use this api key/i, "\x1b[A\r"],
  [/press enter to continue/i, "\r"],
  [/new mcp server found/i, "\x1b[B\r"],
];

/** What raw output shows as text: a cursor-forward as its spaces, any other
 *  sequence as nothing (terminal_drive.py screen_text). */
function screenText(raw) {
  return raw
    .replace(/\x1b\[(\d*)C/g, (_, n) => " ".repeat(Math.max(1, Number(n || 1))))
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]/g, "");
}

let attached;
try {
  // Claude Code draws its screen again only when the size changes, and the
  // gateway starts it at 40x120 (HARNESS_TTY_ROWS, HARNESS_TTY_COLS): attach a
  // column short, then give it the column back.
  attached = await attachTerminal(opts.socket, { size: { rows: 40, cols: 119 } });
} catch (e) {
  console.error(`[gas] the helper refused the attach: ${e.message}`);
  process.exit(2);
}
const { socket, reader } = attached;
let raw = "";
let lastData = Date.now();
let ended = null;
const utf8 = new StringDecoder("utf8");
if (opts.log) writeFileSync(opts.log, "");
const take = (frames) => {
  for (const f of frames) {
    if (f.kind === "data") {
      raw += utf8.write(f.bytes);
      lastData = Date.now();
      if (opts.log) appendFileSync(opts.log, f.bytes);
    } else if (f.kind === "exit") {
      ended = f.code;
    }
  }
};
take(attached.frames);
socket.on("data", (chunk) => take(reader.push(chunk)));
socket.on("close", () => {
  if (ended === null) ended = "closed";
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const send = (text) => {
  for (const f of keyFrames(Buffer.from(text, "utf8"))) socket.write(f);
};
await sleep(500);
socket.write(resizeFrame({ rows: 40, cols: 120 }));
const db = new Database(opts.db, { readonly: true, fileMustExist: true });
const count = (event) => db.prepare("SELECT count(*) AS n FROM events WHERE event = ?").get(event).n;

const lastId = () => db.prepare("SELECT coalesce(max(id), 0) AS n FROM events").get().n;
const statuses = (since) =>
  db
    .prepare(
      "SELECT json_extract(data, '$.result.status') AS s FROM events " +
        "WHERE event = 'llm.request' AND id > ? AND json_extract(data, '$.result.status') >= 400 ORDER BY id",
    )
    .all(since)
    .map((r) => r.s);

/** Why the task's model calls since id cannot finish it, if they cannot: a
 *  refusal (a 4xx but a timeout or a rate limit) is not retried, a third
 *  failure is past what is worth waiting for, and Claude Code shows the error
 *  it gave up on. */
function modelFailed(since, text) {
  const failed = statuses(since);
  const refused = failed.find((s) => s < 500 && s !== 408 && s !== 429);
  if (refused) return `the model call failed with HTTP ${refused}`;
  if (failed.length >= 3) return `${failed.length} model calls failed (HTTP ${failed.join(", ")})`;
  const shown = /API Error[^\n]{0,160}/.exec(text);
  return shown ? `Claude Code shows "${shown[0].trim()}"` : null;
}

/** Waits until ok(text since mark) holds, typing each FIRST_RUN answer once
 *  its screen shows up, if answer is set, and gives up as soon as failed(text)
 *  names why it cannot. */
async function until(what, ok, ms, { answer = false, from = raw.length, failed = () => null } = {}) {
  const end = Date.now() + ms;
  let answered = from;
  while (Date.now() < end) {
    if (ended !== null) throw new Error(`${what}: the harness's terminal ended (${ended})`);
    const text = screenText(raw.slice(from));
    if (ok(text)) return;
    const why = failed(text);
    if (why) throw new Error(`${what}: ${why}`);
    if (answer) {
      const fresh = screenText(raw.slice(answered));
      for (const [re, keys] of FIRST_RUN) {
        if (re.test(fresh)) {
          say(`answering Claude Code's first-run screen: ${re.source}`);
          answered = raw.length;
          send(keys);
          break;
        }
      }
    }
    await sleep(250);
  }
  throw new Error(`${what}: not in ${Math.round(ms / 1000)} s`);
}

function tail(from) {
  const lines = screenText(raw.slice(from))
    .split(/\r?\n|\r/)
    .map((l) => l.trimEnd())
    .filter((l) => l.trim());
  return lines.slice(-20).join("\n");
}

try {
  await until("Claude Code's prompt", (t) => PROMPT.test(t), 180_000, { answer: true, from: 0 });
  let mark = raw.length;
  send("/mcp");
  await sleep(1000);
  send("\r");
  // Claude Code 2.1.317 marks a connected server with a check mark, not the word.
  await until("the gateway's MCP server, connected", (t) => /✔\s*axis|axis.{0,200}connected/is.test(t), 90_000, { from: mark });
  mark = raw.length;
  send("\x1b");
  await until("Claude Code's prompt after /mcp", (t) => PROMPT.test(t), 30_000, { from: mark });
  for (const [i, task] of tasks.entries()) {
    const turns = count("llm.turn_classified");
    const calls = count("axis.toolcall");
    const since = lastId();
    mark = raw.length;
    say(`task ${i + 1} typed`);
    send(task);
    await sleep(500);
    send("\r");
    await until(
      `task ${i + 1}`,
      (t) =>
        count("llm.turn_classified") > turns &&
        (!opts.requireToolcall || count("axis.toolcall") > calls) &&
        PROMPT.test(t) &&
        Date.now() - lastData >= quietMs,
      timeoutMs,
      { from: mark, failed: (t) => modelFailed(since, t) },
    );
    say(`task ${i + 1} done: ${count("llm.turn_classified") - turns} turn(s) classified, ${count("axis.toolcall") - calls} run call(s)`);
    console.log(tail(mark));
  }
} catch (e) {
  console.error(`[gas] ${e.message}`);
  console.error(tail(Math.max(0, raw.length - 8000)));
  socket.destroy();
  process.exit(1);
}
socket.end();
socket.destroy();
process.exit(0);
