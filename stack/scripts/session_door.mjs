#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start a gateway's session at its session door (gateway/session_door.js), as
// whoever runs this: the gateway reads this process's uid from the kernel and
// the session is that account's.
//
//   node scripts/session_door.mjs start [--new-work | --resume LEASE] [--project DIR] [--interactive [--quiet]] [--door PATH]   start it, or get it again
//   node scripts/session_door.mjs show  [--door PATH]                                                  the session, and who the kernel says you are
//   node scripts/session_door.mjs status [--door PATH]                                                 whether the current turn is held for an approver, in one line
//   node scripts/session_door.mjs watch [--door PATH] [--interval S]                                   that line, each time it changes, until the door goes away
//   node scripts/session_door.mjs project pull|watch --project DIR [--every MS] [--door PATH]          the agent's edits into DIR
//
// status and watch show the hold as the gateway keeps it, not as the model
// tells it: what the turn asked for, since when, how many calls wait for the
// decision, and who approved or denied it. watch asks every S seconds
// (default 1) and exits 0 once the gateway is gone.
//
// --project DIR brings that checkout into the session's new work before its
// first turn, and, with --interactive, keeps writing the agent's edits into it
// while you are attached (log: the baseline's path with .log). `project watch`
// does the same in a terminal of its own, every --every ms (1000); `project
// pull` once. A file you changed since the last pull is never overwritten or
// deleted: it is reported as a conflict. Nothing under .git, nothing the
// sandbox's export refuses (editor and agent configs, .envrc, ...), and
// nothing under core.hooksPath or a hook manager's files, is written. What
// git ignores and names that commonly hold credentials are not sent, and are
// listed (gateway/project_client.js).
//
// show prints the session's state only to the account that started it; anyone
// else learns only that it started.
// --new-work starts new work even beside live work of yours in the ledger
// (AXIS_NEW_WORK, for this start). --resume resumes that work, if it is yours
// (AXIS_LEASE_ID, for this start). --interactive then puts this terminal on
// the harness's own interface, through the door: the broker checks the attach
// against the work's lease and records it, and Ctrl-] (or GAS_DETACH_KEY) detaches while the
// harness goes on (scripts/terminal_client.mjs); --quiet leaves the answer's
// JSON out of that terminal (platforms/halo/gas.sh). --door defaults to
// GATEWAY_SESSION_DOOR. Prints the gateway's answer as JSON, and on stderr
// each outside MCP server the session goes without because you have not
// signed in to it, with the command that signs you in (scripts/gas_signin.mjs).
// Exits 0 on success; 1 when the gateway refuses, or the session started
// without work (the reason on stderr); 2 when the door cannot be reached. With
// --interactive, as gas_terminal.mjs does once attached.

import { appendFileSync, statSync } from "node:fs";
import { resolve } from "node:path";

import { askSessionDoor, holdLine, openDoorTerminal } from "../gateway/session_door.js";
import { baselinePath, bringIn, pull, watch } from "../gateway/project_client.js";
import { readAnswer } from "../isolation_sandbox/client/terminal.js";
import { detachKeyOrExit, runTerminal, sizeNow } from "./terminal_client.mjs";

const [cmd, ...rest] = process.argv.slice(2);
const valueOf = (flag) => {
  const at = rest.indexOf(flag);
  return at >= 0 ? String(rest[at + 1] || "").trim() : null;
};
const door = (valueOf("--door") ?? process.env.GATEWAY_SESSION_DOOR ?? "").trim();
const newWork = rest.includes("--new-work");
const resume = valueOf("--resume");
const interactive = rest.includes("--interactive");
const interval = Number(valueOf("--interval") ?? 1);
const projectArg = valueOf("--project");
const every = valueOf("--every");
const projectCmd = cmd === "project" ? rest[0] : null;
const isDir = (p) => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};
const quiet = rest.includes("--quiet");
if (
  !["start", "show", "status", "watch", "project"].includes(cmd) ||
  !door ||
  ((newWork || resume !== null || interactive) && cmd !== "start") ||
  (quiet && !interactive) ||
  (newWork && resume !== null) ||
  resume === "" ||
  !(interval > 0) ||
  projectArg === "" ||
  (cmd !== "start" && cmd !== "project" && projectArg !== null) ||
  (cmd === "project" && (!["pull", "watch"].includes(projectCmd) || projectArg === null)) ||
  (every !== null && !(Number(every) >= 100))
) {
  console.error(
    "usage: node session_door.mjs start [--new-work | --resume LEASE] [--project DIR] [--interactive [--quiet]] [--door PATH] | show [--door PATH] | status [--door PATH] | watch [--door PATH] [--interval S]\n" +
      "       node session_door.mjs project pull|watch --project DIR [--every MS] [--door PATH]  (or set GATEWAY_SESSION_DOOR)",
  );
  process.exit(2);
}
const checkout = projectArg === null ? null : resolve(projectArg);
if (checkout && !isDir(checkout)) {
  console.error(`[session-door] --project ${projectArg}: not a directory`);
  process.exit(2);
}
const pulled = (r) =>
  [
    ...r.written.map((p) => `[session-door] project: ${p}`),
    ...r.removed.map((p) => `[session-door] project: ${p} (deleted)`),
    ...r.conflicts.map((c) => `[session-door] project: ${c.path} kept yours (${c.reason})`),
    ...(r.receipt && r.receipt !== "recorded" ? [`[session-door] project: the ledger did not take this pull's receipt: ${r.receipt}`] : []),
  ].join("\n");

if (cmd === "project") {
  if (projectCmd === "pull") {
    try {
      const r = await pull(door, checkout);
      if (r.written.length || r.removed.length || r.conflicts.length) console.error(pulled(r));
      console.log(JSON.stringify({ root: r.root, lease_id: r.lease_id, written: r.written.length, removed: r.removed.length, conflicts: r.conflicts }));
      process.exit(0);
    } catch (e) {
      console.error(`[session-door] project pull: ${e.message || e}`);
      process.exit(e.status || e.code === "no_baseline" ? 1 : 2);
    }
  }
  console.error(`[session-door] writing the agent's edits into ${checkout} every ${every ?? 1000} ms; Ctrl-C stops`);
  const stop = new AbortController();
  process.once("SIGINT", () => stop.abort());
  process.once("SIGTERM", () => stop.abort());
  let lastError = null;
  await watch(door, checkout, {
    everyMs: Number(every ?? 1000),
    signal: stop.signal,
    report: (r) => console.error(pulled(r)),
    fail: (e) => {
      const text = e.message || String(e);
      if (text !== lastError) console.error(`[session-door] project: ${text}`);
      lastError = text;
    },
  });
  process.exit(0);
}

const lineOf = (answer) =>
  answer.status !== 200
    ? `refused: ${answer.body?.error ?? `HTTP ${answer.status}`}`
    : answer.body?.started
      ? holdLine(answer.body.held)
      : "the session has not started";

if (cmd === "status") {
  try {
    const answer = await askSessionDoor(door, { timeoutMs: 10_000 });
    console.log(lineOf(answer));
    process.exit(answer.status === 200 ? 0 : 1);
  } catch (e) {
    console.error(`[session-door] ${door}: ${e.message || e}`);
    process.exit(2);
  }
}

if (cmd === "watch") {
  let last = null;
  let seen = false;
  for (;;) {
    let line;
    try {
      line = lineOf(await askSessionDoor(door, { timeoutMs: 10_000 }));
      seen = true;
    } catch (e) {
      if (seen) {
        console.log(`${new Date().toISOString().slice(11, 19)} the gateway is gone`);
        process.exit(0);
      }
      console.error(`[session-door] ${door}: ${e.message || e}`);
      process.exit(2);
    }
    if (line !== last) console.log(`${new Date().toISOString().slice(11, 19)} ${line}`);
    last = line;
    await new Promise((r) => setTimeout(r, interval * 1000));
  }
}

// What the person can do about a terminal the door refuses.
const TERMINAL_NEXT = {
  no_terminal:
    "this gateway starts no harness on a terminal (HARNESS_TTY), or not yet: an install without --harness-argv starts Claude Code on one",
  terminal_in_use: "another terminal is attached to it; its detach key there (Ctrl-], or GAS_DETACH_KEY's) detaches it",
  terminal_unavailable: "the sandbox helper has no terminal for it, as when the harness has exited (journalctl -u gas-gateway)",
  session_has_no_work: "start it with --new-work, or --resume LEASE",
};

const detach = interactive ? detachKeyOrExit("[session-door]") : null;
let answer;
try {
  answer = await askSessionDoor(door, { start: cmd === "start", newWork, resume });
} catch (e) {
  console.error(`[session-door] ${door}: ${e.message || e}`);
  process.exit(2);
}
if (!quiet || answer.status !== 200) console.log(JSON.stringify(answer.body ?? {}, null, 2));
for (const s of answer.body?.signin_required ?? []) {
  console.error(`[session-door] ${s.server}: not offered in this session, you have not signed in to it; sign in with: ${s.command}`);
}
if (answer.status !== 200) {
  console.error(`[session-door] refused: ${answer.body?.error ?? `HTTP ${answer.status}`}`);
  process.exit(1);
}
const unbound = answer.body?.unbound;
if (cmd === "start" && unbound) {
  const live = unbound.candidates?.length ? `; your live work: ${unbound.candidates.join(", ")}` : "";
  const next =
    unbound.code === "resume_unresolved"
      ? "; start new work with --new-work, or resume yours with --resume LEASE"
      : unbound.code === "principal_mismatch"
        ? `; ${resume ?? "that lease"} is another account's work`
        : "";
  console.error(`[session-door] the session started without work: ${unbound.code}${live}${next}`);
  process.exit(1);
}
if (cmd === "start" && checkout) {
  try {
    const r = await bringIn(door, checkout);
    if (r.resumed) {
      console.error(`[session-door] project: ${r.root} already has this checkout's work; its edits keep coming into ${checkout}`);
    } else {
      console.error(`[session-door] project: ${r.sent.files} files (${r.sent.bytes} bytes) from ${checkout} into ${r.root}`);
      for (const s of r.skipped) console.error(`[session-door] project: left out ${s}`);
    }
    if (!interactive) {
      console.error(`[session-door] project: to see the agent's edits in it: node ${process.argv[1]} project watch --project ${checkout} --door ${door}`);
    }
  } catch (e) {
    console.error(`[session-door] project: ${e.message || e}`);
    process.exit(1);
  }
}
if (interactive && checkout) {
  const log = `${baselinePath(checkout).replace(/\.json$/, "")}.log`;
  const note = (text) => appendFileSync(log, `${new Date().toISOString()} ${text}\n`);
  console.error(`[session-door] project: the agent's edits go into ${checkout} while you are attached (log ${log})`);
  watch(door, checkout, { report: (r) => note(pulled(r)), fail: (e) => note(`[session-door] project: ${e.message || e}`) });
}
if (interactive) {
  let attached;
  try {
    const { socket, head } = await openDoorTerminal(door, sizeNow());
    attached = await readAnswer(socket, { initial: head, who: "gateway" });
  } catch (e) {
    const next = TERMINAL_NEXT[e.code];
    console.error(`[session-door] no terminal: ${e.code ?? e.message ?? e}${next ? `; ${next}` : ""}`);
    process.exit(e.status ? 1 : 2);
  }
  runTerminal(attached, { label: "[session-door]", detach });
}
