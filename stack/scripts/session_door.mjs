#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start a gateway's session at its session door (gateway/session_door.js), as
// whoever runs this: the gateway reads this process's uid from the kernel and
// the session is that account's.
//
//   node scripts/session_door.mjs start [--new-work | --resume LEASE] [--interactive] [--door PATH]   start it, or get it again
//   node scripts/session_door.mjs show  [--door PATH]                                                  the session, and who the kernel says you are
//   node scripts/session_door.mjs status [--door PATH]                                                 whether the current turn is held for an approver, in one line
//   node scripts/session_door.mjs watch [--door PATH] [--interval S]                                   that line, each time it changes, until the door goes away
//
// status and watch show the hold as the gateway keeps it, not as the model
// tells it: what the turn asked for, since when, how many calls wait for the
// decision, and who approved or denied it. watch asks every S seconds
// (default 1) and exits 0 once the gateway is gone.
//
// show prints the session's state only to the account that started it; anyone
// else learns only that it started.
// --new-work starts new work even beside live work of yours in the ledger
// (AXIS_NEW_WORK, for this start). --resume resumes that work, if it is yours
// (AXIS_LEASE_ID, for this start). --interactive then puts this terminal on
// the harness's own interface, through the door: the broker checks the attach
// against the work's lease and records it, and Ctrl-] detaches while the
// harness goes on (scripts/terminal_client.mjs). --door defaults to
// GATEWAY_SESSION_DOOR. Prints the gateway's answer as JSON, and on stderr
// each outside MCP server the session goes without because you have not
// signed in to it, with the command that signs you in (scripts/gas_signin.mjs).
// Exits 0 on success; 1 when the gateway refuses, or the session started
// without work (the reason on stderr); 2 when the door cannot be reached. With
// --interactive, as gas_terminal.mjs does once attached.

import { askSessionDoor, holdLine, openDoorTerminal } from "../gateway/session_door.js";
import { readAnswer } from "../isolation_sandbox/client/terminal.js";
import { runTerminal, sizeNow } from "./terminal_client.mjs";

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
if (
  !["start", "show", "status", "watch"].includes(cmd) ||
  !door ||
  ((newWork || resume !== null || interactive) && cmd !== "start") ||
  (newWork && resume !== null) ||
  resume === "" ||
  !(interval > 0)
) {
  console.error(
    "usage: node session_door.mjs start [--new-work | --resume LEASE] [--interactive] [--door PATH] | show [--door PATH] | status [--door PATH] | watch [--door PATH] [--interval S]  (or set GATEWAY_SESSION_DOOR)",
  );
  process.exit(2);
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

let answer;
try {
  answer = await askSessionDoor(door, { start: cmd === "start", newWork, resume });
} catch (e) {
  console.error(`[session-door] ${door}: ${e.message || e}`);
  process.exit(2);
}
console.log(JSON.stringify(answer.body ?? {}, null, 2));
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
if (interactive) {
  let attached;
  try {
    const { socket, head } = await openDoorTerminal(door, sizeNow());
    attached = await readAnswer(socket, { initial: head, who: "gateway" });
  } catch (e) {
    console.error(`[session-door] no terminal: ${e.code ?? e.message ?? e}`);
    process.exit(e.status ? 1 : 2);
  }
  runTerminal(attached, { label: "[session-door]" });
}
