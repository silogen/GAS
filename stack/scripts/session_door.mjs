#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start a gateway's session at its session door (gateway/session_door.js), as
// whoever runs this: the gateway reads this process's uid from the kernel and
// the session is that account's.
//
//   node scripts/session_door.mjs start [--new-work | --resume LEASE] [--ceiling ROW,...|none] [--project DIR] [--interactive [--quiet]] [--token-file PATH] [--door PATH]   start it, or get it again
//   node scripts/session_door.mjs show  [--door PATH]                                                  the session, and who the kernel says you are
//   node scripts/session_door.mjs work  [--top N] [--door PATH]                                        your work you can resume
//   node scripts/session_door.mjs status [--door PATH]                                                 whether the current turn is held for an approver, in one line
//   node scripts/session_door.mjs watch [--door PATH] [--interval S]                                   that line, each time it changes, until the door goes away
//   node scripts/session_door.mjs project pull|watch --project DIR [--every MS] [--door PATH]          the agent's edits into DIR
//   node scripts/session_door.mjs project review --into DIR [--door PATH]                             the work's head into DIR, a new or empty directory, to read before you pull
//   node scripts/session_door.mjs project status [--door PATH]                                        GAS_TURN_STAGING=on: the head's generation, each turn's staging, the files a pull kept yours of
//   node scripts/session_door.mjs project release|discard ID [--door PATH]                            that staging onto the head (a marked one waits for an approver), or set aside
//   node scripts/session_door.mjs project backup ID --into DIR [--door PATH]                          that backup's files into DIR, a new or empty directory
//   node scripts/session_door.mjs project show ID [--door PATH]                                       GAS_PROFILE=dev: that staging's held release, its changes and review digest
//   node scripts/session_door.mjs project show ID --file PATH | --all [--door PATH]                   GAS_PROFILE=dev: one file's, or every file's, whole diff in it
//   node scripts/session_door.mjs project approve|deny ID DIGEST [--door PATH]                        GAS_PROFILE=dev: decide that held release, by the digest show printed
//
// review is for a work whose files changed after the session read outside
// content: a pull into your checkout then waits for an approver (or the
// catalog's tainted_exits pull), while a review into a directory of its own
// needs only GAS's automatic checks by default (tainted_exits review). It
// writes plain files, outside any sandbox, and no baseline: read them before
// you run anything there (gateway/project_client.js review).
//
// A backup is what GAS kept of a local row's call it undid, or of a commit
// it refused (project status lists them). The files it removed are listed,
// not written; nothing outside DIR is written.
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
// else learns only that it started. work lists only your own work, the last
// active first, as a start would offer it. A start that finds live work of
// yours and was not told which lists it the same way; one whose work has
// ended (an approver's stop, a revoke, its expiry) says so.
// --new-work starts new work even beside live work of yours in the ledger
// (AXIS_NEW_WORK, for this start). --resume resumes that work, if it is yours
// (AXIS_LEASE_ID, for this start). --ceiling names the catalog rows the work
// may reach at all, `none` for none (shared/session_ceiling.js): the
// catalog's session block says whether you may choose, and from which rows;
// a resume must name the rows the work started with. --interactive then puts this terminal on
// the harness's own interface, through the door: the broker checks the attach
// against the work's lease and records it, and Ctrl-Space (or GAS_DETACH_KEY) detaches while the
// harness goes on (scripts/terminal_client.mjs). While attached, the turn's
// hold is said on the bottom row of the harness's screen each time its state
// changes, and in the window title while it waits for a decision; that row
// also says, once a turn, why the turn runs ReadOnly when no catalog row made
// it so; with --project, so is each file kept yours, as the log has it.
// When a held turn is yours to approve (its catalog row says approver: self
// and the approver's APPROVER_SELF_APPROVE lets you), the question is asked on
// this screen and y or n goes to the approver's requester socket
// (APPROVER_REQUESTER_SOCKET), as gas ask approve sends it; one that is an
// approver's is said on the bottom row with why (approver/terminal_ask.js).
// GAS_ASK_IN_TERMINAL=off asks nothing; nor does a desk with no requester socket. --quiet leaves the answer's
// JSON out of that terminal (platforms/halo/gas.sh). --door defaults to
// GATEWAY_SESSION_DOOR. Prints the gateway's answer as JSON, and on stderr
// each outside MCP server the session goes without because you have not
// signed in to it, with the command that signs you in (scripts/gas_signin.mjs).
// Exits 0 on success; 1 when the gateway refuses, or the session started
// without work (the reason on stderr); 2 when the door cannot be reached. With
// --interactive, as gas_terminal.mjs does once attached.
//
// start's answer carries the session's token, the bearer for /mcp and the
// ANTHROPIC_AUTH_TOKEN of model calls; no other token is one once the session
// has started. It is not printed: it goes to --token-file (default
// GAS_SESSION_TOKEN_FILE, else $XDG_RUNTIME_DIR/gas-session-token when that
// directory exists, else ~/.gas-session-token), 0600, and the path goes to stderr.

import { appendFileSync, closeSync, constants as fsConstants, existsSync, fchmodSync, openSync, readdirSync, statSync, writeSync } from "node:fs";
import net from "node:net";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

import { readLines, requestOnce, send } from "../approver/protocol.js";
import { TerminalAsk } from "../approver/terminal_ask.js";
import {
  askSessionDoor,
  doorNotices,
  holdLine,
  holdTitle,
  keptLine,
  openDoorTerminal,
  projectStaging,
  projectStagingAction,
  writeBackup,
} from "../gateway/session_door.js";
import { baselinePath, bringIn, pull, review, watch } from "../gateway/project_client.js";
import { parseCeiling } from "../shared/session_ceiling.js";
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
const ceilingArg = valueOf("--ceiling");
let ceiling = null;
try {
  ceiling = parseCeiling(ceilingArg);
} catch (e) {
  console.error(`[session-door] --ceiling ${ceilingArg}: ${e.message}`);
  process.exit(2);
}
const interactive = rest.includes("--interactive");
const interval = Number(valueOf("--interval") ?? 1);
const projectArg = valueOf("--project");
const tokenFileArg = valueOf("--token-file");
const every = valueOf("--every");
const projectCmd = cmd === "project" ? rest[0] : null;
const stagingCmd = ["status", "release", "discard", "backup", "show", "approve", "deny"].includes(projectCmd);
const stagingId = ["release", "discard", "backup", "show", "approve", "deny"].includes(projectCmd) ? String(rest[1] ?? "") : null;
const decisionDigest = ["approve", "deny"].includes(projectCmd) ? String(rest[2] ?? "") : null;
const fileArg = valueOf("--file");
const showAll = rest.includes("--all");
const intoArg = valueOf("--into");
const isDir = (p) => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};
const quiet = rest.includes("--quiet");
const top = valueOf("--top");
const topN = top === null ? Infinity : Number(top);
if (
  !["start", "show", "work", "status", "watch", "project"].includes(cmd) ||
  !door ||
  ((newWork || resume !== null || interactive || ceilingArg !== null) && cmd !== "start") ||
  ceilingArg === "" ||
  (quiet && !interactive) ||
  (newWork && resume !== null) ||
  resume === "" ||
  !(interval > 0) ||
  projectArg === "" ||
  tokenFileArg === "" ||
  (cmd !== "start" && tokenFileArg !== null) ||
  (cmd !== "start" && cmd !== "project" && projectArg !== null) ||
  (cmd === "project" && !stagingCmd && projectCmd !== "review" && (!["pull", "watch"].includes(projectCmd) || projectArg === null)) ||  (stagingCmd && projectArg !== null) ||
  (projectCmd === "review" && projectArg !== null) ||
  (stagingId !== null && !/^[0-9a-z][0-9a-z-]{0,63}$/.test(stagingId)) ||
  (decisionDigest !== null && !/^sha256:[0-9a-f]{64}$/.test(decisionDigest)) ||
  (["backup", "review"].includes(projectCmd) !== (intoArg !== null && intoArg !== "")) ||
  ((fileArg !== null || showAll) && projectCmd !== "show") ||
  fileArg === "" ||
  (fileArg !== null && showAll) ||
  (every !== null && !(Number(every) >= 100)) ||
  (top !== null && (cmd !== "work" || !Number.isInteger(topN) || topN < 1))
) {
  console.error(
    "usage: node session_door.mjs start [--new-work | --resume LEASE] [--ceiling ROW,...|none] [--project DIR] [--interactive [--quiet]] [--token-file PATH] [--door PATH] | show [--door PATH] | work [--top N] [--door PATH] | status [--door PATH] | watch [--door PATH] [--interval S]\n" +
      "       node session_door.mjs project pull|watch --project DIR [--every MS] [--door PATH] | project review --into DIR [--door PATH] | project status [--door PATH] | project release|discard ID [--door PATH]\n" +
      "       node session_door.mjs project backup ID --into DIR [--door PATH] | project show ID [--file PATH | --all] [--door PATH] | project approve|deny ID DIGEST [--door PATH]  (or set GATEWAY_SESSION_DOOR)",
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

if (projectCmd === "backup") {
  const into = resolve(intoArg);
  try {
    if (readdirSync(into).length) {
      console.error(`[session-door] project backup: --into ${intoArg}: not empty`);
      process.exit(2);
    }
  } catch (e) {
    if (e.code === "ENOTDIR") {
      console.error(`[session-door] project backup: --into ${intoArg}: not a directory`);
      process.exit(2);
    }
    if (e.code !== "ENOENT") throw e;
  }
  let r;
  try {
    r = await projectStagingAction(door, "export", stagingId);
  } catch (e) {
    console.error(`[session-door] project backup: ${e.message || e}`);
    process.exit(e.status ? 1 : 2);
  }
  try {
    const written = writeBackup(into, r.files);
    const removed = r.files.filter((f) => f.deleted).map((f) => f.path);
    for (const p of removed) console.error(`[session-door] project backup: ${p} (removed in the backup, not written)`);
    console.log(JSON.stringify({ id: r.id, kind: r.kind, into, written: written.length, removed }));
    process.exit(0);
  } catch (e) {
    console.error(`[session-door] project backup: ${e.message || e}`);
    process.exit(1);
  }
}

// The diff can exceed the pipe buffer. Finish writing each verified page
// before printing the approval instruction or exiting.
const writeLine = (stream, text) => new Promise((resolve, reject) =>
  stream.write(text.endsWith("\n") ? text : `${text}\n`, (err) => err ? reject(err) : resolve()));
const changedReview = () => Object.assign(new Error("the pending review changed: show it again"), { status: 409 });

async function wholeDiff(review, path) {
  const page = await projectStagingAction(door, "show", stagingId, review.digest, { file: path });
  if (page.outcome !== "held" || page.staging_id !== stagingId || page.approval_id !== review.approval_id ||
      page.digest !== review.digest || page.file?.path !== path || typeof page.file.body !== "string") throw changedReview();
  const { body, ...file } = page.file;
  await writeLine(process.stderr, body);
  return { ...page, file };
}

if (stagingCmd) {
  try {
    const r = projectCmd === "status" ? await projectStaging(door) : await projectStagingAction(door, projectCmd, stagingId, decisionDigest);
    if (projectCmd === "show" && (fileArg !== null || showAll)) {
      if (r.outcome !== "held" || r.staging_id !== stagingId || !r.approval_id || !/^sha256:[0-9a-f]{64}$/.test(r.digest) ||
          !Array.isArray(r.files) || !r.files.length || !r.files.every((f) => typeof f === "string" && f)) throw changedReview();
      if (fileArg !== null) {
        await writeLine(process.stdout, JSON.stringify(await wholeDiff(r, fileArg)));
        process.exit(0);
      }
      for (const path of r.files) await wholeDiff(r, path);
      await writeLine(process.stderr, `[session-door] project: release ${r.approval_id}: approve these changes with: project approve ${stagingId} ${r.digest}`);
      const { diff: _diff, text: _text, ...printed } = r;
      await writeLine(process.stdout, JSON.stringify(printed));
      process.exit(0);
    }
    if (projectCmd === "show") {
      for (const f of r.files ?? []) console.error(`[session-door] project: ${f}`);
      if (r.diff) process.stderr.write(`${r.diff}${r.diff.endsWith("\n") ? "" : "\n"}${r.clipped ? "[session-door] project: the diff is clipped\n" : ""}`);
    }
    if (r.text) console.error(`[session-door] project: ${r.text}`);
    for (const d of r.diverged ?? []) console.error(`[session-door] project: ${d.path} diverged: a pull kept yours (${d.reason})`);
    const { diff: _diff, ...printed } = r;
    console.log(JSON.stringify(projectCmd === "show" ? printed : r));
    process.exit(["release", "approve"].includes(projectCmd) && !["released", "nothing_to_release"].includes(r.outcome) ? 1 : 0);
  } catch (e) {
    console.error(`[session-door] project ${projectCmd}: ${e.message || e}`);
    process.exit(e.status ? 1 : 2);
  }
}

if (cmd === "project") {
  if (projectCmd === "review") {
    try {
      const r = await review(door, intoArg);
      console.error(`[session-door] project review: ${r.written.length} file(s) of the work's head${r.generation === null ? "" : ` (generation ${r.generation})`} in ${r.into}; read them before you run anything there`);
      console.log(JSON.stringify({ root: r.root, generation: r.generation, into: r.into, written: r.written.length }));
      process.exit(0);
    } catch (e) {
      console.error(`[session-door] project review: ${e.message || e}`);
      process.exit(e.status || e.code === "not_empty" ? 1 : 2);
    }
  }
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

const ENDED = "the work's lease is no longer active (stopped, revoked, expired or completed)";
// What the person can do about a terminal the door refuses.
const TERMINAL_NEXT = {
  no_terminal:
    "this gateway starts no harness on a terminal (HARNESS_TTY), or not yet: an install without --harness-argv starts Claude Code on one",
  terminal_in_use: "another terminal is attached to it; its detach key there (Ctrl-Space, or GAS_DETACH_KEY's) detaches it",
  terminal_unavailable:
    "the sandbox helper has no terminal for it, as when the harness has exited while detached; " +
    "an installed gateway ends its session only when the harness exits while attached (journalctl -u gas-gateway)",
  session_has_no_work: "start it with --new-work, or --resume LEASE",
  lease_not_active: ENDED,
  parent_not_active: ENDED,
};
// Why a start that presented a lease bound none.
const RESUME_REFUSED = {
  not_active: "that work is no longer active: it was stopped or revoked",
  lease_expired: "that work has expired",
  lease_completed: "that work is completed",
  lease_completing: "that work is completing",
  not_found: "this gateway's ledger has no such work",
};
// Why a start was refused for the rows it asked for.
const ROWS_REFUSED = {
  ceiling_outside: "it asked for rows this desk's catalog does not allow a work",
  ceiling_not_chosen: "this desk's catalog does not let the person starting a work choose those rows",
  ceiling_invalid: "the broker's GAS_SESSION_CEILING or the catalog's session block does not read; an operator fixes it",
  ceiling_no_catalog: "the broker has no catalog to take rows from",
  ceiling_mismatch: "that work started with other rows, and keeps them: resume it without --ceiling",
};

const two = (n) => String(n).padStart(2, "0");
const at = (t) => {
  const d = new Date(t * 1000);
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
};
const span = (s) => (s < 90 ? `${Math.max(Math.round(s), 0)} s` : s < 5400 ? `${Math.round(s / 60)} min` : s < 129_600 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86_400)} days`);
const now = () => Date.now() / 1000;

/** One line per piece of work, the last active first: the first `most`, then how many more. */
function workLines(work, most = Infinity) {
  const lines = work.slice(0, most).map((w) => {
    const parts = [w.lease_id];
    if (Number.isFinite(w.last_active)) parts.push(`last active ${span(now() - w.last_active)} ago`);
    if (Number.isFinite(w.started_at)) parts.push(`started ${at(w.started_at)}`);
    if (Number.isFinite(w.expires_at)) parts.push(`expires in ${span(w.expires_at - now())}`);
    if (w.this_session) parts.push("(this session)");
    return `  ${parts.join("  ")}`;
  });
  if (work.length > most) lines.push(`  and ${work.length - most} more, older (gas work lists them all)`);
  return lines;
}
// How much of your work a start lists, and gas status.
const START_TOP = 5;
// How often an attached terminal asks the door for the turn's hold, as watch does.
const HOLD_EVERY_MS = 1_000;
// How long a question in the terminal waits for y or n; the turn stays held after.
const ASK_WAIT_MS = 120_000;
const WATCH_AGAIN_MS = 5_000;

/** Your work, as the door lists it; null when it does not. */
async function listWork() {
  try {
    const r = await askSessionDoor(door, { work: true, timeoutMs: 15_000 });
    return r.status === 200 && Array.isArray(r.body?.work) ? r.body.work : null;
  } catch {
    return null;
  }
}

function endedLine(ended) {
  const s = ended.stopped;
  const how = s
    ? `stopped${s.by ? ` by ${s.by}` : ""}${Number.isFinite(s.at) ? ` at ${at(s.at)}` : ""}${s.reason ? ` (${s.reason})` : ""}`
    : { REVOKED: "revoked", DRAINING: "revoked", EXPIRED: "expired", COMPLETED: "completed", COMPLETING: "completing" }[ended.state] ?? ended.state;
  return `[session-door] your work ${ended.lease_id} has ended: ${how}; this session takes no other work, a new session needs the gateway restarted`;
}

if (cmd === "work") {
  let answer;
  try {
    answer = await askSessionDoor(door, { work: true });
  } catch (e) {
    console.error(`[session-door] ${door}: ${e.message || e}`);
    process.exit(2);
  }
  if (answer.status !== 200 || !Array.isArray(answer.body?.work)) {
    console.error(`[session-door] refused: ${answer.body?.error ?? `HTTP ${answer.status}`}`);
    process.exit(1);
  }
  const { work, you } = answer.body;
  if (!work.length) {
    console.log(`${you?.user ?? "you"}: no work to resume; a start begins new work`);
  } else {
    console.log(`${you?.user ?? "you"}: work you can resume, the last active first:`);
    for (const line of workLines(work, topN)) console.log(line);
    console.log("resume one with --resume LEASE, or start new work with --new-work");
  }
  process.exit(0);
}

const detach = interactive ? detachKeyOrExit("[session-door]") : null;
// A gateway whose harness exited is replaced by a new one (GAS_SESSION_ENDS_WITH_HARNESS);
// the old door may still be answering while the gateway shuts down.
const RESTART_WAIT_MS = 30_000;
const starting = cmd === "start";
let answer;
const waitUntil = Date.now() + RESTART_WAIT_MS;
let waiting = false;
for (;;) {
  let checking = starting;
  try {
    if (checking) {
      // Only a read-only check can be retried if the old listener resets the
      // socket. After a POST reset, work might already have been created.
      answer = await askSessionDoor(door, { checkStart: true, timeoutMs: Math.max(1, waitUntil - Date.now()) });
      checking = false;
    }
    // Older gateways do not have the readiness check.
    if (!starting || answer.status === 200 || answer.status === 405) {
      answer = await askSessionDoor(door, { start: starting, newWork, resume, ceiling });
    }
    if (!starting || answer.status !== 503 || answer.body?.error !== "session_ending" || Date.now() >= waitUntil) break;
  } catch (e) {
    const retryable = ["ENOENT", "ECONNREFUSED"].includes(e.code) || (checking && ["ECONNRESET", "EPIPE"].includes(e.code));
    if (!starting || !retryable || Date.now() >= waitUntil) {
      console.error(`[session-door] ${door}: ${e.message || e}`);
      process.exit(2);
    }
  }
  if (!waiting) console.error("[session-door] waiting for the gateway to be ready for a new session");
  waiting = true;
  await new Promise((r) => setTimeout(r, 500));
}
const { token, ...shown } = answer.body ?? {};
if (!quiet || answer.status !== 200) console.log(JSON.stringify(shown, null, 2));
if (typeof token === "string" && token) {
  // $XDG_RUNTIME_DIR can be set and not exist (su, sudo -u, WSL, ssh without
  // pam_systemd): the home file then.
  const runtimeDir = String(process.env.XDG_RUNTIME_DIR || "").trim();
  const file = resolve(
    tokenFileArg ??
      (String(process.env.GAS_SESSION_TOKEN_FILE || "").trim() ||
        (runtimeDir && isDir(runtimeDir) ? join(runtimeDir, "gas-session-token") : join(homedir(), ".gas-session-token"))),
  );
  try {
    const fd = openSync(file, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | (fsConstants.O_NOFOLLOW ?? 0), 0o600);
    try {
      fchmodSync(fd, 0o600);
      writeSync(fd, `${token}\n`);
    } finally {
      closeSync(fd);
    }
    console.error(`[session-door] this session's token is in ${file}: send it as the /mcp bearer and as ANTHROPIC_AUTH_TOKEN`);
  } catch (e) {
    console.error(`[session-door] cannot write the session's token to ${file}: ${e.message || e}`);
    process.exit(1);
  }
}
for (const s of answer.body?.signin_required ?? []) {
  console.error(`[session-door] ${s.server}: not offered in this session, you have not signed in to it; sign in with: ${s.command}`);
}
if (answer.status !== 200) {
  const hint = {
    user_mismatch: "this account is not a desk user of this gateway. An operator adds one with install_service_accounts.sh --add-desk-user, and the account logs in again",
    session_belongs_to_another_user: "this gateway already has a session for another desk user. One gateway is one session",
    session_has_rows: `this session's work ${answer.body?.lease_id ?? ""} started with ${answer.body?.ceiling?.length ? `the rows ${answer.body.ceiling.join(", ")}` : answer.body?.ceiling ? "no rows" : "no named rows"}, and a work keeps the rows it started with. Leave --ceiling out to carry it on, or end the session and start new work with other rows`,
    desk_users_missing: "the gateway's desk-user list is missing or empty",
    desk_users_unreadable: "the gateway cannot read its desk-user list",
    session_start_failed: /environment variable "[^"]+" is not allowed/.test(String(answer.body?.detail ?? ""))
      ? "the session microVM's rootfs is older than the harness's settings. An operator rebuilds it with install_microvm.sh and installs it with install_service_accounts.sh --upgrade --microvm DIR"
      : "the gateway could not start the session (detail above) and restarts (journalctl -u gas-gateway)",
  }[answer.body?.error];
  console.error(`[session-door] refused: ${answer.body?.error ?? `HTTP ${answer.status}`}${hint ? `; ${hint}` : ""}`);
  process.exit(1);
}
const unbound = answer.body?.unbound;
if (cmd === "start" && unbound) {
  const work = await listWork();
  const live = work?.length ? "" : unbound.candidates?.length ? `; your live work: ${unbound.candidates.join(", ")}` : "";
  const next =
    unbound.code === "resume_unresolved"
      ? "; start new work with --new-work, or resume yours with --resume LEASE"
      : unbound.code === "principal_mismatch"
        ? `; ${resume ?? "that lease"} is another account's work`
        : RESUME_REFUSED[unbound.code]
          ? `; ${RESUME_REFUSED[unbound.code]}`
          : ROWS_REFUSED[unbound.code]
            ? `; ${ROWS_REFUSED[unbound.code]}. Its calls are blocked until a start with other rows, or with none named`
            : "";
  console.error(`[session-door] the session started without work: ${unbound.code}${live}${next}`);
  if (work?.length) {
    console.error("[session-door] your work you can resume, the last active first:");
    for (const line of workLines(work, START_TOP)) console.error(line);
  }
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
// The harness's screen, once attached; what was to be said before then waits for it.
let screen = null;
let unsaid = null;
const toScreen = (text) => (screen ? screen.notify(text) : (unsaid = text));
if (interactive && checkout) {
  const log = `${baselinePath(checkout).replace(/\.json$/, "")}.log`;
  const note = (text) => appendFileSync(log, `${new Date().toISOString()} ${text}\n`);
  console.error(`[session-door] project: the agent's edits go into ${checkout} while you are attached (log ${log})`);
  watch(door, checkout, {
    report: (r) => {
      note(pulled(r));
      if (r.conflicts.length) toScreen(keptLine(r.conflicts, log));
    },
    fail: (e) => note(`[session-door] project: ${e.message || e}`),
  });
}

/** The current turn's hold, as the door keeps it, on the screen: each new decision once, and in the title while it waits;
 *  and why a turn runs ReadOnly when no catalog row made it so, once a turn. */
async function followHold() {
  let seen = null;
  let title = null;
  for (let first = true; ; first = false) {
    try {
      const answer = await askSessionDoor(door, { timeoutMs: 5_000 });
      if (answer.status === 200) {
        const said = doorNotices(answer.body, seen, { first });
        for (const notice of said.notices) screen.notify(notice);
        seen = said.seen;
        const now = holdTitle(answer.body?.held ?? null);
        if (now !== title) screen.titleNote(now);
        title = now;
      }
    } catch {
      // The door answers again, or the terminal closes and this process with it.
    }
    await new Promise((r) => setTimeout(r, HOLD_EVERY_MS).unref());
  }
}

/** A held turn of this session that is yours to approve, asked on this screen; one that is an approver's, said. */
function askInTerminal(session) {
  if (String(process.env.GAS_ASK_IN_TERMINAL ?? "").trim().toLowerCase() === "off") return;
  const path = String(process.env.APPROVER_REQUESTER_SOCKET || "/run/gas-approver/requester.sock").trim();
  if (typeof session !== "string" || !session || !existsSync(path)) return;
  const ask = new TerminalAsk({
    session,
    decide: (msg) => requestOnce(path, msg),
    notify: (text, opts) => screen.notify(text, opts),
    unnotify: (id) => screen.unnotify(id),
    open: (hooks) => screen.openPrompt(hooks) ?? { write() {}, close() {} },
    cols: () => sizeNow().cols,
    timeoutMs: ASK_WAIT_MS,
  });
  const watchApprover = () => {
    const socket = net.createConnection(path);
    socket.on("connect", () => send(socket, { op: "watch" }));
    readLines(socket, (m) => ask.message(m));
    socket.on("error", () => socket.destroy());
    socket.on("close", () => setTimeout(watchApprover, WATCH_AGAIN_MS).unref());
  };
  watchApprover();
}
const ended = answer.body?.work_ended;
if (cmd === "start" && ended) {
  console.error(endedLine(ended));
  // The terminal is still asked for: the broker refuses it, and the door records that.
  if (!interactive) process.exit(1);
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
  const root = answer.body?.campaign_id;
  const exitNote = answer.body?.ends_with_harness
    ? `the session has ended with it; gas claude --new-work starts new work${root ? `, gas claude --resume ${root} goes back to this one` : ""}`
    : null;
  screen = runTerminal(attached, { label: "[session-door]", detach, exitNote });
  if (unsaid) screen.notify(unsaid);
  followHold();
  askInTerminal(answer.body?.session);
}
