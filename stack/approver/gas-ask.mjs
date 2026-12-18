#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas-ask: the developer's side of the approver. Answer the agent's questions
// and decide the plans of your own session, on the approver's requester socket.
//
//   gas-ask list
//   gas-ask show <approval_id>                 the whole plan or release, with its digest, or question
//   gas-ask files <approval_id>                a held release's changed files
//   gas-ask show <approval_id> <file> [page]   one changed file's diff, page by page
//   gas-ask answer <approval_id> <answer>
//   gas-ask approve <approval_id> <plan digest>  a plan the admin's limit lets you approve
//   gas-ask approve <approval_id> <digest>     a held release of your session, by its changes' digest
//   gas-ask approve <approval_id>              a held turn whose catalog row says approver: self
//   gas-ask deny <approval_id> [reason]
//   gas-ask watch [--notify]                   stay open: each new plan, question or held
//                                              turn as it arrives, with a bell (and
//                                              notify-send with --notify), and each as it is settled
//
// On a Halo install, `gas ask ...` runs this (platforms/halo/gas.sh), and
// `gas claude` asks the same question in its own terminal when a held turn of
// your session is yours to approve (scripts/session_door.mjs, approver/terminal_ask.js).
// APPROVER_REQUESTER_SOCKET (default /run/gas-approver/requester.sock). The
// approver takes who you are from the kernel and shows only your session's
// plans, questions and held releases, and its held turns whose row says
// approver: self. A held release is yours to approve, by its digest. A
// plan wider than APPROVER_SELF_APPROVE or than your request, one on a turn
// held by anything but its own row, on a row that says approver: approvers,
// on a held push or mail, or on a tainted session waits for an approver
// (gas-approve). With APPROVER_SELF_APPROVE=catalog the row alone decides:
// what a row that says approver: self holds is yours, up to that row's own
// envelope, and a row with no approver is an approver's. watch also says
// when a held turn of your session is an approver's, and why.

import net from "node:net";
import { spawn } from "node:child_process";

import { printFiles, printPage, printReleaseChanges } from "./changes_view.js";
import { readLines, requestOnce, send } from "./protocol.js";
import { shown } from "./show.js";

const socketPath = process.env.APPROVER_REQUESTER_SOCKET || "/run/gas-approver/requester.sock";
// What the developer types to run this, in the hints it prints: `gas ask` when gas.sh runs it.
const ASK = /^[\w ./-]{1,200}$/.test(process.env.GAS_ASK_COMMAND ?? "") ? process.env.GAS_ASK_COMMAND : "gas-ask";
const [cmd, arg, ...rest] = process.argv.slice(2);

function usage() {
  console.error(`usage: ${ASK} list | show <id> [<file> [page]] | files <id> | answer <id> <answer> | approve <id> [<digest>] | deny <id> [reason] | watch [--notify]`);
  process.exit(64);
}

const indent = (text, n) =>
  String(text ?? "")
    .split("\n")
    .slice(0, n)
    .map((l) => `    | ${shown(l)}`)
    .join("\n");

function age(sec) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - sec));
  return s < 120 ? `${s}s` : `${Math.round(s / 60)}m`;
}

function print(p, { whole = false } = {}) {
  const n = whole ? Infinity : 12;
  if (p.kind === "question") {
    console.log(`${p.approval_id}  turn=${p.turn} question${p.header ? ` [${shown(p.header)}]` : ""} waiting ${age(p.requested_at)}`);
    console.log(indent(p.question, n));
    if (p.options?.length) console.log(`    options: ${p.options.map(shown).join(" | ")}`);
    console.log(`    answer with: ${ASK} answer ${p.approval_id} "<answer>"`);
    return;
  }
  if (p.kind === "turn") {
    console.log(`${p.approval_id}  turn=${p.turn} held for ${shown(p.category ?? "?")}, needs ${shown(p.envelope)} waiting ${age(p.requested_at)}`);
    if (p.self_approvable !== true) console.log(`    waits for an approver (${p.self_approvable}); you may deny it: ${ASK} deny ${p.approval_id}`);
    else console.log(`    its row says approver: self; approve it with: ${ASK} approve ${p.approval_id}`);
    return;
  }
  if (p.kind === "release") {
    const r = p.release;
    console.log(`${p.approval_id}  turn=${p.turn} release of staging ${r.staging_id} by ${r.by === "developer" ? "you" : "the agent"} waiting ${age(p.requested_at)}`);
    console.log(
      `    ${r.held ? "an approver put this work's releases on hold" : r.marked ? "the staging was changed while your session had read outside content" : "your session has read outside content"}`,
    );
    if (p.self_approvable !== true) {
      console.log(`    waits for an approver (${p.self_approvable}); you may deny it: ${ASK} deny ${p.approval_id}`);
      return;
    }
    printReleaseChanges(p.changes, p.approval_id, { whole, cmd: ASK });
    return;
  }
  if (p.kind === "pull_request") {
    const pr = p.pull_request;
    console.log(`${p.approval_id}  turn=${p.turn} pull request on ${shown(pr.repo)}, into ${shown(pr.base)} from ${shown(pr.head)} waiting ${age(p.requested_at)}`);
    console.log(`    commit: ${shown(pr.head_sha ?? "?")}`);
    console.log(`    title: ${shown(pr.title)}`);
    console.log(pr.body ? indent(pr.body, n) : "    (no body)");
    if (p.self_approvable !== true) console.log(`    waits for an approver (${p.self_approvable}); you may deny it: ${ASK} deny ${p.approval_id}`);
    else if (whole) console.log(`    approve this pull request with: ${ASK} approve ${p.approval_id} ${pr.digest}`);
    else console.log(`    read it whole, with the digest approving it takes: ${ASK} show ${p.approval_id}`);
    return;
  }
  console.log(`${p.approval_id}  turn=${p.turn} plan needs ${p.needs} waiting ${age(p.requested_at)}`);
  console.log(indent(p.plan, n));
  if (p.self_approvable !== true) console.log(`    waits for an approver (${p.self_approvable}); you may deny it: ${ASK} deny ${p.approval_id}`);
  else if (whole) console.log(`    approve this plan with: ${ASK} approve ${p.approval_id} ${p.plan_digest}`);
  else console.log(`    read it whole, with the digest approving it takes: ${ASK} show ${p.approval_id}`);
}

function watch({ notify }) {
  const socket = net.createConnection(socketPath);
  const alert = (p) => {
    process.stdout.write("\x07");
    if (!notify) return;
    const start = shown(Array.from(String(p.question ?? "")).slice(0, 120).join(""));
    const what =
      p.kind === "question"
        ? `question: ${start}`
        : p.kind === "turn"
          ? `turn held for ${shown(p.category ?? "?")}`
          : p.kind === "pull_request"
            ? `pull request into ${shown(p.pull_request?.base ?? "?")}`
            : p.kind === "release"
              ? `release of staging ${shown(p.release?.staging_id ?? "?")}`
              : `plan needing ${shown(p.needs)}`;
    spawn("notify-send", ["GAS: your agent is waiting", what], { stdio: "ignore" }).on("error", () => {});
  };
  socket.on("error", (e) => {
    console.error(`gas-ask: ${socketPath}: ${e.message}`);
    process.exit(1);
  });
  socket.on("connect", () => send(socket, { op: "watch" }));
  socket.on("close", () => {
    console.error("gas-ask: the approver closed the connection");
    process.exit(1);
  });
  const listed = [];
  readLines(socket, (m) => {
    if (m.type === "error") {
      console.error(`gas-ask: ${m.error}`);
      process.exit(1);
    }
    if (m.type === "list_item") {
      listed.push(m.approval);
    } else if (m.type === "list_end") {
      console.log(listed.length ? `${listed.length} waiting for you:` : "nothing waiting for you; watching");
      for (const p of listed) print(p);
      if (listed.length) alert(listed[0]);
    } else if (m.type === "pending") {
      print(m.approval);
      alert(m.approval);
    } else if (m.type === "held_for_approver") {
      const a = m.approval;
      console.log(`${a.approval_id}  turn=${a.turn} held for ${shown(a.category ?? "?")}, needs ${shown(a.envelope)}: an approver decides it (${shown(a.self_approvable)})`);
    } else if (m.type === "settled") {
      const by = m.approver ? ` by ${m.approver}${m.approver_role === "requester" ? " (you)" : ""}` : "";
      console.log(`${m.approval_id}  ${m.kind} ${m.decision}${by}`);
    }
  });
}

let msg;
if (cmd === "watch" && (arg === undefined || arg === "--notify")) watch({ notify: arg === "--notify" });
else if (cmd === "list") msg = { op: "list" };
else if (cmd === "files" && arg && rest.length === 0) msg = { op: "files", approval_id: arg };
else if (cmd === "show" && arg && rest.length) {
  const page = rest.length > 1 ? Number(rest[1]) : 1;
  if (!Number.isSafeInteger(page) || page < 1 || rest.length > 2) usage();
  msg = { op: "page", approval_id: arg, path: rest[0], page };
} else if (cmd === "show" && arg) msg = { op: "show", approval_id: arg };
else if (cmd === "answer" && arg && rest.join(" ").trim()) msg = { op: "answer", approval_id: arg, answer: rest.join(" ").trim() };
else if (cmd === "approve" && arg && /^sha256:[0-9a-f]{64}$/.test(rest[0] ?? "")) msg = { op: "approve", approval_id: arg, plan_digest: rest[0] };
else if (cmd === "approve" && arg && rest.length === 0) msg = { op: "approve", approval_id: arg };
else if (cmd === "deny" && arg) msg = { op: "deny", approval_id: arg, reason: rest.join(" ") || null };
else usage();

if (msg) {
  try {
    const reply = await requestOnce(socketPath, msg);
    if (reply.type === "error") {
      console.error(`gas-ask: ${reply.error}`);
      process.exit(1);
    }
    if (reply.type === "approval") print(reply.approval, { whole: true });
    else if (reply.type === "page") printPage(arg, reply, ASK);
    else if (cmd === "files" && reply.type === "list") printFiles(arg, reply.pending, ASK);
    else if (reply.type === "list") {
      if (reply.pending.length === 0) console.log("nothing waiting for you");
      for (const p of reply.pending) print(p);
    } else console.log(`${{ answer: "answered", approve: "approved", deny: "denied" }[cmd]} ${arg} as ${reply.approver}`);
  } catch (e) {
    console.error(`gas-ask: ${socketPath}: ${e.message}`);
    process.exit(1);
  }
}
