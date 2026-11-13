#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas-ask: the developer's side of the approver. Answer the agent's questions
// and decide the plans of your own session, on the approver's requester socket.
//
//   gas-ask list
//   gas-ask show <approval_id>                 the whole plan, with its digest, or question
//   gas-ask answer <approval_id> <answer>
//   gas-ask approve <approval_id> <plan digest>  a plan the admin's limit lets you approve
//   gas-ask deny <approval_id> [reason]
//
// APPROVER_REQUESTER_SOCKET (default /run/gas-approver/requester.sock). The
// approver takes who you are from the kernel and shows only your session's
// plans and questions. A plan wider than APPROVER_SELF_APPROVE, than your
// request, or on a held or tainted turn waits for an approver (gas-approve).

import { requestOnce } from "./protocol.js";

const socketPath = process.env.APPROVER_REQUESTER_SOCKET || "/run/gas-approver/requester.sock";
const [cmd, arg, ...rest] = process.argv.slice(2);

function usage() {
  console.error("usage: gas-ask list | show <id> | answer <id> <answer> | approve <id> <plan digest> | deny <id> [reason]");
  process.exit(64);
}

const indent = (text, n) =>
  String(text ?? "")
    .split("\n")
    .slice(0, n)
    .map((l) => `    | ${l}`)
    .join("\n");

function age(sec) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - sec));
  return s < 120 ? `${s}s` : `${Math.round(s / 60)}m`;
}

function print(p, { whole = false } = {}) {
  const n = whole ? Infinity : 12;
  if (p.kind === "question") {
    console.log(`${p.approval_id}  turn=${p.turn} question${p.header ? ` [${p.header}]` : ""} waiting ${age(p.requested_at)}`);
    console.log(indent(p.question, n));
    if (p.options?.length) console.log(`    options: ${p.options.join(" | ")}`);
    console.log(`    answer with: gas-ask answer ${p.approval_id} "<answer>"`);
    return;
  }
  console.log(`${p.approval_id}  turn=${p.turn} plan needs ${p.needs} waiting ${age(p.requested_at)}`);
  console.log(indent(p.plan, n));
  if (p.self_approvable !== true) console.log(`    waits for an approver (${p.self_approvable}); you may deny it: gas-ask deny ${p.approval_id}`);
  else if (whole) console.log(`    approve this plan with: gas-ask approve ${p.approval_id} ${p.plan_digest}`);
  else console.log(`    read it whole, with the digest approving it takes: gas-ask show ${p.approval_id}`);
}

let msg;
if (cmd === "list") msg = { op: "list" };
else if (cmd === "show" && arg) msg = { op: "show", approval_id: arg };
else if (cmd === "answer" && arg && rest.join(" ").trim()) msg = { op: "answer", approval_id: arg, answer: rest.join(" ").trim() };
else if (cmd === "approve" && arg && /^sha256:[0-9a-f]{64}$/.test(rest[0] ?? "")) msg = { op: "approve", approval_id: arg, plan_digest: rest[0] };
else if (cmd === "deny" && arg) msg = { op: "deny", approval_id: arg, reason: rest.join(" ") || null };
else usage();

try {
  const reply = await requestOnce(socketPath, msg);
  if (reply.type === "error") {
    console.error(`gas-ask: ${reply.error}`);
    process.exit(1);
  }
  if (reply.type === "approval") print(reply.approval, { whole: true });
  else if (reply.type === "list") {
    if (reply.pending.length === 0) console.log("nothing waiting for you");
    for (const p of reply.pending) print(p);
  } else console.log(`${{ answer: "answered", approve: "approved", deny: "denied" }[cmd]} ${arg} as ${reply.approver}`);
} catch (e) {
  console.error(`gas-ask: ${socketPath}: ${e.message}`);
  process.exit(1);
}
