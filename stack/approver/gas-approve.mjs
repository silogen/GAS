#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas-approve: decide held turns and held commands on the approver's admin socket.
//
//   gas-approve list
//   gas-approve approve <approval_id>
//   gas-approve approve <approval_id> --clear-taint <reason>
//                                           also lift the session's taint, until
//                                           the next result that taints
//   gas-approve deny <approval_id> [reason]
//   gas-approve stop <session> [reason]      revoke the session's leases and kill its sandbox
//
// APPROVER_ADMIN_SOCKET (default /run/gas-approver/admin.sock). Only members
// of the approvers group can open it. On Linux the approver service takes the
// approver from the kernel, not from the name sent here, and refuses an
// approve from the session that asked; on Windows it records this name.
//
// A held command is listed whole. One holding a control or invisible
// character is listed quoted, with those characters escaped (show.js).

import { userInfo } from "node:os";

import { requestOnce } from "./protocol.js";
import { hasUnshown, shown } from "./show.js";

const socketPath = process.env.APPROVER_ADMIN_SOCKET || "/run/gas-approver/admin.sock";
const [cmd, arg, ...rest] = process.argv.slice(2);
const approver = process.env.SUDO_USER || userInfo().username;

function usage() {
  console.error(
    "usage: gas-approve list | approve <id> [--clear-taint <reason>] | deny <id> [reason] | stop <session> [reason]",
  );
  process.exit(64);
}

function age(sec) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - sec));
  return s < 120 ? `${s}s` : `${Math.round(s / 60)}m`;
}

// The classifier is evidence, not a verdict on safety: it either flagged the
// content or did not.
const CLASSIFIER = { flagged: "classifier flagged it", no_flag: "classifier: no flag", no_answer: "classifier: no answer" };

function printRequester(r) {
  if (r) console.log(`    asked by ${r.user ?? "?"} (uid ${r.uid ?? "?"}, ${r.source ?? "unknown"})`);
}

// Where the content came from and why it tainted come first.
function printTaint(t, id) {
  if (!t) return;
  const rules = t.rule_ids?.length ? ` [${t.rule_ids.join(",")}]` : "";
  const since = Number.isInteger(t.since_turn) ? ` since turn ${t.since_turn}` : "";
  console.log(`    tainted${since}: ${t.reasons.join(", ")} from ${t.tools.map(shown).join(", ") || "unknown tool"}${rules}`);
  for (const e of t.evidence ?? []) {
    const why = e.consult_reason ? ` (${shown(e.consult_reason)})` : "";
    console.log(`      ${e.tool ? shown(e.tool) : "unknown tool"} (${e.source_class || "?"}): ${e.reasons.join(", ")}${why}; ${CLASSIFIER[e.classifier] ?? "classifier: not run"}`);
  }
  console.log(`    clear with: gas-approve approve ${id} --clear-taint "<why this content is safe>"`);
}

let msg;
if (cmd === "list") msg = { op: "list" };
else if (cmd === "approve" && arg && rest[0] === "--clear-taint") {
  const reason = rest.slice(1).join(" ").trim();
  if (!reason) usage();
  msg = { op: "approve", approval_id: arg, approver, clear_taint: { reason } };
} else if ((cmd === "approve" || cmd === "deny") && arg) msg = { op: cmd, approval_id: arg, approver, reason: rest.join(" ") || null };
else if (cmd === "stop" && arg) msg = { op: "stop", session: arg, approver, reason: rest.join(" ") || null };
else usage();

try {
  const reply = await requestOnce(socketPath, msg);
  if (reply.type === "error") {
    console.error(`gas-approve: ${reply.error}`);
    process.exit(1);
  }
  if (reply.type === "list") {
    if (reply.pending.length === 0) console.log("nothing held");
    for (const p of reply.pending) {
      if (p.kind === "command") {
        const rules = p.rule_ids?.length ? p.rule_ids.join(",") : "policy";
        console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} command [${rules}] waiting ${age(p.requested_at)}`);
        console.log(`    $ ${shown(p.command)}`);
        if (hasUnshown(p.command)) console.log("    (quoted: it holds control or invisible characters, shown escaped)");
        printRequester(p.requester);
        printTaint(p.taint, p.approval_id);
        continue;
      }
      if (p.kind === "web_fetch") {
        const rules = p.rule_ids?.length ? p.rule_ids.join(",") : p.reason || "fetch";
        console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} fetch [${rules}] waiting ${age(p.requested_at)}`);
        console.log(`    ${shown(p.url)}`);
        printTaint(p.taint, p.approval_id);
        continue;
      }
      const labels = p.labels.length ? p.labels.join(",") : p.category || "?";
      console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} ${p.envelope} [${labels}] waiting ${age(p.requested_at)}`);
      printRequester(p.requester);
      printTaint(p.taint, p.approval_id);
    }
  } else if (cmd === "stop") {
    console.log(`stop sent to ${reply.delivered} gateway connection(s)`);
  } else {
    const cleared = msg.clear_taint ? " and cleared the session's taint" : "";
    console.log(`${cmd === "approve" ? "approved" : "denied"} ${arg}${cleared} as ${reply.approver ?? approver}`);
  }
} catch (e) {
  console.error(`gas-approve: ${socketPath}: ${e.message}`);
  process.exit(1);
}
