#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas-approve: decide held turns, held commands, held searches and plans, and
// answer the agent's questions, on the approver's admin socket. A search's
// approval approves that query only; a service's, that command and env once.
//
//   gas-approve list
//   gas-approve show <approval_id>           the whole plan, with its digest, or question;
//                                           a held turn with the work's changed files whole
//   gas-approve files <approval_id>          a held turn's changed files, each with
//                                           DefenseClaw's verdict on it
//   gas-approve show <approval_id> <file> [page]   one changed file's whole diff, page by page
//   gas-approve approve <approval_id>
//   gas-approve approve <approval_id> <plan digest>   a plan: the digest show printed
//   gas-approve approve <approval_id> <changes digest>   a held release: its changes' digest show printed
//   gas-approve approve <approval_id> <call digest>   outside action: read it all with show
//   gas-approve approve <approval_id> [<digest>] [<changes digest>] --clear-taint <reason>
//                                           also lift the session's taint, until
//                                           the next result that taints; on a held
//                                           turn with changed files, the changes'
//                                           digest show printed; on a plan, the
//                                           plan's digest and then the changes'
//   gas-approve deny <approval_id> [reason]
//   gas-approve answer <approval_id> <answer>
//   gas-approve stop <session> [reason]      revoke the session's leases and kill its sandbox;
//                                           exits 1 unless a gateway says it held the session
//   gas-approve hold <session> <reason>      send every release of the session's work to an
//                                           approver while the agent keeps working
//                                           (GAS_TURN_STAGING); exits 1 unless a gateway says it took
//   gas-approve unhold <session> <reason>    lift it; what waits still waits for its decision
//   gas-approve withdraw-row <label> --reason <reason>
//                                           withdraw a catalog row for every session now:
//                                           each lease granted under it is refused at its
//                                           next call, redeem, push or release, and none is
//                                           minted under it until it is restored or a new
//                                           catalog changes or removes it. Follow it with a
//                                           signed catalog that does.
//   gas-approve restore-row <label> [<withdrawal_id>] --reason <reason>
//                                           mint under the row again; the leases the
//                                           withdrawal ended stay ended
//   gas-approve rows                         the withdrawals in force
//
// APPROVER_ADMIN_SOCKET (default /run/gas-approver/admin.sock). Only members
// of the approvers group can open it. On Linux the approver service takes the
// approver from the kernel, not from the name sent here, and refuses an
// approve from the session that asked; on Windows it records this name.
//
// A held command is listed whole. A command, or a line of a plan, a question
// or a package list, that holds a control or invisible character is listed
// quoted, with those characters escaped (show.js).

import { userInfo } from "node:os";

import { adviceLine, fileLine, printFiles, printPage, printReleaseChanges } from "./changes_view.js";
import { requestOnce } from "./protocol.js";
import { hasUnshown, shown } from "./show.js";

const socketPath = process.env.APPROVER_ADMIN_SOCKET || "/run/gas-approver/admin.sock";
const [cmd, arg, ...rest] = process.argv.slice(2);
const approver = process.env.SUDO_USER || userInfo().username;

function usage() {
  console.error(
    "usage: gas-approve list | show <id> [<file> [page]] | files <id> | approve <id> [<digest> [<changes digest>]] [--clear-taint <reason>] | deny <id> [reason] | answer <id> <answer> | stop <session> [reason] | hold <session> <reason> | unhold <session> <reason> | withdraw-row <label> --reason <reason> | restore-row <label> [<withdrawal_id>] --reason <reason> | rows",
  );
  process.exit(64);
}

const indent = (text, n = 12) =>
  String(text ?? "")
    .split("\n")
    .slice(0, n)
    .map((l) => `    | ${shown(l)}`)
    .join("\n");

/** A plan or a question, as a person reads it before deciding. */
function printProposal(p, { whole = false } = {}) {
  if (p.kind === "outside_call") {
    const c = p.call;
    console.log(`${p.approval_id}  session=${shown(p.session)} turn=${p.turn} outside call ${shown(c.offered)} on row ${shown(c.row)} (${shown(c.reason)})`);
    if (!whole) {
      console.log(`    read the complete action and digest: gas-approve show ${p.approval_id}`);
      return true;
    }
    console.log(`    action: ${shown(JSON.stringify(c))}`);
    if (c.reason === "not_in_row") {
      console.log("    Allows this tool on this row for the REST OF THIS SESSION, in later turns too, including calls with different arguments, without asking again.");
      console.log("    It ends with the session, after 24 hours, when the row changes, or when the session reads (more) untrusted content.");
      if (c.destinations?.length) console.log("    The listed destination exceptions are for the rest of this turn only.");
    } else {
      console.log("    Allows these destination exceptions for this tool and row for the rest of this turn under the same lease and policy, including calls with different arguments.");
    }
    printRequester(p.requester);
    printTaint(p.taint, p.approval_id, p.kind);
    console.log(`    approve with: gas-approve approve ${p.approval_id} ${p.call_digest}`);
    return true;
  }
  if (p.kind === "plan") {
    console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} plan needs ${p.needs} waiting ${age(p.requested_at)}`);
    console.log(indent(p.plan, whole ? Infinity : 12));
    if (whole) console.log(`    approve this plan with: gas-approve approve ${p.approval_id} ${p.plan_digest}`);
    else console.log(`    read it whole, with the digest approving it takes: gas-approve show ${p.approval_id}`);
    if (!p.taint?.cleared) printChanges(p.changes, p.approval_id, { whole, planDigest: p.plan_digest });
    return true;
  }
  if (p.kind === "pull_request") {
    const pr = p.pull_request;
    console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} pull request on ${shown(pr.repo)} waiting ${age(p.requested_at)}`);
    console.log(`    into ${shown(pr.base)} from ${shown(pr.head)} at ${shown(pr.head_sha ?? "?")}`);
    console.log(`    title: ${shown(pr.title)}`);
    console.log(pr.body ? indent(pr.body, whole ? Infinity : 12) : "    (no body)");
    if (pr.body_clipped) console.log("    (body clipped in this list)");
    printRequester(p.requester);
    if (whole) console.log(`    approve this pull request with: gas-approve approve ${p.approval_id} ${pr.digest}`);
    else console.log(`    read it whole, with the digest approving it takes: gas-approve show ${p.approval_id}`);
    return true;
  }
  if (p.kind === "release") {
    const r = p.release;
    const by = r.by === "developer" ? "the developer" : "the agent";
    console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} release of staging ${r.staging_id} by ${by} waiting ${age(p.requested_at)}`);
    console.log(
      `    onto the work's head at generation ${r.generation ?? "?"} (started from ${r.base_generation ?? "?"}); ` +
        (r.held
          ? "the work's releases are on hold (gas-approve hold)"
          : r.marked
            ? "the staging was changed while its session had read outside content"
            : "its session has read outside content"),
    );
    printRequester(p.requester);
    printChanges(p.changes, p.approval_id, { whole, release: true });
    return true;
  }
  if (p.kind === "packages") {
    console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} packages from ${shown(p.registry)} (${p.stage}) waiting ${age(p.requested_at)}`);
    const listed = whole ? p.packages : p.packages.slice(0, 20);
    for (const k of listed) {
      console.log(`    ${String(k.class || "").padEnd(5)}  ${shown(k.name)}${k.why ? `  ${shown(k.why)}` : ""}${k.required_by ? `  (for ${shown(k.required_by)})` : ""}`);
    }
    if (listed.length < p.packages.length) console.log(`    (${p.packages.length - listed.length} more: gas-approve show ${p.approval_id})`);
    return true;
  }
  if (p.kind === "question") {
    console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} question${p.header ? ` [${shown(p.header)}]` : ""} waiting ${age(p.requested_at)}`);
    console.log(indent(p.question, whole ? Infinity : 12));
    if (p.options?.length) console.log(`    options: ${p.options.map(shown).join(" | ")}`);
    console.log(`    answer with: gas-approve answer ${p.approval_id} "<answer>"`);
    return true;
  }
  return false;
}

function age(sec) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - sec));
  return s < 120 ? `${s}s` : `${Math.round(s / 60)}m`;
}

// The classifier is evidence, not a verdict on safety: it either flagged the
// content or did not.
const CLASSIFIER = { flagged: "classifier flagged it", no_flag: "classifier: no flag", no_answer: "classifier: no answer" };
// How an earlier session's taint reached this one (shared/work_taint.js).
const CARRIED = {
  files: "changed after taint: yes, it ran calls that could change the work's files",
  conversation: "changed after taint: no; this session continues its conversation",
  "files+conversation": "changed after taint: yes, and this session continues its conversation",
  unknown: "changed after taint: not recorded, so taken as yes",
};

const filesChanged = (c) => Boolean(c?.counts) && c.counts.added + c.counts.modified + c.counts.deleted > 0;

// What changed in the work's files under the taint, as the gateway compared them.
/** Where a taint's changes start: the staged head's generation (GAS_TURN_STAGING), else a lease. */
const since = (c) => (Number.isSafeInteger(c.base_generation) ? `the work's head at generation ${c.base_generation}` : `lease ${c.base_lease_id}`);

function printChanges(c, id, { whole = false, planDigest = null, release = false } = {}) {
  if (!c) return;
  if (release) return printReleaseChanges(c, id, { whole, cmd: "gas-approve" });
  if (c.error) {
    console.log(`    the work's files changed under the taint, and were not compared: ${shown(c.error)}`);
    console.log("    so this request cannot clear the taint: approve or deny it without --clear-taint");
  } else if (!filesChanged(c)) {
    console.log(`    the work's files could change under the taint; none differs from ${since(c)}`);
    return;
  } else {
    const n = c.counts;
    console.log(`    the work's files changed under the taint, since ${since(c)}: ${n.added} added, ${n.modified} modified, ${n.deleted} deleted`);
    for (const f of c.files) console.log(`      ${fileLine(f)}`);
    const total = n.added + n.modified + n.deleted;
    if (total > c.files.length) console.log(`      (${total - c.files.length} more: gas-approve files ${id})`);
    if (c.diff) console.log(indent(c.diff.replace(/\n$/, ""), Infinity));
    if (c.clipped) console.log(`    (the diff stops here; every file whole, page by page: gas-approve files ${id})`);
    else if (c.diff_clipped) console.log(`    (more of the diff: gas-approve show ${id})`);
    console.log(`    every changed file with DefenseClaw's verdict on it: gas-approve files ${id}`);
  }
  console.log(`    ${adviceLine(c.advice)}; advice only`);
  const digests = planDigest ? `${planDigest} ${c.digest}` : c.digest;
  if (c.digest && whole) console.log(`    clear with: gas-approve approve ${id} ${digests} --clear-taint "<why these changes are safe>"`);
  else if (!c.error) console.log(`    read the changes whole, with the digest clearing takes: gas-approve show ${id}`);
}

function printRequester(r) {
  if (r) console.log(`    asked by ${r.user ?? "?"} (uid ${r.uid ?? "?"}, ${r.source ?? "unknown"})`);
}

// Where the content came from and why it tainted come first. A taint is
// cleared on a held turn or a plan, so a held command or fetch does not say how.
function printTaint(t, id, kind = "turn", changes = null) {
  if (!t) return;
  if (t.cleared) {
    const at = Number.isInteger(t.cleared.turn) ? ` at turn ${t.cleared.turn}` : "";
    console.log(`    taint cleared by ${t.cleared.by || "?"}${at}: ${t.cleared.reason || "no reason recorded"}`);
    return;
  }
  const rules = t.rule_ids?.length ? ` [${t.rule_ids.join(",")}]` : "";
  const since = Number.isInteger(t.since_turn) ? ` since turn ${t.since_turn}` : "";
  console.log(`    tainted${since}: ${t.reasons.join(", ")} from ${t.tools.map(shown).join(", ") || "unknown tool"}${rules}`);
  for (const e of t.evidence ?? []) {
    const why = e.consult_reason ? ` (${shown(e.consult_reason)})` : "";
    console.log(`      ${e.tool ? shown(e.tool) : "unknown tool"} (${e.source_class || "?"}): ${e.reasons.join(", ")}${why}; ${CLASSIFIER[e.classifier] ?? "classifier: not run"}`);
  }
  for (const s of t.inherited ?? []) {
    console.log(`      inherited from session ${shown(s.session)} on this work: ${s.reasons.join(", ") || "?"} from ${s.tools.map(shown).join(", ") || "unknown tool"}`);
    console.log(`        ${CARRIED[s.carried_by?.join("+")] ?? CARRIED.unknown}`);
    for (const e of s.evidence ?? []) console.log(`        ${e.tool ? shown(e.tool) : "unknown tool"} (${e.source_class || "?"}): ${e.reasons.join(", ")}`);
  }
  if (filesChanged(changes) || changes?.error) return;
  if (kind === "turn" || kind === "plan") {
    console.log(`    clear with: gas-approve approve ${id}${kind === "plan" ? " <digest from show>" : ""} --clear-taint "<why this content is safe>"`);
  }
}

// A held turn as its approver reads it: whole with show, with the changes'
// digest a clear takes.
function printTurn(p, { whole = false } = {}) {
  const labels = p.labels.length ? p.labels.join(",") : p.category || "?";
  console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} ${p.envelope} [${labels}] waiting ${age(p.requested_at)}`);
  printRequester(p.requester);
  printTaint(p.taint, p.approval_id, "turn", p.taint?.cleared ? null : p.changes);
  if (!p.taint?.cleared) printChanges(p.changes, p.approval_id, { whole });
}

let msg;
if (cmd === "list") msg = { op: "list" };
else if (cmd === "files" && arg) msg = { op: "files", approval_id: arg };
else if (cmd === "show" && arg && rest.length) {
  const page = rest.length > 1 ? Number(rest[1]) : 1;
  if (!Number.isSafeInteger(page) || page < 1) usage();
  msg = { op: "page", approval_id: arg, path: rest[0], page };
} else if (cmd === "show" && arg) msg = { op: "show", approval_id: arg };
else if (cmd === "answer" && arg && rest.join(" ").trim()) msg = { op: "answer", approval_id: arg, approver, answer: rest.join(" ").trim() };
else if (cmd === "approve" && arg) {
  const words = [...rest];
  // A plan's digest, or a held turn's changes' digest: show prints whichever
  // it takes. A plan that clears on changed files takes both, the plan's first.
  const isDigest = (w) => /^sha256:[0-9a-f]{64}$/.test(w ?? "");
  const digest = isDigest(words[0]) ? words.shift() : undefined;
  const second = digest && isDigest(words[0]) ? words.shift() : undefined;
  const digests = { plan_digest: digest, changes_digest: second ?? digest };
  if (words[0] === "--clear-taint") {
    const reason = words.slice(1).join(" ").trim();
    if (!reason) usage();
    msg = { op: "approve", approval_id: arg, approver, ...digests, clear_taint: { reason } };
  } else msg = { op: "approve", approval_id: arg, approver, ...digests, reason: words.join(" ") || null };
} else if (cmd === "deny" && arg) msg = { op: "deny", approval_id: arg, approver, reason: rest.join(" ") || null };
else if (cmd === "stop" && arg) msg = { op: "stop", session: arg, approver, reason: rest.join(" ") || null };
else if ((cmd === "hold" || cmd === "unhold") && arg && rest.join(" ").trim()) msg = { op: cmd, session: arg, approver, reason: rest.join(" ").trim() };
else if ((cmd === "withdraw-row" || cmd === "restore-row") && arg) {
  const at = rest.indexOf("--reason");
  const reason = at >= 0 ? rest.slice(at + 1).join(" ").trim() : "";
  const before = at >= 0 ? rest.slice(0, at) : rest;
  if (!reason || before.length > (cmd === "restore-row" ? 1 : 0)) usage();
  msg = { op: cmd.replace("-", "_"), label: arg, approver, reason, ...(before[0] ? { withdrawal_id: before[0] } : {}) };
} else if (cmd === "rows") msg = { op: "rows" };
else usage();

try {
  // An approve that clears a taint, a stop and a hold are answered once the gateway says what it did.
  const waits = msg.clear_taint || ["stop", "hold", "unhold", "withdraw_row", "restore_row"].includes(msg.op);
  const reply = await requestOnce(socketPath, msg, waits ? { timeoutMs: 15000 } : {});
  if (reply.type === "error") {
    console.error(`gas-approve: ${reply.error}`);
    process.exit(1);
  }
  if (reply.type === "page") printPage(arg, reply, "gas-approve");
  else if (cmd === "files" && reply.type === "list") printFiles(arg, reply.pending, "gas-approve");
  else if (reply.type === "approval") {
    const a = reply.approval;
    if (printProposal(a, { whole: true })) {
      /* shown */
    } else if (a.kind === "turn") printTurn(a, { whole: true });
    else console.log(JSON.stringify(a, null, 2));
  } else if (reply.type === "list") {
    if (reply.pending.length === 0) console.log("nothing held");
    for (const p of reply.pending) {
      if (printProposal(p)) {
        printTaint(p.taint, p.approval_id, p.kind, p.taint?.cleared ? null : p.changes);
        continue;
      }
      if (p.kind === "command") {
        const rules = p.rule_ids?.length ? p.rule_ids.join(",") : "policy";
        console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} command [${rules}] waiting ${age(p.requested_at)}`);
        console.log(`    $ ${shown(p.command)}`);
        if (hasUnshown(p.command)) console.log("    (quoted: it holds control or invisible characters, shown escaped)");
        printRequester(p.requester);
        printTaint(p.taint, p.approval_id, "command");
        continue;
      }
      if (p.kind === "service") {
        console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} service ${shown(p.service_id)} from ${shown(p.lease_id)} waiting ${age(p.requested_at)}`);
        console.log("    opens a page in the session owner's browser, served by code from this work");
        console.log(`    $ ${shown(p.command)}`);
        for (const [k, v] of Object.entries(p.env ?? {})) console.log(`    ${shown(k)}=${shown(v)}`);
        if (hasUnshown(p.command) || Object.values(p.env ?? {}).some(hasUnshown)) {
          console.log("    (quoted: it holds control or invisible characters, shown escaped)");
        }
        printRequester(p.requester);
        printTaint(p.taint, p.approval_id, "service");
        continue;
      }
      if (p.kind === "web_fetch") {
        const rules = p.rule_ids?.length ? p.rule_ids.join(",") : p.reason || "fetch";
        console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} fetch [${rules}] waiting ${age(p.requested_at)}`);
        console.log(`    ${shown(p.url)}`);
        printTaint(p.taint, p.approval_id, "web_fetch");
        continue;
      }
      if (p.kind === "search") {
        const why = [p.reason, ...(p.rule_ids ?? [])].filter(Boolean).join(",") || "held";
        console.log(`${p.approval_id}  session=${p.session} turn=${p.turn} search via ${p.provider} [${why}] waiting ${age(p.requested_at)}`);
        console.log(`    ? ${p.query}`);
        printTaint(p.taint, p.approval_id);
        continue;
      }
      printTurn(p);
    }
  } else if (cmd === "stop") {
    if (reply.stopped !== true) {
      console.error(`gas-approve: the approver did not confirm stopping ${arg}`);
      process.exit(1);
    }
    console.log(`stopped ${arg}: ${reply.revoked} lease(s) revoked`);
  } else if (cmd === "hold" || cmd === "unhold") {
    const said = {
      held: `held ${arg}'s releases: each now waits for an approver`,
      already_held: `${arg}'s releases were already on hold`,
      unheld: `lifted the hold on ${arg}'s releases; releases already waiting still wait for their decision`,
      not_held: `${arg}'s releases were not on hold`,
    };
    console.log(said[reply.outcome] ?? `${cmd} ${arg}: ${reply.outcome}`);
  } else if (reply.type === "row_withdrawn") {
    const w = reply.withdrawal ?? {};
    console.log(`${reply.replay ? "already withdrew" : "withdrew"} row ${shown(w.label ?? arg)} for every session as ${shown(w.approver ?? approver)} (withdrawal ${shown(w.withdrawal_id ?? "?")})`);
    console.log("    each lease granted under it is refused at its next call, redeem, push or release; none is minted under it");
    console.log(`    lift it with: gas-approve restore-row ${shown(w.label ?? arg)} ${shown(w.withdrawal_id ?? "")} --reason "<why>"`);
    console.log("    and follow it with a signed catalog that changes or removes the row: one that carries it unchanged leaves it withdrawn");
  } else if (reply.type === "row_restored") {
    const w = reply.withdrawal ?? {};
    console.log(`restored row ${shown(w.label ?? arg)} (withdrawal ${shown(w.withdrawal_id ?? "?")}): leases may be minted under it again; those it ended stay ended`);
  } else if (reply.type === "rows") {
    if (!reply.withdrawals.length) console.log("no row is withdrawn");
    for (const w of reply.withdrawals) {
      console.log(`${shown(w.label)}  withdrawal ${shown(w.withdrawal_id)} by ${shown(w.approver ?? "?")} (${shown(w.approver_source ?? "?")}) ${age(w.withdrawn_at ?? 0)} ago` +
        `${w.authority_version != null ? ` under catalog v${w.authority_version}` : ""}`);
      console.log(`    ${shown(w.reason ?? "")}`);
    }
  } else if (cmd === "answer") {
    console.log(`answered ${arg} as ${reply.approver ?? approver}`);
  } else {
    const who = reply.approver ?? approver;
    const ct = msg.clear_taint ? reply.clear_taint : null;
    if (!msg.clear_taint) console.log(`${cmd === "approve" ? "approved" : "denied"} ${arg} as ${who}`);
    else if (ct?.cleared === true) console.log(`approved ${arg} and cleared the session's taint as ${who}`);
    else if (ct?.cleared === false) console.log(`approved ${arg} as ${who}, and the gateway did not clear the taint: ${ct.why || "it gave no reason"}`);
    else console.log(`approved ${arg} as ${who}, and the taint may still be in force: ${ct?.why || "the approver service did not say what the gateway did"}`);
  }
} catch (e) {
  console.error(`gas-approve: ${socketPath}: ${e.message}`);
  process.exit(1);
}
