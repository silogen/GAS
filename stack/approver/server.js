// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The approver service. It runs as its own uid and owns two sockets:
//
//   gateway socket  the gateway submits held turns and held commands and
//                   waits. It can only request; approve/deny/stop are
//                   refused here.
//   admin socket    humans (gas-approve) list, approve, deny, and stop, and
//                   withdraw or restore a catalog row for every session.
//
// Which principal can reach which socket is decided by file ownership and
// mode (see platforms/halo/install_approver.sh), not by anything a client
// says. With `readPeer` (approverd on Linux), the approver is the account the
// kernel names on the admin connection (SO_PEERCRED), and an approve from the
// uid whose session asked is refused: nobody approves their own request.
// Without it (Windows, where gas.ps1 runs the approver as the desk user), the
// approver is the name the client sends, recorded as claimed. The service
// writes every decision to its own log, which the gateway cannot write.
//
// With `recordApproval` (approverd with APPROVER_BROKER_SOCKET), a turn or a
// plan is approved only once the broker has recorded
// the approval on the approver's own broker socket: the broker mints the
// approved turn lease (a plan's under the envelope it needs) and its
// approval-needing catalog children against that record, not against what
// the gateway says (broker/approvals.js). An outside call held because no row
// of its turn grants the tool is recorded the same way, with the row and the
// taint it was asked under: once the gateway that asked takes the yes, the
// broker grants that tool under the session's turn leases. It is asked for
// only as long as the gateway waits (wait_s). A record the broker refuses
// fails the approve and the request stays pending.
//
// Gateway protocol (JSON lines):
//   -> {op:"request", approval:{approval_id, session, turn, envelope, category, labels, held_lease_id, ...}}
//   -> {op:"request", approval:{approval_id, kind:"command", session, turn, command, rule_ids, reason, lease_id}}
//      command is the one that runs, redacted, and is listed whole: one
//      longer than COMMAND_CHARS is refused (command_too_long), never cut.
//   -> {op:"request", approval:{approval_id, kind:"web_fetch", session, turn, url, rule_ids, reason, lease_id}}
//      url is the page that will leave, up to the fetch row's url_chars, with
//      known credential shapes masked. The ledger keeps the redacted form.
//   -> {op:"request", approval:{approval_id, kind:"plan", session, turn, plan, plan_digest, needs, category, held_lease_id}}
//      A turn and a plan also carry approver_rule (self | approvers | null, the
//      catalog rows' approver), row_envelope (the widest envelope of those rows)
//      and held_by (row, envelope, confirm, other: what held the turn), which
//      decide whether their requester may approve them. A turn may carry asked,
//      the request in the user's own words, shown to the developer it is put
//      to and kept here only as its digest.
//   -> {op:"request", approval:{approval_id, kind:"release", session, turn, release:{staging_id, by,
//       from_session, from_turn, base_generation, generation, marked, rows, held}, approver_rule, changes,
//       requester, taint}}
//      GAS_TURN_STAGING=on: a staging's release onto the work's head, held
//      because the staging is marked, the session is tainted or an approver
//      holds the work's releases (held; gateway/staging_plane.js). changes
//      is the staging's changes to the head it started from, at least one
//      file, with their pages after it, as for a held turn; approving it
//      takes their digest. rows are the catalog rows whose leases committed
//      into it, and approver_rule the narrowest of theirs. The requester's to
//      approve by that digest unless held, and under production unless
//      approver_rule is approvers; it clears no taint.
//   -> {op:"request", approval:{approval_id, kind:"question", session, turn, question, header, options}}
//   -> {op:"request", approval:{approval_id, kind:"packages", session, turn, registry, stage,
//       packages:[{name, class, why, required_by}]}}   the registry hop's amber (shared/registry/hop.js)
//   -> {op:"request", approval:{approval_id, kind:"service", session, turn, service_id, command, env, lease_id}}
//      a server open_service starts, which opens a page in the session owner's
//      browser (gateway/service_tool.js). The command and env are shown whole
//      or refused; this log keeps the env's names, not its values.
//      Each carries requester:{uid, user, source}, whose session asks, and
//      may carry taint:{taint_id, since_turn, reasons, tools, rule_ids,
//      evidence:[{tool, source_class, reasons, classifier}]}: untrusted content
//      the model has seen this session (shared/ingress.js). A held turn of a
//      session whose work's files changed under a taint carries changes:{digest,
//      counts, files, files_total, diff, clipped, advice} (gateway/work_changes.js),
//      or changes:{error, advice} when they could not be compared. advice is
//      DefenseClaw's, overall and on each listed file, shown and recorded; it
//      decides nothing.
//   -> {op:"changes_page", approval_id, path, change, before, after, shown, advice, page, pages, text}
//      after such a request, each changed file's whole diff page by page, in
//      order; kept while the request is pending, up to PAGES_BYTES.
//   <- {type:"queued", approval_id, expires_at, self_approvable?}
//      self_approvable, on a turn, plan, pull request or release: true when its
//      requester may approve it, else why not (SELF_REFUSALS' keys).
//   <- {type:"decision", approval_id, decision: approved|denied|expired|answered, approver, approver_uid,
//       approver_source, reason, decided_at, clear_taint?:{reason}, answer?}
//   <- {type:"stop", stop_id, session, approver, approver_uid, approver_source, reason, at}
//   -> {op:"stopped", stop_id, held, revoked, no_work?}
//      whether this gateway held the stop's session, and how many leases it
//      revoked; no_work: it has the session, but no turn yet, so nothing to stop.
//   -> {op:"applied", approval_id, clear_taint:{cleared, why}}
//      what the gateway did with a decision's clear_taint: cleared, or not and why.
//   <- {type:"hold"|"unhold", hold_id, session, approver, approver_uid, approver_source, reason, at}
//   -> {op:"holding", hold_id, held, applied, outcome, no_work?}
//      whether this gateway had the session, and whether the hold took or
//      was lifted (outcome held | already_held | unheld | not_held), said
//      only once its staging store has written it.
// Admin protocol (approver: the client's name, used only without readPeer):
//   -> {op:"list"}                                   <- {type:"list_item", approval} per held request
//                                                       (plans and changes' diffs clipped, no digest), then {type:"list_end", count}
//   -> {op:"show", approval_id}                      <- {type:"approval", approval} (a plan or changes whole, with the digest)
//   -> {op:"files", approval_id}                     <- {type:"list_item", approval:{path, change, before, after,
//                                                       shown, advice, pages, received}} per changed file, then list_end
//   -> {op:"page", approval_id, path, page}          <- {type:"page", path, change, before, after, shown, advice, pages, page, text}
//   -> {op:"approve", approval_id, approver?, plan_digest?, changes_digest?, clear_taint?:{reason}}
//                                                    <- {type:"ok", clear_taint?:{cleared, why}} | {type:"error", error}
//      A plan needs plan_digest, the one show gave: what is approved is the
//      text shown whole. A held release needs its changes' digest there, the
//      same way. A clear on a held turn whose changes list a file
//      needs changes_digest, the one show gave, the same way. An approve that
//      clears a taint is answered once the gateway says whether it cleared it.
//   -> {op:"deny", approval_id, approver?, reason?}
//   -> {op:"answer", approval_id, approver?, answer} a question only
//   -> {op:"stop", session, approver?, reason?}
//                         <- {type:"ok", stopped:true, session, gateways, answered, held, revoked}
//                          | {type:"error", error, stop:{result, gateways, answered, held, revoked}}
//      Answered once every gateway written to has said whether it held the
//      session, or after stopReportS. A stop no gateway said it held is an
//      error: no_work when one has the session with no work yet, no_session
//      when they all answered, unanswered when some did not. The log records
//      the stop when it is sent, and stop_outcome once it is answered.
//   -> {op:"hold", session, approver?, reason}   -> {op:"unhold", session, approver?, reason}
//                         <- {type:"ok", session, outcome, gateways, answered, applied}
//                          | {type:"error", error, hold:{result, gateways, answered, applied}}
//      GAS_TURN_STAGING=on: hold sends every release of the session's work
//      to an approver while the agent keeps working; unhold lifts it. Both
//      need a written reason. Only once the gateway confirms the hold does
//      it invalidate earlier pending releases. Releases asked under a hold
//      stay pending when it is lifted.
//   -> {op:"withdraw_row", label, approver?, reason}   -> {op:"restore_row", label, withdrawal_id?, approver?, reason}
//                         <- {type:"row_withdrawn"|"row_restored", withdrawal, replay} | {type:"error", error}
//   -> {op:"rows"}        <- {type:"rows", withdrawals}
//      With rowAuthority: withdraw a catalog row for every session at once,
//      on the broker (broker/row_withdrawal.js), or restore it; both need a
//      written reason. Answered once the broker has recorded it, or refused.
// clear_taint, on a tainted held turn or plan, also lifts the session's taint
// until the next result that taints; it needs a written reason, which goes to
// the gateway's ledger and this log. The approve is answered once the gateway
// says whether it cleared the taint (cleared null: it did not say within
// clearReportS). A plan is the model's proposal: approving it is what gives
// the turn the envelope it asks for. A question is answered, not approved.
// This log keeps the digests of plans, questions and answers, never their text.
//
//   requester socket (optional, kernel-named callers only) the developer whose
//                   session asked sees that session's plans, questions and held
//                   releases, and its held turns whose catalog row says
//                   approver: self, answers its questions, denies its plans and
//                   turns, and approves what selfApprovable() allows under the
//                   admin's limit (APPROVER_SELF_APPROVE: off, ExecuteLocal,
//                   WriteCapable, or catalog, where a row that says approver:
//                   self decides, up to its own envelope; off when unset); a
//                   held release, by its changes' digest, whatever the limit;
//                   under GAS_PROFILE=production, not when a row that
//                   committed into it says approver: approvers.
//                   Whose session it is comes from the request's kernel-named
//                   requester; the gateway's own account and root are never a
//                   requester here.
// Requester protocol: list, show, files, page, approve (a plan, with
// plan_digest; a held release, with its changes' digest there; or a held
// turn; never clear_taint), deny, answer, as on the admin socket, and
//   -> {op:"watch"}  <- the list, as list_item lines and a list_end, then as they happen
//                    <- {type:"pending", approval} (listed form)
//                    <- {type:"held_for_approver", approval:{approval_id, kind, session, turn,
//                        envelope, category, labels, requested_at, self_approvable}}
//                    <- {type:"settled", approval_id, kind, decision, approver, approver_role}
//      for the caller's own plans, questions and releases, until the connection closes.
//      held_for_approver: a held turn or pull request of the caller's own session
//      that is an approver's, with why (self_approvable); settled follows it too.

import net from "node:net";
import { createHash, randomUUID } from "node:crypto";
import { appendFileSync, chmodSync, chownSync, existsSync, unlinkSync } from "node:fs";

import { APPROVER_RULES, egressLeavesHost, pushesOnlyToNamedRepo } from "../shared/catalog.js";
import { accountForUid } from "../shared/identity_utils.js";
import { isHeadSha, pullRequestDigest, pullRequestTextRefusal } from "../shared/pull_request.js";
import { FETCH_LIMITS } from "../shared/web_fetch.js";
import { APPROVAL_LABELS, ASKED_CHARS, LABEL_CHARS, labelsWhole, outsideCallDigest, readLines, send } from "./protocol.js";

const ADMIN_OPS = new Set(["list", "show", "files", "page", "approve", "deny", "answer", "stop", "hold", "unhold", "withdraw_row", "restore_row", "rows"]);
const KINDS = new Set(["turn", "command", "web_fetch", "search", "plan", "question", "packages", "service", "pull_request", "release", "outside_call"]);
const SERVICE_ID_RE = /^[a-z0-9-]{1,64}$/;
const SERVICE_ENV = 16;
const PACKAGE_STAGES = new Set(["names", "consult", "resolved", "quarantine", "scripts"]);
const MAX_PACKAGES = 500;
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const PLAN_MAX_CHARS = 16384;
const LISTED_PLAN_CHARS = 1200;

/** APPROVER_SELF_APPROVE: the most a developer may approve for their own session;
 *  catalog: what a row that says approver: self holds, up to that row's own envelope. */
export const SELF_APPROVE = Object.freeze(["off", "ExecuteLocal", "WriteCapable", "catalog"]);
const RANK = Object.freeze({ ReadOnly: 0, ExecuteLocal: 1, WriteCapable: 2 });

export const SELF_REFUSALS = Object.freeze({
  not_a_plan:
    "only a plan, or a held turn or pull request whose catalog row says approver: self, is yours to approve; everything else needs an approver",
  self_approve_off:
    "this host does not let a developer approve their own plans, pushes or pull requests (APPROVER_SELF_APPROVE=off); an approver decides them",
  row_approvers: "the catalog row says what it holds and plans is an approver's (approver: approvers)",
  not_self_row: "its catalog row does not say approver: self (it says approvers, or names no approver), so an approver decides it",
  beyond_limit: "the plan needs more than a developer may approve here (APPROVER_SELF_APPROVE)",
  beyond_row: "it needs more than its catalog row's own envelope, so an approver decides it",
  beyond_request: "the plan needs more than your request was classified as",
  held: "your request was held for an approver, so its plan is theirs to decide",
  floor_hold: "something other than its catalog row held it (such as a DefenseClaw confirm), so it is an approver's",
  floor_publish:
    "it is held work that leaves this host (a push, a mail), and not all of it is a push to a repository its catalog row names, so someone other than you approves it",
  tainted: "the session has seen untrusted content, so its plan needs an approver",
  session_held: "an approver put this work's releases on hold, so this release is an approver's to decide",
});

// What a catalog row holds by itself: its require_approval, or a WriteCapable
// turn. Any other hold is a policy engine's, and an approver's to decide.
const ROW_HOLDS = new Set(["row", "envelope"]);
// What a catalog row holds or plans, and so may be its requester's under catalog.
const ROW_KINDS = new Set(["turn", "pull_request", "plan"]);
const heldByRow = (a) => Array.isArray(a.held_by) && a.held_by.length > 0 && a.held_by.every((h) => ROW_HOLDS.has(h));

/**
 * Why the developer whose session asked may not approve this plan or held
 * turn, or null. The admin's limit is the ceiling and the row's approver rule
 * (approver_rule, from the catalog) narrows it. A held turn is theirs only on
 * a row that says self; a held plan only there too, and only when the row
 * itself held it. Work held that leaves the host, unless all of it is a push
 * to a repository the row names and the whole list was shown, and a tainted
 * session, stay an approver's whatever the row says. Under catalog the row
 * alone decides: only a row that says self, and no wider than the envelope
 * of the rows that hold it (row_envelope, from the gateway's catalog).
 */
export function selfApprovable(approval, limit, profile = "production") {
  const kind = approval?.kind;
  const rule = approval?.approver_rule ?? null;
  // A held release is approved on the exact change to the head, by its
  // digest: that is the developer's to read and decide, tainted or not,
  // whatever the admin's limit; not while an approver holds the work's
  // releases, nor, under production, when a row that committed into it says
  // approver: approvers.
  if (kind === "release") {
    if (approval.release?.held) return "session_held";
    return rule === "approvers" && profile !== "dev" ? "row_approvers" : null;
  }
  const byRow = limit === "catalog";
  if (byRow && ROW_KINDS.has(kind) && rule !== "self") return "not_self_row";
  if (kind !== "plan" && !((kind === "turn" || kind === "pull_request") && rule === "self")) return "not_a_plan";
  if (!SELF_APPROVE.includes(limit) || limit === "off") return "self_approve_off";
  if (rule !== null && rule !== "self") return "row_approvers";
  const wants = kind === "plan" ? approval.needs : approval.envelope;
  const needs = Object.hasOwn(RANK, wants) ? RANK[wants] : Infinity;
  if (byRow) {
    if (needs > (Object.hasOwn(RANK, approval.row_envelope) ? RANK[approval.row_envelope] : -1)) return "beyond_row";
  } else if (needs > RANK[limit]) return "beyond_limit";
  if (kind === "plan") {
    const asked = Object.hasOwn(RANK, approval.classified) ? RANK[approval.classified] : -1;
    if (needs > asked) return "beyond_request";
  }
  if (kind === "turn" || kind === "pull_request" || approval.held !== false) {
    if (rule !== "self") return "held";
    if (!heldByRow(approval)) return "floor_hold";
    if (egressLeavesHost(approval.egress) && (approval.egress_clipped || !pushesOnlyToNamedRepo(approval.egress))) return "floor_publish";
  }
  if (approval.taint && !approval.taint.cleared) return "tainted";
  return null;
}

/** The approver rule a request says it is under; one this approver does not know is approvers'. */
function ruleOf(v) {
  if (v === undefined || v === null) return null;
  return APPROVER_RULES.includes(v) ? v : "approvers";
}

// What the approver reads is what runs, so a held command is kept whole, and
// one longer than a person can review is refused rather than shortened.
export const COMMAND_CHARS = 4096;

function str(v, max = 256) {
  return typeof v === "string" ? v.slice(0, max) : null;
}

function strs(v, max = 64, n = 8) {
  return Array.isArray(v) ? v.map((s) => str(s, max)).filter(Boolean).slice(0, n) : [];
}

// One line per request, then list_end: a few whole requests together would
// pass protocol.js's 64 KB line limit. requestOnce reads them as one list.
function sendList(socket, approvals) {
  for (const approval of approvals) send(socket, { type: "list_item", approval });
  send(socket, { type: "list_end", count: approvals.length });
}

const textDigest = (text) => `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;

const CLASSIFIER_VERDICTS = new Set(["flagged", "no_flag", "no_answer"]);

function taintOf(t) {
  if (!t || typeof t !== "object") return null;
  return {
    taint_id: str(t.taint_id, 64),
    since_turn: Number.isInteger(t.since_turn) ? t.since_turn : null,
    cleared: Boolean(t.cleared),
    reasons: strs(t.reasons, 32),
    tools: strs(t.tools, 128),
    rule_ids: strs(t.rule_ids),
    evidence: (Array.isArray(t.evidence) ? t.evidence : []).slice(-8).map((e) => ({
      tool: str(e?.tool, 128),
      source_class: str(e?.source_class, 16),
      reasons: strs(e?.reasons, 32),
      classifier: CLASSIFIER_VERDICTS.has(e?.classifier) ? e.classifier : null,
    })),
    // The sessions on the same work this one started tainted from.
    inherited: (Array.isArray(t.inherited) ? t.inherited : []).slice(0, 16).map((s) => ({
      session: str(s?.session, 128),
      carried_by: strs(s?.carried_by, 16).filter((v) => v === "files" || v === "conversation"),
      reasons: strs(s?.reasons, 32),
      tools: strs(s?.tools, 128),
      evidence: (Array.isArray(s?.evidence) ? s.evidence : []).slice(-4).map((e) => ({
        tool: str(e?.tool, 128),
        source_class: str(e?.source_class, 16),
        reasons: strs(e?.reasons, 32),
      })),
    })),
    cleared:
      t.cleared && typeof t.cleared === "object"
        ? {
            by: str(t.cleared.by, 64),
            reason: str(t.cleared.reason, 500),
            turn: Number.isInteger(t.cleared.turn) ? t.cleared.turn : null,
            at: Number.isFinite(t.cleared.at) ? t.cleared.at : null,
          }
        : null,
  };
}

const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const ADVICE_CLASSES = new Set(["clean", "unavailable", "confirm", "unreachable", "HIGH", "CRITICAL", "malicious"]);
const CHANGE_KINDS = new Set(["added", "modified", "deleted"]);
const SHOWN = new Set(["diff", "whole", "listed"]);
const count = (n) => (Number.isSafeInteger(n) && n >= 0 ? n : 0);
// The diff a list shows of a held turn's changes; show gives it whole, with the digest a clear takes.
export const LISTED_DIFF_LINES = 40;
const CHANGES_DIFF_CHARS = 32 * 1024;
// What one held turn's pages may hold (gateway/work_changes.js PAGED_BYTES, with their other fields).
export const PAGES_BYTES = 9 * 1024 * 1024;
const PAGED_FILES = 20000;
const PAGED_PATH = 4096;
const PAGE_CHARS = 48 * 1024;

// DefenseClaw's verdict on one changed file; "unread" when it was not given it.
function fileAdvice(a) {
  if (!a || typeof a !== "object") return null;
  return { class: a.class === "unread" || ADVICE_CLASSES.has(a.class) ? a.class : "unreachable", rule_ids: strs(a.rule_ids, 64, 16) };
}

function fileOf(f, pathChars) {
  return {
    path: str(f?.path, pathChars),
    change: CHANGE_KINDS.has(f?.change) ? f.change : null,
    before: Number.isSafeInteger(f?.before) ? f.before : null,
    after: Number.isSafeInteger(f?.after) ? f.after : null,
    shown: SHOWN.has(f?.shown) ? f.shown : null,
    advice: fileAdvice(f?.advice),
  };
}

// What a tainted session's work's files changed by, as the gateway showed it
// (gateway/work_changes.js), and DefenseClaw's advice on it.
function changesOf(c) {
  if (!c || typeof c !== "object") return null;
  const a = c.advice && typeof c.advice === "object" ? c.advice : null;
  const advice = a && {
    class: ADVICE_CLASSES.has(a.class) ? a.class : "unreachable",
    severity: str(a.severity, 16),
    rule_ids: strs(a.rule_ids, 64, 16),
    reachable: a.reachable !== false,
    flagged: strs(a.flagged, 256, 8),
    read: count(a.read),
    unread: count(a.unread),
    truncated: a.truncated === true,
    reason: str(a.reason, 200),
  };
  if (typeof c.error === "string") return { error: str(c.error, 300), advice };
  if (!DIGEST_RE.test(c.digest ?? "")) return null;
  return {
    base_lease_id: str(c.base_lease_id, 64),
    head_lease_id: str(c.head_lease_id, 64),
    base_generation: Number.isSafeInteger(c.base_generation) && c.base_generation >= 0 ? c.base_generation : null,
    head_generation: Number.isSafeInteger(c.head_generation) && c.head_generation >= 0 ? c.head_generation : null,
    digest: c.digest,
    counts: { added: count(c.counts?.added), modified: count(c.counts?.modified), deleted: count(c.counts?.deleted) },
    files: (Array.isArray(c.files) ? c.files : []).slice(0, 64).map((f) => fileOf(f, 256)),
    files_total: count(c.files_total),
    diff: str(c.diff, CHANGES_DIFF_CHARS) ?? "",
    clipped: c.clipped === true,
    advice,
  };
}

/** Changes with at least one file: a clear on them takes their digest. */
const changed = (c) => Boolean(c?.digest) && c.counts.added + c.counts.modified + c.counts.deleted > 0;

// What may clear a taint, and so is shown the work's changed files under it.
const CLEARS_ON_CHANGES = new Set(["turn", "plan"]);
// What is shown changed files: those, and a held release, which is approved on them.
const SHOWS_CHANGES = new Set([...CLEARS_ON_CHANGES, "release"]);

const KIND_NAME = { command: "a held command", web_fetch: "a held fetch", pull_request: "a pull request", release: "a held release", outside_call: "an outside call" };

// What a developer may approve for their own session, within selfApprovable.
const SELF_KINDS = new Set(["turn", "plan", "pull_request", "release"]);

/** A pull request as the gateway sent it, with the digest checked here, or null. */
function pullRequestOf(pr) {
  if (!pr || typeof pr !== "object") return null;
  const fields = { repo: str(pr.repo, 200), base: str(pr.base, 200), head: str(pr.head, 200), head_sha: pr.head_sha, title: pr.title, body: pr.body ?? "" };
  if (!fields.repo || !fields.base || !fields.head || !isHeadSha(fields.head_sha) || pullRequestTextRefusal(fields)) return null;
  if (fields.repo !== pr.repo || fields.base !== pr.base || fields.head !== pr.head) return null;
  if (pr.digest !== pullRequestDigest(fields)) return null;
  return { ...fields, digest: pr.digest };
}

function requesterOf(r) {
  if (!r || typeof r !== "object") return null;
  return { uid: Number.isInteger(r.uid) && r.uid >= 0 ? r.uid : null, user: str(r.user, 64), source: str(r.source, 32) };
}

const MIN_CLEAR_REASON = 8;

// What only the broker's record of the approval mints: a held turn, and a
// plan, whatever it needs: the broker asks for an approver whenever the
// turn's catalog row needs approval, even for an ExecuteLocal plan.
// A pull request too: the credential proxy opens it only on that record.
// An outside call held because no row of its turn grants the tool adds the
// tool for the session, so the broker records it; a held destination does not.
const brokerAuthorizes = (a) =>
  a?.kind === "turn" || a?.kind === "plan" || a?.kind === "pull_request" || (a?.kind === "outside_call" && a.call?.reason === "not_in_row");

// What approving a plan, a pull request or a held release takes (plan_digest
// on the wire): the digest of all of it, which only show gives; a release's
// is its changes'.
function digestOf(a) {
  switch (a?.kind) {
    case "plan": return a.plan_digest;
    case "pull_request": return a.pull_request?.digest;
    case "release": return a.changes?.digest;
    case "outside_call": return a.call_digest;
    default: return null;
  }
}

const APPROVED_BY_DIGEST = {
  plan: "a plan is approved by the digest of its whole text",
  pull_request: "a pull request is approved by the digest of all it says",
  release: "a held release is approved by the digest of its changes",
  outside_call: "an outside call is approved by the digest of its complete action",
};

/** A held release's own fields (gateway/staging_plane.js), or null. */
function releaseOf(r) {
  if (!r || typeof r !== "object" || !/^[0-9a-z][0-9a-z-]{0,63}$/.test(r.staging_id ?? "")) return null;
  const gen = (n) => (Number.isSafeInteger(n) && n >= 0 ? n : null);
  return {
    staging_id: r.staging_id,
    by: r.by === "developer" ? "developer" : "agent",
    from_session: str(r.from_session, 128),
    from_turn: Number.isInteger(r.from_turn) ? r.from_turn : null,
    base_generation: gen(r.base_generation),
    generation: gen(r.generation),
    marked: r.marked === true,
    rows: strs(r.rows, 64, 32),
    held: r.held === true,
  };
}

function listen(server, path, gid = null) {
  if (process.platform !== "win32" && existsSync(path)) unlinkSync(path);
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, () => {
      server.off("error", reject);
      if (process.platform !== "win32") {
        if (Number.isInteger(gid)) chownSync(path, -1, gid);
        chmodSync(path, 0o660);
      }
      resolve();
    });
  });
}

/**
 * @param {{ gatewaySocket: string, adminSocket: string, gatewayGid?: number|null,
 *   adminGid?: number|null, timeoutS?: number, logPath?: string|null,
 *   readPeer?: ((socket: unknown) => { uid: number, pid?: number }|null)|null,
 *   lookupAccount?: (uid: number) => { name: string }|null,
 *   requesterSocket?: string|null, requesterGid?: number|null,
 *   selfApprove?: string, profile?: "dev"|"production", gatewayUid?: number|null,
 *   recordApproval?: ((record: object) => Promise<{ ok: boolean, error?: string }>)|null,
 *   rowAuthority?: ((op: "withdraw"|"restore"|"list", msg: object) => Promise<{ ok: boolean, error?: string }>)|null,
 *   clearReportS?: number, stopReportS?: number,
 *   now?: () => number, log?: Function }} opts
 *   The gids set each socket's group (mode 0660): the gateway's group on the
 *   gateway socket, the approvers' group on the admin socket, the session
 *   door's on the requester socket. readPeer reads a connection's peer from
 *   the kernel (shared/peercred.js); lookupAccount names its uid. The
 *   requester socket needs readPeer: there, who asks is all that decides.
 *   recordApproval records a turn's or a plan's approval with the broker
 *   before the gateway hears of it, whoever approved it. rowAuthority asks
 *   the broker to withdraw a catalog row for every session, restore it, or
 *   list the withdrawals (broker/row_withdrawal.js), as the approver the
 *   kernel named on the admin socket; the requester socket cannot.
 */
export async function startApprover({
  gatewaySocket,
  adminSocket,
  gatewayGid = null,
  adminGid = null,
  requesterSocket = null,
  requesterGid = null,
  selfApprove = "off",
  profile = "production",
  gatewayUid = null,
  timeoutS = 600,
  clearReportS = 5,
  stopReportS = 5,
  logPath = null,
  readPeer = null,
  lookupAccount = accountForUid,
  recordApproval = null,
  rowAuthority = null,
  now = () => Date.now(),
  log = () => {},
}) {
  if (!SELF_APPROVE.includes(selfApprove)) throw new Error(`APPROVER_SELF_APPROVE is ${SELF_APPROVE.join(", ")}, not ${selfApprove}`);
  if (profile !== "dev" && profile !== "production") throw new Error(`the approver's profile is dev or production, not ${profile}`);
  const mayApprove = (approval) => selfApprovable(approval, selfApprove, profile);
  if (requesterSocket && !readPeer) throw new Error("the requester socket needs the kernel to name who asks (readPeer)");
  const pending = new Map();
  const awaitingClear = new Map();
  const awaitingStop = new Map();
  const awaitingHold = new Map();
  const gatewayConns = new Set();
  // Requester connections that asked to watch, each with whom the kernel named.
  const watchers = new Set();
  function tell(approval, msg) {
    for (const w of watchers) if (yours(approval, w.who)) send(w.socket, typeof msg === "function" ? msg() : msg);
  }
  function tellHeldElsewhere(approval, msg) {
    for (const w of watchers) if (heldElsewhere(approval, w.who)) send(w.socket, typeof msg === "function" ? msg() : msg);
  }
  function settled(approval, decision, who = null) {
    const msg = {
      type: "settled",
      approval_id: approval.approval_id,
      kind: approval.kind,
      decision,
      approver: who?.name ?? null,
      approver_role: who ? (who.role ?? "approver") : null,
    };
    tell(approval, msg);
    tellHeldElsewhere(approval, msg);
  }

  function record(entry) {
    if (!logPath) return;
    try {
      appendFileSync(logPath, `${JSON.stringify({ at: now() / 1000, ...entry })}\n`, { mode: 0o640 });
    } catch (e) {
      log(`approver log: ${e.message}`);
    }
  }

  // Who decides: with readPeer, the account the kernel names on the admin
  // connection; without it, the name the client sends.
  function approverOf(msg, peer) {
    if (!readPeer) {
      const name = str(msg?.approver, 64);
      return name ? { name, uid: null, source: "claimed" } : { error: "approver name required" };
    }
    if (!peer || !Number.isInteger(peer.uid) || peer.uid < 0) {
      return { error: "the kernel did not say who is asking (approver_unidentified)" };
    }
    return { name: lookupAccount(peer.uid)?.name ?? `uid ${peer.uid}`, uid: peer.uid, source: "kernel" };
  }

  // An approve the kernel names: the request must say whose session asked,
  // and it must not be the approver's.
  function refusedApproval(p, who) {
    if (who?.role === "requester") return mayApprove(p.approval);
    if (who?.source !== "kernel") return null;
    const by = p.approval.requester?.uid;
    if (!Number.isInteger(by)) return "requester_unknown";
    return by === who.uid ? "self_approval" : null;
  }

  const REFUSED = {
    requester_unknown: "this request does not say whose session asked, so it cannot be approved (requester_unknown)",
    self_approval: "nobody approves their own request: the session that asked is yours (self_approval)",
    ...Object.fromEntries(Object.entries(SELF_REFUSALS).map(([k, v]) => [k, `${v} (${k})`])),
  };

  function refusal(p, id, decision, who, clearTaint, answer = null) {
    if (!p) return { type: "error", error: "unknown approval_id" };
    const question = p.approval.kind === "question";
    if (decision === "approved" && question) return { type: "error", error: `a question is answered: gas-approve answer ${id} <answer>` };
    if (decision === "answered" && !question) return { type: "error", error: "only a question is answered; approve or deny this one" };
    if (decision === "answered" && !answer) return { type: "error", error: "an answer needs text" };
    const refused = decision === "approved" ? refusedApproval(p, who) : null;
    if (refused) {
      record({ type: "refused", approval_id: id, session: p.approval.session, approver: who.name, approver_uid: who.uid, reason: refused });
      return { type: "error", error: REFUSED[refused] };
    }
    if (clearTaint) {
      if (KIND_NAME[p.approval.kind]) {
        return {
          type: "error",
          error: `this is ${KIND_NAME[p.approval.kind]}, and a taint is cleared on a held turn: approve or deny this without --clear-taint`,
        };
      }
      if (!p.approval.taint) return { type: "error", error: "this request is not tainted; nothing to clear" };
      const was = p.approval.taint.cleared;
      if (was) return { type: "error", error: `the session's taint is already cleared${was.by ? `, by ${was.by}` : ""}: approve without --clear-taint` };
      if (!clearTaint.reason || clearTaint.reason.trim().length < MIN_CLEAR_REASON) {
        return { type: "error", error: `clearing a taint needs a written reason (at least ${MIN_CLEAR_REASON} characters)` };
      }
    }
    return null;
  }

  // Null when the answer goes to `reply` later, once the gateway has said
  // what it did with clear_taint (applied).
  function decide(id, decision, who, reason = null, clearTaint = null, reply = null, answer = null) {
    const p = pending.get(id);
    const refused = refusal(p, id, decision, who, clearTaint, answer);
    if (refused) return refused;
    clearTimeout(p.timer);
    pending.delete(id);
    const msg = {
      type: "decision",
      approval_id: id,
      decision,
      approver: who?.name ?? null,
      approver_uid: who?.uid ?? null,
      approver_source: who?.source ?? null,
      approver_role: who ? (who.role ?? "approver") : null,
      reason,
      decided_at: now() / 1000,
      ...(clearTaint ? { clear_taint: { reason: clearTaint.reason.trim() } } : {}),
      ...(decision === "answered" ? { answer } : {}),
      ...(p.approval.kind === "outside_call" ? { call_digest: p.approval.call_digest } : {}),
    };
    record({
      ...msg,
      answer: undefined,
      ...(decision === "answered" ? { answer_digest: textDigest(answer) } : {}),
      session: p.approval.session,
      turn: p.approval.turn,
      kind: p.approval.kind,
      envelope: p.approval.envelope,
      ...(p.approval.kind === "plan" ? { plan_digest: p.approval.plan_digest, needs: p.approval.needs } : {}),
      ...(p.approval.kind === "release" ? { staging_id: p.approval.release.staging_id } : {}),
      ...(p.approval.changes
        ? { changes_digest: p.approval.changes.digest ?? null, advice_class: p.approval.changes.advice?.class ?? null }
        : {}),
    });
    const ok = { type: "ok", approver: msg.approver };
    const sent = send(p.socket, msg);
    settled(p.approval, decision, who);
    if (!sent) {
      return clearTaint ? { ...ok, clear_taint: { cleared: false, why: "the gateway's connection is gone" } } : ok;
    }
    if (!clearTaint || !reply) return ok;
    const timer = setTimeout(() => applied(id, { cleared: null, why: "the gateway did not say whether it cleared the taint" }), clearReportS * 1000);
    timer.unref?.();
    awaitingClear.set(id, { socket: p.socket, session: p.approval.session, ok, reply, timer });
    return null;
  }

  // The gateway's report on a decision's clear_taint, from the connection the
  // request came on, answers the approve that sent it.
  function applied(id, report, socket = null) {
    const a = awaitingClear.get(id);
    if (!a || (socket && socket !== a.socket)) return;
    clearTimeout(a.timer);
    awaitingClear.delete(id);
    const cleared = typeof report?.cleared === "boolean" ? report.cleared : null;
    const clear_taint = { cleared, why: cleared ? null : str(report?.why, 300) };
    record({ type: "applied", approval_id: id, session: a.session, clear_taint });
    a.reply({ ...a.ok, clear_taint });
  }

  // A stop is confirmed only by a gateway that says it held the session. One
  // that does not answer within stopReportS, or closes first, confirms nothing.
  function collectStop(stop, conns, reply) {
    const s = { stop, gateways: conns.length, waiting: new Set(conns), answers: [], reply, timer: null };
    awaitingStop.set(stop.stop_id, s);
    if (!conns.length) return endStop(stop.stop_id);
    s.timer = setTimeout(() => endStop(stop.stop_id), stopReportS * 1000);
    s.timer.unref?.();
  }

  function stopAnswered(id, socket, report) {
    const s = awaitingStop.get(id);
    if (!s || !s.waiting.delete(socket)) return;
    s.answers.push({
      held: report?.held === true,
      no_work: report?.held !== true && report?.no_work === true,
      revoked: Number.isInteger(report?.revoked) && report.revoked >= 0 ? report.revoked : 0,
    });
    if (!s.waiting.size) endStop(id);
  }

  function stopUnanswered(socket) {
    for (const [id, s] of awaitingStop) if (s.waiting.delete(socket) && !s.waiting.size) endStop(id);
  }

  function endStop(id) {
    const s = awaitingStop.get(id);
    if (!s) return;
    clearTimeout(s.timer);
    awaitingStop.delete(id);
    const held = s.answers.filter((a) => a.held);
    const unanswered = s.gateways - s.answers.length;
    const noWork = s.answers.some((a) => a.no_work);
    const outcome = {
      result: held.length ? "stopped" : noWork ? "no_work" : unanswered ? "unanswered" : "no_session",
      gateways: s.gateways,
      answered: s.answers.length,
      held: held.length,
      revoked: held.reduce((n, a) => n + a.revoked, 0),
    };
    const { session, stop_id } = s.stop;
    record({ type: "stop_outcome", stop_id, session, outcome });
    const { result, ...counts } = outcome;
    if (result === "stopped") return s.reply({ type: "ok", stopped: true, session, ...counts });
    const silent = unanswered ? ` (${unanswered} of ${s.gateways} gateway connection(s) did not answer within ${stopReportS}s)` : "";
    const error = {
      no_work: `session ${session} has no work yet, so nothing was stopped, and its later turns are not held back`,
      unanswered: `no gateway confirmed stopping session ${session}`,
      no_session: `no gateway has session ${session}`,
    }[result];
    s.reply({ type: "error", error: `${error}${silent}`, stop: outcome });
  }

  // A hold or unhold is confirmed only by a gateway that says it applied it,
  // which it says once its staging store has written it; as a stop otherwise.
  function collectHold(hold, conns, reply, confirmed) {
    const s = { hold, gateways: conns.length, waiting: new Set(conns), answers: [], reply, confirmed, timer: null };
    awaitingHold.set(hold.hold_id, s);
    if (!conns.length) return endHold(hold.hold_id);
    s.timer = setTimeout(() => endHold(hold.hold_id), stopReportS * 1000);
    s.timer.unref?.();
  }

  function holdAnswered(id, socket, report) {
    const s = awaitingHold.get(id);
    if (!s || !s.waiting.delete(socket)) return;
    const outcomes = s.hold.type === "hold" ? ["held", "already_held"] : ["unheld", "not_held"];
    const applied = report?.held === true && report.applied === true && outcomes.includes(report.outcome);
    if (applied) s.confirmed(socket);
    s.answers.push({
      held: report?.held === true,
      applied,
      outcome: str(report?.outcome, 32),
      no_work: report?.held !== true && report?.no_work === true,
    });
    if (!s.waiting.size) endHold(id);
  }

  function holdUnanswered(socket) {
    for (const [id, s] of awaitingHold) if (s.waiting.delete(socket) && !s.waiting.size) endHold(id);
  }

  function endHold(id) {
    const s = awaitingHold.get(id);
    if (!s) return;
    clearTimeout(s.timer);
    awaitingHold.delete(id);
    const applied = s.answers.filter((a) => a.applied);
    const had = s.answers.filter((a) => a.held);
    const unanswered = s.gateways - s.answers.length;
    const noWork = s.answers.some((a) => a.no_work);
    const outcome = {
      result: applied.length ? (applied[0].outcome ?? s.hold.type) : had.length ? (had[0].outcome ?? "not_applied") : noWork ? "no_work" : unanswered ? "unanswered" : "no_session",
      gateways: s.gateways,
      answered: s.answers.length,
      applied: applied.length,
    };
    const { session, hold_id, type } = s.hold;
    record({ type: `${type}_outcome`, hold_id, session, outcome });
    const { result, ...counts } = outcome;
    if (applied.length) return s.reply({ type: "ok", session, outcome: result, ...counts });
    const silent = unanswered ? ` (${unanswered} of ${s.gateways} gateway connection(s) did not answer within ${stopReportS}s)` : "";
    const error =
      {
        no_work: `session ${session} has no work yet, so it has no releases to ${type}`,
        unanswered: `no gateway confirmed the ${type} of session ${session}`,
        no_session: `no gateway has session ${session}`,
        staging_off: `session ${session}'s gateway does not stage releases (GAS_TURN_STAGING), so there is nothing to ${type}`,
      }[result] ?? `session ${session}'s gateway did not apply the ${type} (${result})`;
    s.reply({ type: "error", error: `${error}${silent}`, hold: outcome });
  }

  async function approve(id, who, reason, clearTaint, reply) {
    const p = pending.get(id);
    if (!recordApproval || !brokerAuthorizes(p?.approval)) return decide(id, "approved", who, reason, clearTaint, reply);
    const refused = refusal(p, id, "approved", who, clearTaint);
    if (refused) return refused;
    if (p.recording) return { type: "error", error: "this request is already being approved" };
    p.recording = true;
    let out;
    try {
      out = await recordApproval(p.approval.kind === "outside_call" ? {
        approval_id: id,
        kind: "outside_tool",
        session: p.approval.session,
        turn: p.approval.turn,
        held_lease_id: p.approval.call.lease_id,
        category: p.approval.call.row,
        tool: p.approval.call.tool_id,
        row_digest: p.approval.call.row_digest ?? null,
        taint_ref: p.approval.call.taint_ref ?? null,
        approver: who.name,
        approver_uid: who.uid,
        approver_source: who.source,
        approver_role: who.role ?? "approver",
        decided_at: now() / 1000,
      } : {
        approval_id: id,
        kind: p.approval.kind,
        session: p.approval.session,
        turn: p.approval.turn,
        held_lease_id: p.approval.held_lease_id,
        envelope: p.approval.kind === "plan" ? p.approval.needs : p.approval.envelope,
        category: p.approval.category,
        labels: p.approval.labels,
        grant_id: p.approval.grant_id,
        ...(p.approval.kind === "pull_request"
          ? {
              pull_request: {
                repo: p.approval.pull_request.repo,
                base: p.approval.pull_request.base,
                head: p.approval.pull_request.head,
                head_sha: p.approval.pull_request.head_sha,
                digest: p.approval.pull_request.digest,
              },
            }
          : {}),
        approver: who.name,
        approver_uid: who.uid,
        approver_source: who.source,
        approver_role: who.role ?? "approver",
        requester_uid: p.approval.requester?.uid ?? null,
        decided_at: now() / 1000,
      });
    } catch (e) {
      out = { ok: false, error: e.message || String(e) };
    }
    p.recording = false;
    if (!out?.ok) {
      const why = out?.error || "broker_refused";
      record({ type: "unrecorded", approval_id: id, session: p.approval.session, approver: who.name, approver_uid: who.uid, reason: why });
      return { type: "error", error: `the broker did not record this approval, so it is still pending (${why})` };
    }
    if (pending.get(id) !== p) return { type: "error", error: "this request ended while the broker recorded the approval" };
    return decide(id, "approved", who, reason, clearTaint, reply);
  }

  /**
   * What the admin side sees: a plan clipped in a list, whole when shown. A
   * listed plan comes without its digest, which approving it takes, so a plan
   * is approved only by someone who was given all of it (a client may clip
   * further than the list does).
   */
  function view(approval, { whole = false } = {}) {
    if (whole) return approval;
    let listed = approval;
    if (approval.kind === "outside_call") {
      const { offered, row, reason } = approval.call;
      return { ...listed, call: { offered, row, reason }, call_digest: undefined };
    }
    if (changed(approval.changes)) {
      const lines = approval.changes.diff.split("\n");
      const diff = lines.length > LISTED_DIFF_LINES ? `${lines.slice(0, LISTED_DIFF_LINES).join("\n")}\n` : approval.changes.diff;
      listed = { ...listed, changes: { ...approval.changes, digest: undefined, diff, diff_clipped: diff !== approval.changes.diff } };
    }
    if (approval.kind === "pull_request") {
      const { digest: _digest, ...pr } = approval.pull_request;
      if (pr.body.length > LISTED_PLAN_CHARS) Object.assign(pr, { body: pr.body.slice(0, LISTED_PLAN_CHARS), body_clipped: true });
      return { ...listed, pull_request: pr };
    }
    if (approval.kind !== "plan") return listed;
    listed = { ...listed, plan_digest: undefined };
    if (approval.plan.length <= LISTED_PLAN_CHARS) return listed;
    return { ...listed, plan: approval.plan.slice(0, LISTED_PLAN_CHARS), plan_clipped: true };
  }

  // A page of one changed file's diff, kept with its held turn while it is
  // pending: from the connection the request came on, in order, within
  // PAGES_BYTES and PAGED_FILES. One that is not is dropped and counted; it
  // never answers the request.
  function keepPage(socket, msg) {
    const id = str(msg.approval_id, 128);
    const p = id ? pending.get(id) : null;
    if (!p || p.socket !== socket || !changed(p.approval.changes)) return;
    const path = str(msg.path, PAGED_PATH);
    const at = p.pages.get(path);
    const page = Number.isSafeInteger(msg.page) ? msg.page : 0;
    const pages = Number.isSafeInteger(msg.pages) ? msg.pages : 0;
    const text = typeof msg.text === "string" && msg.text.length <= PAGE_CHARS ? msg.text : null;
    const size = text === null ? 0 : Buffer.byteLength(text, "utf8") + (at ? 0 : Buffer.byteLength(path ?? "", "utf8"));
    const fits =
      path &&
      text !== null &&
      pages >= 1 &&
      page === (at ? at.texts.length + 1 : 1) &&
      page <= pages &&
      (!at || at.pages === pages) &&
      (at || p.pages.size < PAGED_FILES) &&
      p.pagedBytes + size <= PAGES_BYTES;
    if (!fits) {
      if (!p.pagesDropped++) record({ type: "pages_dropped", approval_id: id, session: p.approval.session, files: p.pages.size, bytes: p.pagedBytes });
      return;
    }
    p.pagedBytes += size;
    if (at) at.texts.push(text);
    else p.pages.set(path, { ...fileOf(msg, PAGED_PATH), pages, texts: [text] });
  }

  // The changed files of a held turn, each as its pages describe it.
  function pagedFiles(p) {
    return [...p.pages.values()].map(({ texts, ...f }) => ({ ...f, received: texts.length }));
  }

  function onGatewayRequest(socket, msg) {
    if (msg?.op === "applied") {
      applied(str(msg.approval_id, 128), msg.clear_taint, socket);
      return;
    }
    if (msg?.op === "stopped") {
      stopAnswered(str(msg.stop_id, 64), socket, msg);
      return;
    }
    if (msg?.op === "holding") {
      holdAnswered(str(msg.hold_id, 64), socket, msg);
      return;
    }
    if (msg?.op === "changes_page") {
      keepPage(socket, msg);
      return;
    }
    if (msg?.op !== "request") {
      send(socket, { type: "error", error: ADMIN_OPS.has(msg?.op) ? "not allowed on the gateway socket" : "unknown op" });
      return;
    }
    const a = msg.approval || {};
    const id = str(a.approval_id, 128);
    if (!id || !ID_RE.test(id) || !str(a.session)) {
      send(socket, { type: "error", approval_id: id, error: "approval needs approval_id and session" });
      return;
    }
    if (pending.has(id)) {
      send(socket, { type: "error", approval_id: id, error: "duplicate approval_id" });
      return;
    }
    const kind = Object.hasOwn(a, "kind") ? a.kind : "turn";
    if (!KINDS.has(kind)) {
      send(socket, { type: "error", approval_id: id, error: "unknown approval kind" });
      return;
    }
    if (kind === "outside_call" && (!a.call_digest || outsideCallDigest(a) !== a.call_digest)) {
      send(socket, { type: "error", approval_id: id, error: "an outside approval needs its complete action and digest" });
      return;
    }
    // A yes that is to count in a tainted session is given on the taint shown.
    if (kind === "outside_call" && a.call.taint_ref && !taintOf(a.taint)) {
      send(socket, { type: "error", approval_id: id, error: "an outside approval in a tainted session needs its taint" });
      return;
    }
    if (kind === "command" && !(typeof a.command === "string" && a.command)) {
      send(socket, { type: "error", approval_id: id, error: "a held command needs its command" });
      return;
    }
    if (kind === "command" && a.command.length > COMMAND_CHARS) {
      record({ type: "refused", approval_id: id, session: str(a.session), reason: "command_too_long", chars: a.command.length });
      send(socket, {
        type: "error",
        approval_id: id,
        error: `a held command is listed whole, and this one is longer than ${COMMAND_CHARS} characters (command_too_long)`,
      });
      return;
    }
    // What is approved is the text shown, whole, under its own digest: a plan
    // is refused, never clipped, and its digest is computed here.
    if (kind === "plan" && (typeof a.plan !== "string" || !a.plan || a.plan.length > PLAN_MAX_CHARS || a.plan_digest !== textDigest(a.plan))) {
      send(socket, { type: "error", approval_id: id, error: "a plan approval needs the whole plan and the sha256 digest of its text" });
      return;
    }
    // A pull request is shown whole too: repo, base, head, title and body,
    // under the digest pullRequestDigest gives them, computed here.
    if (kind === "pull_request" && !pullRequestOf(a.pull_request)) {
      send(socket, { type: "error", approval_id: id, error: "a pull request approval needs its repo, base, head, head commit, title, body and their digest" });
      return;
    }
    // A held release is approved on its changes, so it comes with them, readable and not empty.
    if (kind === "release" && (!releaseOf(a.release) || !changed(changesOf(a.changes)))) {
      send(socket, { type: "error", approval_id: id, error: "a release approval needs its staging and its changes, with their digest" });
      return;
    }
    if (kind === "question" && !str(a.question, 2000)) {
      send(socket, { type: "error", approval_id: id, error: "a question approval needs the question" });
      return;
    }
    if (a.labels != null && !labelsWhole(a.labels)) {
      send(socket, { type: "error", approval_id: id, error: `an approval's labels are shown whole: at most ${APPROVAL_LABELS}, each at most ${LABEL_CHARS} characters` });
      return;
    }
    // What is approved is the whole list shown: one that is too long or has a nameless entry is refused, never cut.
    if (
      kind === "packages" &&
      (!PACKAGE_STAGES.has(a.stage) ||
        !Array.isArray(a.packages) ||
        a.packages.length === 0 ||
        a.packages.length > MAX_PACKAGES ||
        a.packages.some((p) => !str(p?.name, 200)))
    ) {
      send(socket, { type: "error", approval_id: id, error: `a packages approval needs its stage and the whole list, at most ${MAX_PACKAGES}` });
      return;
    }
    // A service is shown whole: its id, command and every env entry, or it is refused.
    const serviceEnv = kind === "service" && a.env && typeof a.env === "object" && !Array.isArray(a.env) ? Object.entries(a.env) : [];
    if (
      kind === "service" &&
      (typeof a.service_id !== "string" ||
        !SERVICE_ID_RE.test(a.service_id) ||
        typeof a.command !== "string" ||
        !a.command ||
        a.command.length > COMMAND_CHARS ||
        (a.env != null && (typeof a.env !== "object" || Array.isArray(a.env))) ||
        serviceEnv.length > SERVICE_ENV ||
        serviceEnv.some(([k, v]) => !/^[A-Z_][A-Z0-9_]{0,63}$/.test(k) || typeof v !== "string" || v.length > 1024))
    ) {
      send(socket, { type: "error", approval_id: id, error: `a service approval needs its id, its whole command (at most ${COMMAND_CHARS} characters) and its env whole` });
      return;
    }
    // An outside call's gateway gives up after wait_s: an answer after that would count for nothing.
    const waitS = kind === "outside_call" && Number.isFinite(a.wait_s) && a.wait_s > 0 ? Math.min(timeoutS, a.wait_s) : timeoutS;
    const approval = {
      approval_id: id,
      kind,
      session: str(a.session),
      turn: Number.isInteger(a.turn) ? a.turn : null,
      envelope: str(a.envelope, 32),
      category: str(a.category, 64),
      labels: strs(a.labels, LABEL_CHARS, APPROVAL_LABELS),
      ...(a.grant_id != null ? { grant_id: a.grant_id } : {}),
      held_lease_id: str(a.held_lease_id, 64),
      egress: Array.isArray(a.egress) ? a.egress.slice(0, 8) : [],
      ...(Array.isArray(a.egress) && a.egress.length > 8 ? { egress_clipped: true } : {}),
      requester: requesterOf(a.requester),
      taint: taintOf(a.taint),
      ...(SHOWS_CHANGES.has(kind) && a.changes
        ? { changes: changesOf(a.changes) ?? { error: "the gateway sent changes this service cannot read", advice: null } }
        : {}),
      ...(kind === "release" ? { release: releaseOf(a.release), approver_rule: ruleOf(a.approver_rule) } : {}),
      ...(kind === "outside_call" ? { call: a.call, call_digest: a.call_digest } : {}),
      ...(kind === "turn" || kind === "plan" || kind === "pull_request"
        ? { approver_rule: ruleOf(a.approver_rule), held_by: strs(a.held_by, 32), row_envelope: str(a.row_envelope, 32) }
        : {}),
      ...(kind === "turn" && typeof a.asked === "string" && a.asked ? { asked: str(a.asked, ASKED_CHARS) } : {}),
      ...(kind === "pull_request" ? { pull_request: pullRequestOf(a.pull_request) } : {}),
      ...(kind === "command"
        ? {
            command: a.command,
            rule_ids: strs(a.rule_ids),
            reason: str(a.reason, 200),
            lease_id: str(a.lease_id, 64),
          }
        : {}),
      ...(kind === "plan"
        ? {
            plan: str(a.plan, PLAN_MAX_CHARS),
            plan_digest: str(a.plan_digest, 80),
            needs: str(a.needs, 32),
            classified: str(a.classified, 32),
            held: typeof a.held === "boolean" ? a.held : null,
            held_lease_id: str(a.held_lease_id, 64),
          }
        : {}),
      ...(kind === "question"
        ? { question: str(a.question, 2000), header: str(a.header, 64), options: strs(a.options, 200, 8) }
        : {}),
      ...(kind === "packages"
        ? {
            registry: str(a.registry, 64),
            stage: a.stage,
            packages: a.packages.map((p) => ({
              name: str(p.name, 200),
              class: str(p.class, 16),
              why: str(p.why, 300),
              required_by: str(p.required_by, 200),
            })),
          }
        : {}),
      ...(kind === "web_fetch"
        ? {
            url: str(a.url, FETCH_LIMITS.url_chars),
            rule_ids: strs(a.rule_ids),
            reason: str(a.reason, 200),
            lease_id: str(a.lease_id, 64),
          }
        : {}),
      ...(kind === "service"
        ? {
            service_id: a.service_id,
            command: a.command,
            env: Object.fromEntries(serviceEnv),
            lease_id: str(a.lease_id, 64),
          }
        : {}),
      ...(kind === "search"
        ? {
            query: str(a.query, 512),
            provider: str(a.provider, 256),
            rule_ids: strs(a.rule_ids),
            reason: str(a.reason, 200),
            lease_id: str(a.lease_id, 64),
          }
        : {}),
      requested_at: now() / 1000,
      expires_at: now() / 1000 + waitS,
    };
    const timer = setTimeout(() => decide(id, "expired", null, "timeout"), waitS * 1000);
    timer.unref?.();
    pending.set(id, { approval, socket, timer, pages: new Map(), pagedBytes: 0, pagesDropped: 0 });
    // The log keeps digests: never a plan's text, a question or its options.
    record({
      type: "pending",
      ...approval,
      call: undefined,
      plan: undefined,
      asked: undefined,
      ...(approval.asked ? { asked_digest: textDigest(approval.asked) } : {}),
      question: undefined,
      header: undefined,
      options: undefined,
      ...(approval.changes
        ? {
            changes: {
              ...approval.changes,
              files: undefined,
              diff: undefined,
              advice: approval.changes.advice && { ...approval.changes.advice, flagged: approval.changes.advice.flagged.length },
              ...(approval.changes.diff ? { diff_digest: textDigest(approval.changes.diff) } : {}),
            },
          }
        : {}),
      ...(kind === "question" ? { question_digest: textDigest(approval.question) } : {}),
      ...(kind === "service" ? { env: undefined, env_keys: Object.keys(approval.env).sort() } : {}),
      ...(kind === "pull_request"
        ? { pull_request: { ...approval.pull_request, title: undefined, body: undefined, body_chars: approval.pull_request.body.length } }
        : {}),
      ...(SELF_KINDS.has(kind) ? { self_approvable: mayApprove(approval) ?? true } : {}),
    });
    send(socket, {
      type: "queued",
      approval_id: id,
      expires_at: approval.expires_at,
      ...(SELF_KINDS.has(kind) ? { self_approvable: mayApprove(approval) ?? true } : {}),
    });
    tell(approval, () => ({ type: "pending", approval: withVerdict(view(approval), approval) }));
    tellHeldElsewhere(approval, () => ({ type: "held_for_approver", approval: heldNotice(approval) }));
  }

  function sendFiles(socket, p) {
    if (!changed(p.approval.changes)) return send(socket, { type: "error", error: "this request shows no changed files" });
    return sendList(socket, pagedFiles(p));
  }

  function pageOf(p, msg) {
    const f = p.pages.get(str(msg.path, PAGED_PATH));
    if (!f) return { type: "error", error: "no such changed file in this request" };
    const page = Number.isSafeInteger(msg.page) ? msg.page : 1;
    if (page < 1 || page > f.pages) return { type: "error", error: `the file has pages 1 to ${f.pages}` };
    if (page > f.texts.length) return { type: "error", error: `page ${page} of this file did not reach this service` };
    const { texts, ...meta } = f;
    return { type: "page", ...meta, page, text: texts[page - 1] };
  }

  function onAdminRequest(socket, msg, peer) {
    switch (msg?.op) {
      case "list":
        return sendList(socket, [...pending.values()].map((p) => view(p.approval)));
      case "show": {
        const p = pending.get(str(msg.approval_id, 128));
        return send(socket, p ? { type: "approval", approval: view(p.approval, { whole: true }) } : { type: "error", error: "unknown approval_id" });
      }
      case "files": {
        const p = pending.get(str(msg.approval_id, 128));
        return p ? sendFiles(socket, p) : send(socket, { type: "error", error: "unknown approval_id" });
      }
      case "page": {
        const p = pending.get(str(msg.approval_id, 128));
        return send(socket, p ? pageOf(p, msg) : { type: "error", error: "unknown approval_id" });
      }
      case "approve":
      case "deny": {
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        const id = str(msg.approval_id, 128);
        const plan = pending.get(id)?.approval;
        if (msg.op === "approve" && digestOf(plan) && str(msg.plan_digest, 80) !== digestOf(plan)) {
          return send(socket, { type: "error", error: `${APPROVED_BY_DIGEST[plan.kind]}, which show gives: gas-approve show ${id}` });
        }
        const clearTaint = msg.op === "approve" && msg.clear_taint ? { reason: str(msg.clear_taint.reason, 500) } : null;
        // A clear answers the changes to the work's files shown whole: like a
        // plan, it takes the digest only show gives.
        const changes = CLEARS_ON_CHANGES.has(plan?.kind) ? plan.changes : null;
        if (clearTaint && changes?.error) {
          return send(socket, {
            type: "error",
            error: `the work's files were not compared for this request (${changes.error}), so it cannot clear the taint: approve or deny it without --clear-taint`,
          });
        }
        if (clearTaint && changed(changes) && str(msg.changes_digest, 80) !== changes.digest) {
          const digests = plan.kind === "plan" ? "the plan's digest and then the changes' digest" : "the digest clearing it takes";
          return send(socket, {
            type: "error",
            error: `this taint is cleared on the work's changed files, shown whole with ${digests}: gas-approve show ${id}`,
          });
        }
        if (msg.op === "deny") return send(socket, decide(id, "denied", who, str(msg.reason), null));
        approve(id, who, str(msg.reason), clearTaint, (later) => send(socket, later)).then((out) => {
          if (out) send(socket, out);
        });
        return;
      }
      case "answer": {
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        return send(socket, decide(str(msg.approval_id, 128), "answered", who, null, null, null, str(msg.answer, 2000)));
      }
      case "stop": {
        const session = str(msg.session);
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        if (!session) return send(socket, { type: "error", error: "stop needs session and approver" });
        for (const [id, p] of pending) if (p.approval.session === session) decide(id, "denied", who, "stopped");
        const stop = {
          type: "stop",
          stop_id: randomUUID(),
          session,
          approver: who.name,
          approver_uid: who.uid,
          approver_source: who.source,
          reason: str(msg.reason),
          at: now() / 1000,
        };
        record(stop);
        collectStop(stop, [...gatewayConns].filter((c) => send(c, stop)), (out) => send(socket, out));
        return;
      }
      case "hold":
      case "unhold": {
        const session = str(msg.session);
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        if (!session) return send(socket, { type: "error", error: `${msg.op} needs session and approver` });
        const reason = str(msg.reason, 500)?.trim() ?? "";
        if (reason.length < MIN_CLEAR_REASON) {
          return send(socket, { type: "error", error: `a ${msg.op} needs a written reason (at least ${MIN_CLEAR_REASON} characters)` });
        }
        // Remember the exact requests, but don't cancel any on a failed
        // write, timeout or disconnect. Only their own gateway can confirm.
        const earlier = msg.op === "hold" ? [...pending].filter(([, p]) =>
          p.approval.session === session && p.approval.kind === "release" && !p.approval.release.held) : [];
        const confirmed = (gateway) => {
          for (const [id, p] of earlier) {
            if (p.socket === gateway && pending.get(id) === p) decide(id, "denied", who, "held");
          }
        };
        const hold = {
          type: msg.op,
          hold_id: randomUUID(),
          session,
          approver: who.name,
          approver_uid: who.uid,
          approver_source: who.source,
          reason,
          at: now() / 1000,
        };
        record(hold);
        collectHold(hold, [...gatewayConns].filter((c) => send(c, hold)), (out) => send(socket, out), confirmed);
        return;
      }
      case "withdraw_row":
      case "restore_row": {
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        if (!rowAuthority) return send(socket, { type: "error", error: "this approver has no broker to withdraw rows with (APPROVER_BROKER_SOCKET)" });
        const label = str(msg.label, 128);
        if (!label) return send(socket, { type: "error", error: `${msg.op} needs the row's label` });
        const reason = str(msg.reason, 500)?.trim() ?? "";
        if (reason.length < MIN_CLEAR_REASON) {
          return send(socket, { type: "error", error: `${msg.op.replace("_", "-")} needs a written reason (at least ${MIN_CLEAR_REASON} characters)` });
        }
        const withdraw = msg.op === "withdraw_row";
        const ask = {
          label,
          withdrawal_id: withdraw ? `wd-${randomUUID()}` : str(msg.withdrawal_id, 128),
          reason,
          approver: who.name,
          approver_uid: who.uid,
          approver_source: who.source,
          approver_role: "approver",
          at: now() / 1000,
        };
        record({ type: msg.op, ...ask });
        rowAuthority(withdraw ? "withdraw" : "restore", ask).then(
          (reply) => send(socket, reply?.ok
            ? { type: withdraw ? "row_withdrawn" : "row_restored", withdrawal: reply.withdrawal ?? null, replay: reply.replay === true }
            : { type: "error", error: `the broker refused: ${reply?.error ?? "no reply"}` }),
          (e) => send(socket, { type: "error", error: `the broker could not be asked: ${e?.message ?? e}` }),
        );
        return;
      }
      case "rows": {
        if (!rowAuthority) return send(socket, { type: "error", error: "this approver has no broker to ask (APPROVER_BROKER_SOCKET)" });
        rowAuthority("list", {}).then(
          (reply) => send(socket, reply?.ok ? { type: "rows", withdrawals: reply.withdrawals ?? [] } : { type: "error", error: `the broker refused: ${reply?.error ?? "no reply"}` }),
          (e) => send(socket, { type: "error", error: `the broker could not be asked: ${e?.message ?? e}` }),
        );
        return;
      }
      default:
        send(socket, { type: "error", error: "unknown op" });
    }
  }

  // The developer on the requester socket, as the kernel names them: never
  // root, never the gateway's own account.
  function requesterOfPeer(peer) {
    if (!peer || !Number.isInteger(peer.uid) || peer.uid < 0) {
      return { error: "the kernel did not say who is asking (requester_unidentified)" };
    }
    if (peer.uid === 0 || peer.uid === gatewayUid) {
      return { error: "root and the gateway's account have no session to decide for (not_a_requester)" };
    }
    return { name: lookupAccount(peer.uid)?.name ?? `uid ${peer.uid}`, uid: peer.uid, source: "kernel", role: "requester" };
  }

  // A plan, a question, a held release, or a held turn or pull request whose
  // row says approver: self, from a session the kernel named as this caller's.
  const yours = (approval, who) =>
    (approval.kind === "plan" ||
      approval.kind === "question" ||
      approval.kind === "release" ||
      ((approval.kind === "turn" || approval.kind === "pull_request") && approval.approver_rule === "self")) &&
    approval.requester?.source === "kernel" &&
    approval.requester.uid === who.uid;

  // A held turn or pull request of the caller's own session that is not theirs
  // to decide: a watch is told it is held and why, and nothing to act on.
  const heldElsewhere = (approval, who) =>
    (approval.kind === "turn" || approval.kind === "pull_request") &&
    !yours(approval, who) &&
    approval.requester?.source === "kernel" &&
    approval.requester.uid === who.uid;
  const heldNotice = (a) => ({
    approval_id: a.approval_id,
    kind: a.kind,
    session: a.session,
    turn: a.turn,
    envelope: a.envelope,
    category: a.category,
    labels: a.labels,
    requested_at: a.requested_at,
    self_approvable: mayApprove(a) ?? "not_self_row",
  });

  const withVerdict = (shown, approval) =>
    SELF_KINDS.has(approval.kind) ? { ...shown, self_approvable: mayApprove(approval) ?? true } : shown;

  function onRequesterRequest(socket, msg, peer) {
    const who = requesterOfPeer(peer);
    if (who.error) return send(socket, { type: "error", error: who.error });
    const id = str(msg?.approval_id, 128);
    const p = id ? pending.get(id) : null;
    const own = p && yours(p.approval, who) ? p : null;
    const unknown = { type: "error", error: "unknown approval_id, or not your session's" };
    const mine = () => [...pending.values()].filter((q) => yours(q.approval, who)).map((q) => withVerdict(view(q.approval), q.approval));
    switch (msg?.op) {
      case "list":
        return sendList(socket, mine());
      case "watch": {
        if ([...watchers].some((w) => w.socket === socket)) return;
        const w = { socket, who };
        watchers.add(w);
        socket.once("close", () => watchers.delete(w));
        sendList(socket, mine());
        for (const q of pending.values()) {
          if (heldElsewhere(q.approval, who)) send(socket, { type: "held_for_approver", approval: heldNotice(q.approval) });
        }
        return;
      }
      case "show":
        return send(socket, own ? { type: "approval", approval: withVerdict(view(own.approval, { whole: true }), own.approval) } : unknown);
      case "files":
        return own ? sendFiles(socket, own) : send(socket, unknown);
      case "page":
        return send(socket, own ? pageOf(own, msg) : unknown);
      case "approve":
        if (!own) return send(socket, unknown);
        if (msg.clear_taint) return send(socket, { type: "error", error: "clearing a taint is an approver's decision, not the requester's" });
        if (digestOf(own.approval) && str(msg.plan_digest, 80) !== digestOf(own.approval)) {
          return send(socket, { type: "error", error: `${APPROVED_BY_DIGEST[own.approval.kind]}, which show gives: gas-ask show ${id}` });
        }
        // As an approver's: the broker mints the plan only on its record.
        approve(id, who, str(msg.reason), null, null).then((out) => send(socket, out));
        return;
      case "deny":
        return send(socket, own ? decide(id, "denied", who, str(msg.reason)) : unknown);
      case "answer":
        return send(socket, own ? decide(id, "answered", who, null, null, null, str(msg.answer, 2000)) : unknown);
      default:
        send(socket, { type: "error", error: "unknown op" });
    }
  }

  const gatewayServer = net.createServer((socket) => {
    gatewayConns.add(socket);
    socket.on("error", () => {});
    socket.on("close", () => {
      gatewayConns.delete(socket);
      for (const [id, p] of pending) {
        if (p.socket !== socket) continue;
        clearTimeout(p.timer);
        pending.delete(id);
        record({ type: "abandoned", approval_id: id, session: p.approval.session });
        settled(p.approval, "abandoned");
      }
      for (const [id, a] of awaitingClear) {
        if (a.socket === socket) applied(id, { cleared: null, why: "the gateway's connection closed before it said whether it cleared the taint" });
      }
      stopUnanswered(socket);
      holdUnanswered(socket);
    });
    readLines(socket, (msg) => onGatewayRequest(socket, msg));
  });
  // The peer as of its connect(), read once: what the kernel says, not the client.
  const peered = (onRequest) =>
    net.createServer((socket) => {
      socket.on("error", () => {});
      let peer = null;
      try {
        peer = readPeer ? readPeer(socket) : null;
      } catch {
        peer = null;
      }
      readLines(socket, (msg) => onRequest(socket, msg, peer));
    });
  const adminServer = peered(onAdminRequest);
  const requesterServer = requesterSocket ? peered(onRequesterRequest) : null;

  await listen(gatewayServer, gatewaySocket, gatewayGid);
  await listen(adminServer, adminSocket, adminGid);
  if (requesterServer) await listen(requesterServer, requesterSocket, requesterGid);
  log(
    `approver listening: gateway=${gatewaySocket} admin=${adminSocket}` +
      `${requesterServer ? ` requester=${requesterSocket} self_approve=${selfApprove}` : ""} timeout=${timeoutS}s; ` +
      `approvers named by ${readPeer ? "the kernel" : "the name they send"}; ` +
      `turn and plan approvals ${recordApproval ? "recorded with the broker" : "not recorded with a broker"}`,
  );

  return {
    pending,
    close: () =>
      Promise.all(
        [gatewayServer, adminServer, requesterServer].filter(Boolean).map(
          (s) =>
            new Promise((resolve) => {
              for (const c of gatewayConns) c.destroy();
              for (const w of watchers) w.socket.destroy();
              s.close(() => resolve());
            }),
        ),
      ).then(() => {
        for (const p of pending.values()) clearTimeout(p.timer);
        pending.clear();
        for (const a of awaitingClear.values()) clearTimeout(a.timer);
        awaitingClear.clear();
        for (const s of awaitingStop.values()) clearTimeout(s.timer);
        awaitingStop.clear();
        for (const s of awaitingHold.values()) clearTimeout(s.timer);
        awaitingHold.clear();
      }),
  };
}
