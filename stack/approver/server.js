// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The approver service. It runs as its own uid and owns two sockets:
//
//   gateway socket  the gateway submits held turns and held commands and
//                   waits. It can only request; approve/deny/stop are
//                   refused here.
//   admin socket    humans (gas-approve) list, approve, deny, and stop.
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
// Gateway protocol (JSON lines):
//   -> {op:"request", approval:{approval_id, session, turn, envelope, category, labels, ...}}
//   -> {op:"request", approval:{approval_id, kind:"command", session, turn, command, rule_ids, reason, lease_id}}
//   -> {op:"request", approval:{approval_id, kind:"web_fetch", session, turn, url, rule_ids, reason, lease_id}}
//      url is the page that will leave, up to the fetch row's url_chars, with
//      known credential shapes masked. The ledger keeps the redacted form.
//   -> {op:"request", approval:{approval_id, kind:"plan", session, turn, plan, plan_digest, needs, held_lease_id}}
//   -> {op:"request", approval:{approval_id, kind:"question", session, turn, question, header, options}}
//      Each carries requester:{uid, user, source}, whose session asks, and
//      may carry taint:{taint_id, since_turn, reasons, tools, rule_ids,
//      evidence:[{tool, source_class, reasons, classifier}]}: untrusted content
//      the model has seen this session (shared/ingress.js).
//   <- {type:"queued", approval_id, expires_at}
//   <- {type:"decision", approval_id, decision: approved|denied|expired|answered, approver, approver_uid,
//       approver_source, reason, decided_at, clear_taint?:{reason}, answer?}
//   <- {type:"stop", session, approver, approver_uid, approver_source, reason, at}
// Admin protocol (approver: the client's name, used only without readPeer):
//   -> {op:"list"}                                   <- {type:"list", pending:[...]} (plans clipped, no digest)
//   -> {op:"show", approval_id}                      <- {type:"approval", approval} (a plan whole, with its digest)
//   -> {op:"approve", approval_id, approver?, plan_digest?, clear_taint?:{reason}}
//                                                    <- {type:"ok"} | {type:"error", error}
//      A plan needs plan_digest, the one show gave: what is approved is the
//      text shown whole.
//   -> {op:"deny", approval_id, approver?, reason?}
//   -> {op:"answer", approval_id, approver?, answer} a question only
//   -> {op:"stop", session, approver?, reason?}
// clear_taint, on a tainted request only, also lifts the session's taint until
// the next result that taints; it needs a written reason, which goes to the
// gateway's ledger and this log. A plan is the model's proposal: approving it
// is what gives the turn the envelope it asks for. A question is answered, not
// approved. This log keeps the digests of plans, questions and answers, never
// their text.
//
//   requester socket (optional, kernel-named callers only) the developer whose
//                   session asked sees that session's plans and questions,
//                   answers its questions, denies its plans, and approves a
//                   plan selfApprovable() allows under the admin's limit
//                   (APPROVER_SELF_APPROVE, off by default). Whose session it
//                   is comes from the request's kernel-named requester; the
//                   gateway's own account and root are never a requester here.
// Requester protocol: list, show, approve (a plan, with plan_digest; never
// clear_taint), deny, answer, as on the admin socket, and
//   -> {op:"watch"}  <- {type:"list", pending}, then as they happen
//                    <- {type:"pending", approval} (listed form)
//                    <- {type:"settled", approval_id, kind, decision, approver, approver_role}
//      for the caller's own plans and questions, until the connection closes.

import net from "node:net";
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, chownSync, existsSync, unlinkSync } from "node:fs";

import { accountForUid } from "../shared/identity_utils.js";
import { FETCH_LIMITS } from "../shared/web_fetch.js";
import { readLines, send } from "./protocol.js";

const ADMIN_OPS = new Set(["list", "show", "approve", "deny", "answer", "stop"]);
const KINDS = new Set(["turn", "command", "web_fetch", "plan", "question"]);
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const PLAN_MAX_CHARS = 16384;
const LISTED_PLAN_CHARS = 1200;

/** APPROVER_SELF_APPROVE: the most a developer may approve for their own session. */
export const SELF_APPROVE = Object.freeze(["off", "ExecuteLocal", "WriteCapable"]);
const RANK = Object.freeze({ ReadOnly: 0, ExecuteLocal: 1, WriteCapable: 2 });

export const SELF_REFUSALS = Object.freeze({
  not_a_plan: "only a plan is yours to approve; everything else needs an approver",
  self_approve_off: "this host does not let a developer approve their own plans (APPROVER_SELF_APPROVE=off)",
  beyond_limit: "the plan needs more than a developer may approve here (APPROVER_SELF_APPROVE)",
  beyond_request: "the plan needs more than your request was classified as",
  held: "your request was held for an approver, so its plan is theirs to decide",
  tainted: "the session has seen untrusted content, so its plan needs an approver",
});

/**
 * Why the developer whose session asked may not approve this plan, or null.
 * Anything wider than the admin's limit, than the request itself, or than a
 * clean, unheld turn stays an approver's.
 */
export function selfApprovable(approval, limit) {
  if (approval?.kind !== "plan") return "not_a_plan";
  if (!SELF_APPROVE.includes(limit) || limit === "off") return "self_approve_off";
  const needs = Object.hasOwn(RANK, approval.needs) ? RANK[approval.needs] : Infinity;
  if (needs > RANK[limit]) return "beyond_limit";
  const asked = Object.hasOwn(RANK, approval.classified) ? RANK[approval.classified] : -1;
  if (needs > asked) return "beyond_request";
  if (approval.held !== false) return "held";
  if (approval.taint && !approval.taint.cleared) return "tainted";
  return null;
}

function str(v, max = 256) {
  return typeof v === "string" ? v.slice(0, max) : null;
}

function strs(v, max = 64, n = 8) {
  return Array.isArray(v) ? v.map((s) => str(s, max)).filter(Boolean).slice(0, n) : [];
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
  };
}

function requesterOf(r) {
  if (!r || typeof r !== "object") return null;
  return { uid: Number.isInteger(r.uid) && r.uid >= 0 ? r.uid : null, user: str(r.user, 64), source: str(r.source, 32) };
}

const MIN_CLEAR_REASON = 8;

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
 *   selfApprove?: string, gatewayUid?: number|null,
 *   now?: () => number, log?: Function }} opts
 *   The gids set each socket's group (mode 0660): the gateway's group on the
 *   gateway socket, the approvers' group on the admin socket, the session
 *   door's on the requester socket. readPeer reads a connection's peer from
 *   the kernel (shared/peercred.js); lookupAccount names its uid. The
 *   requester socket needs readPeer: there, who asks is all that decides.
 */
export async function startApprover({
  gatewaySocket,
  adminSocket,
  gatewayGid = null,
  adminGid = null,
  requesterSocket = null,
  requesterGid = null,
  selfApprove = "off",
  gatewayUid = null,
  timeoutS = 600,
  logPath = null,
  readPeer = null,
  lookupAccount = accountForUid,
  now = () => Date.now(),
  log = () => {},
}) {
  if (!SELF_APPROVE.includes(selfApprove)) throw new Error(`APPROVER_SELF_APPROVE is ${SELF_APPROVE.join(", ")}, not ${selfApprove}`);
  if (requesterSocket && !readPeer) throw new Error("the requester socket needs the kernel to name who asks (readPeer)");
  const pending = new Map();
  const gatewayConns = new Set();
  // Requester connections that asked to watch, each with whom the kernel named.
  const watchers = new Set();
  function tell(approval, msg) {
    for (const w of watchers) if (yours(approval, w.who)) send(w.socket, typeof msg === "function" ? msg() : msg);
  }
  function settled(approval, decision, who = null) {
    tell(approval, {
      type: "settled",
      approval_id: approval.approval_id,
      kind: approval.kind,
      decision,
      approver: who?.name ?? null,
      approver_role: who ? (who.role ?? "approver") : null,
    });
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
    if (who?.role === "requester") return selfApprovable(p.approval, selfApprove);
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

  function decide(id, decision, who, reason = null, clearTaint = null, answer = null) {
    const p = pending.get(id);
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
      if (!p.approval.taint) return { type: "error", error: "this request is not tainted; nothing to clear" };
      if (!clearTaint.reason || clearTaint.reason.trim().length < MIN_CLEAR_REASON) {
        return { type: "error", error: `clearing a taint needs a written reason (at least ${MIN_CLEAR_REASON} characters)` };
      }
    }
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
    });
    send(p.socket, msg);
    settled(p.approval, decision, who);
    return { type: "ok", approver: msg.approver };
  }

  /**
   * What the admin side sees: a plan clipped in a list, whole when shown. A
   * listed plan comes without its digest, which approving it takes, so a plan
   * is approved only by someone who was given all of it (a client may clip
   * further than the list does).
   */
  function view(approval, { whole = false } = {}) {
    if (approval.kind !== "plan" || whole) return approval;
    const listed = { ...approval, plan_digest: undefined };
    if (approval.plan.length <= LISTED_PLAN_CHARS) return listed;
    return { ...listed, plan: approval.plan.slice(0, LISTED_PLAN_CHARS), plan_clipped: true };
  }

  function onGatewayRequest(socket, msg) {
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
    const kind = KINDS.has(a.kind) ? a.kind : "turn";
    // What is approved is the text shown, whole, under its own digest: a plan
    // is refused, never clipped, and its digest is computed here.
    if (kind === "plan" && (typeof a.plan !== "string" || !a.plan || a.plan.length > PLAN_MAX_CHARS || a.plan_digest !== textDigest(a.plan))) {
      send(socket, { type: "error", approval_id: id, error: "a plan approval needs the whole plan and the sha256 digest of its text" });
      return;
    }
    if (kind === "question" && !str(a.question, 2000)) {
      send(socket, { type: "error", approval_id: id, error: "a question approval needs the question" });
      return;
    }
    const approval = {
      approval_id: id,
      kind,
      session: str(a.session),
      turn: Number.isInteger(a.turn) ? a.turn : null,
      envelope: str(a.envelope, 32),
      category: str(a.category, 64),
      labels: strs(a.labels),
      egress: Array.isArray(a.egress) ? a.egress.slice(0, 8) : [],
      requester: requesterOf(a.requester),
      taint: taintOf(a.taint),
      ...(kind === "command"
        ? {
            command: str(a.command, 512),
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
      ...(kind === "web_fetch"
        ? {
            url: str(a.url, FETCH_LIMITS.url_chars),
            rule_ids: strs(a.rule_ids),
            reason: str(a.reason, 200),
            lease_id: str(a.lease_id, 64),
          }
        : {}),
      requested_at: now() / 1000,
      expires_at: now() / 1000 + timeoutS,
    };
    const timer = setTimeout(() => decide(id, "expired", null, "timeout"), timeoutS * 1000);
    timer.unref?.();
    pending.set(id, { approval, socket, timer });
    // The log keeps digests: never a plan's text, a question or its options.
    record({
      type: "pending",
      ...approval,
      plan: undefined,
      question: undefined,
      header: undefined,
      options: undefined,
      ...(kind === "question" ? { question_digest: textDigest(approval.question) } : {}),
    });
    send(socket, { type: "queued", approval_id: id, expires_at: approval.expires_at });
    tell(approval, () => ({ type: "pending", approval: withVerdict(view(approval), approval) }));
  }

  function onAdminRequest(socket, msg, peer) {
    switch (msg?.op) {
      case "list":
        send(socket, { type: "list", pending: [...pending.values()].map((p) => view(p.approval)) });
        return;
      case "show": {
        const p = pending.get(str(msg.approval_id, 128));
        return send(socket, p ? { type: "approval", approval: view(p.approval, { whole: true }) } : { type: "error", error: "unknown approval_id" });
      }
      case "approve":
      case "deny": {
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        const id = str(msg.approval_id, 128);
        const plan = pending.get(id)?.approval;
        if (msg.op === "approve" && plan?.kind === "plan" && str(msg.plan_digest, 80) !== plan.plan_digest) {
          return send(socket, {
            type: "error",
            error: `a plan is approved by the digest of its whole text, which show gives: gas-approve show ${id}`,
          });
        }
        const clearTaint = msg.op === "approve" && msg.clear_taint ? { reason: str(msg.clear_taint.reason, 500) } : null;
        return send(socket, decide(id, msg.op === "approve" ? "approved" : "denied", who, str(msg.reason), clearTaint));
      }
      case "answer": {
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        return send(socket, decide(str(msg.approval_id, 128), "answered", who, null, null, str(msg.answer, 2000)));
      }
      case "stop": {
        const session = str(msg.session);
        const who = approverOf(msg, peer);
        if (who.error) return send(socket, { type: "error", error: who.error });
        if (!session) return send(socket, { type: "error", error: "stop needs session and approver" });
        for (const [id, p] of pending) if (p.approval.session === session) decide(id, "denied", who, "stopped");
        const stop = {
          type: "stop",
          session,
          approver: who.name,
          approver_uid: who.uid,
          approver_source: who.source,
          reason: str(msg.reason),
          at: now() / 1000,
        };
        record(stop);
        let delivered = 0;
        for (const c of gatewayConns) if (send(c, stop)) delivered += 1;
        return send(socket, { type: "ok", delivered });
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

  // A plan or a question from a session the kernel named as this caller's.
  const yours = (approval, who) =>
    (approval.kind === "plan" || approval.kind === "question") &&
    approval.requester?.source === "kernel" &&
    approval.requester.uid === who.uid;

  const withVerdict = (shown, approval) =>
    approval.kind === "plan" ? { ...shown, self_approvable: selfApprovable(approval, selfApprove) ?? true } : shown;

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
        return send(socket, { type: "list", pending: mine() });
      case "watch": {
        if ([...watchers].some((w) => w.socket === socket)) return;
        const w = { socket, who };
        watchers.add(w);
        socket.once("close", () => watchers.delete(w));
        return send(socket, { type: "list", pending: mine() });
      }
      case "show":
        return send(socket, own ? { type: "approval", approval: withVerdict(view(own.approval, { whole: true }), own.approval) } : unknown);
      case "approve":
        if (!own) return send(socket, unknown);
        if (msg.clear_taint) return send(socket, { type: "error", error: "clearing a taint is an approver's decision, not the requester's" });
        if (own.approval.kind === "plan" && str(msg.plan_digest, 80) !== own.approval.plan_digest) {
          return send(socket, { type: "error", error: `a plan is approved by the digest of its whole text, which show gives: gas-ask show ${id}` });
        }
        return send(socket, decide(id, "approved", who, str(msg.reason)));
      case "deny":
        return send(socket, own ? decide(id, "denied", who, str(msg.reason)) : unknown);
      case "answer":
        return send(socket, own ? decide(id, "answered", who, null, null, str(msg.answer, 2000)) : unknown);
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
      `approvers named by ${readPeer ? "the kernel" : "the name they send"}`,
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
      }),
  };
}
