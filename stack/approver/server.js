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
// says. The approver name a client sends is a claim among the people who can
// reach the admin socket; the service writes every decision to its own log,
// which the gateway cannot write.
//
// Gateway protocol (JSON lines):
//   -> {op:"request", approval:{approval_id, session, turn, envelope, category, labels, ...}}
//   -> {op:"request", approval:{approval_id, kind:"command", session, turn, command, rule_ids, reason, lease_id}}
//   -> {op:"request", approval:{approval_id, kind:"plan", session, turn, plan, plan_digest, needs, held_lease_id}}
//   -> {op:"request", approval:{approval_id, kind:"question", session, turn, question, header, options}}
//   -> {op:"request", approval:{approval_id, kind:"packages", session, turn, registry, stage,
//       packages:[{name, class, why, required_by}]}}   the registry hop's amber (shared/registry/hop.js)
//      Any may carry taint:{taint_id, since_turn, reasons, tools, rule_ids,
//      evidence:[{tool, source_class, reasons, classifier}]}: untrusted content
//      the model has seen this session (shared/ingress.js).
//   <- {type:"queued", approval_id, expires_at}
//   <- {type:"decision", approval_id, decision: approved|denied|expired|answered, approver, reason, decided_at,
//       clear_taint?:{reason}, answer?}
//   <- {type:"stop", session, approver, reason, at}
// Admin protocol:
//   -> {op:"list"}                                   <- {type:"list", pending:[...]} (plans clipped, no digest)
//   -> {op:"show", approval_id}                      <- {type:"approval", approval} (a plan whole, with its digest)
//   -> {op:"approve", approval_id, approver, plan_digest?, clear_taint?:{reason}}
//                                                    <- {type:"ok"} | {type:"error", error}
//      A plan needs plan_digest, the one show gave: what is approved is the
//      text shown whole.
//   -> {op:"deny", approval_id, approver, reason?}
//   -> {op:"answer", approval_id, approver, answer}  a question only
//   -> {op:"stop", session, approver, reason?}
// clear_taint, on a tainted request only, also lifts the session's taint until
// the next result that taints; it needs a written reason, which goes to the
// gateway's ledger and this log. A plan is the model's proposal: approving it
// is what gives the turn the envelope it asks for. A question is answered, not
// approved. This log keeps the digests of plans, questions and answers, never
// their text.

import net from "node:net";
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, chownSync, existsSync, unlinkSync } from "node:fs";

import { readLines, send } from "./protocol.js";

const ADMIN_OPS = new Set(["list", "show", "approve", "deny", "answer", "stop"]);
const KINDS = new Set(["turn", "command", "plan", "question", "packages"]);
const PACKAGE_STAGES = new Set(["names", "consult", "resolved", "quarantine"]);
const MAX_PACKAGES = 500;
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
export const PLAN_MAX_CHARS = 16384;
const LISTED_PLAN_CHARS = 1200;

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
 *   now?: () => number, log?: Function }} opts
 *   The gids set each socket's group (mode 0660): the gateway's group on the
 *   gateway socket, the approvers' group on the admin socket.
 */
export async function startApprover({
  gatewaySocket,
  adminSocket,
  gatewayGid = null,
  adminGid = null,
  timeoutS = 600,
  logPath = null,
  now = () => Date.now(),
  log = () => {},
}) {
  const pending = new Map();
  const gatewayConns = new Set();

  function record(entry) {
    if (!logPath) return;
    try {
      appendFileSync(logPath, `${JSON.stringify({ at: now() / 1000, ...entry })}\n`, { mode: 0o640 });
    } catch (e) {
      log(`approver log: ${e.message}`);
    }
  }

  function decide(id, decision, approver, reason = null, clearTaint = null, answer = null) {
    const p = pending.get(id);
    if (!p) return { type: "error", error: "unknown approval_id" };
    const question = p.approval.kind === "question";
    if (decision === "approved" && question) return { type: "error", error: `a question is answered: gas-approve answer ${id} <answer>` };
    if (decision === "answered" && !question) return { type: "error", error: "only a question is answered; approve or deny this one" };
    if (decision === "answered" && !answer) return { type: "error", error: "an answer needs text" };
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
      approver,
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
    return { type: "ok" };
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
    const approval = {
      approval_id: id,
      kind,
      session: str(a.session),
      turn: Number.isInteger(a.turn) ? a.turn : null,
      envelope: str(a.envelope, 32),
      category: str(a.category, 64),
      labels: strs(a.labels),
      egress: Array.isArray(a.egress) ? a.egress.slice(0, 8) : [],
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
  }

  function onAdminRequest(socket, msg) {
    const approver = str(msg?.approver, 64);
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
        if (!approver) return send(socket, { type: "error", error: "approver name required" });
        const id = str(msg.approval_id, 128);
        const plan = pending.get(id)?.approval;
        if (msg.op === "approve" && plan?.kind === "plan" && str(msg.plan_digest, 80) !== plan.plan_digest) {
          return send(socket, {
            type: "error",
            error: `a plan is approved by the digest of its whole text, which show gives: gas-approve show ${id}`,
          });
        }
        const clearTaint = msg.op === "approve" && msg.clear_taint ? { reason: str(msg.clear_taint.reason, 500) } : null;
        return send(socket, decide(id, msg.op === "approve" ? "approved" : "denied", approver, str(msg.reason), clearTaint));
      }
      case "answer": {
        if (!approver) return send(socket, { type: "error", error: "approver name required" });
        return send(socket, decide(str(msg.approval_id, 128), "answered", approver, null, null, str(msg.answer, 2000)));
      }
      case "stop": {
        const session = str(msg.session);
        if (!approver || !session) return send(socket, { type: "error", error: "stop needs session and approver" });
        for (const [id, p] of pending) if (p.approval.session === session) decide(id, "denied", approver, "stopped");
        const stop = { type: "stop", session, approver, reason: str(msg.reason), at: now() / 1000 };
        record(stop);
        let delivered = 0;
        for (const c of gatewayConns) if (send(c, stop)) delivered += 1;
        return send(socket, { type: "ok", delivered });
      }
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
      }
    });
    readLines(socket, (msg) => onGatewayRequest(socket, msg));
  });
  const adminServer = net.createServer((socket) => {
    socket.on("error", () => {});
    readLines(socket, (msg) => onAdminRequest(socket, msg));
  });

  await listen(gatewayServer, gatewaySocket, gatewayGid);
  await listen(adminServer, adminSocket, adminGid);
  log(`approver listening: gateway=${gatewaySocket} admin=${adminSocket} timeout=${timeoutS}s`);

  return {
    pending,
    close: () =>
      Promise.all(
        [gatewayServer, adminServer].map(
          (s) =>
            new Promise((resolve) => {
              for (const c of gatewayConns) c.destroy();
              s.close(() => resolve());
            }),
        ),
      ).then(() => {
        for (const p of pending.values()) clearTimeout(p.timer);
        pending.clear();
      }),
  };
}
