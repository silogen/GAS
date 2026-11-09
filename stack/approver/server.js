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
//   -> {op:"request", approval:{approval_id, kind:"web_fetch", session, turn, url, rule_ids, reason, lease_id}}
//      url is the page that will leave, up to the fetch row's url_chars, with
//      known credential shapes masked. The ledger keeps the redacted form.
//      Either may carry taint:{taint_id, since_turn, reasons, tools, rule_ids,
//      evidence:[{tool, source_class, reasons, classifier}]}: untrusted content
//      the model has seen this session (shared/ingress.js).
//   <- {type:"queued", approval_id, expires_at}
//   <- {type:"decision", approval_id, decision: approved|denied|expired, approver, reason, decided_at,
//       clear_taint?:{reason}}
//   <- {type:"stop", session, approver, reason, at}
// Admin protocol:
//   -> {op:"list"}                                   <- {type:"list", pending:[...]}
//   -> {op:"approve", approval_id, approver, clear_taint?:{reason}}
//                                                    <- {type:"ok"} | {type:"error", error}
//   -> {op:"deny", approval_id, approver, reason?}
//   -> {op:"stop", session, approver, reason?}
// clear_taint, on a tainted request only, also lifts the session's taint until
// the next result that taints; it needs a written reason, which goes to the
// gateway's ledger and this log.

import net from "node:net";
import { appendFileSync, chmodSync, chownSync, existsSync, unlinkSync } from "node:fs";

import { FETCH_LIMITS } from "../shared/web_fetch.js";
import { readLines, send } from "./protocol.js";

const ADMIN_OPS = new Set(["list", "approve", "deny", "stop"]);
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function str(v, max = 256) {
  return typeof v === "string" ? v.slice(0, max) : null;
}

function strs(v, max = 64, n = 8) {
  return Array.isArray(v) ? v.map((s) => str(s, max)).filter(Boolean).slice(0, n) : [];
}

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

  function decide(id, decision, approver, reason = null, clearTaint = null) {
    const p = pending.get(id);
    if (!p) return { type: "error", error: "unknown approval_id" };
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
    };
    record({ ...msg, session: p.approval.session, turn: p.approval.turn, envelope: p.approval.envelope });
    send(p.socket, msg);
    return { type: "ok" };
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
    const kind = a.kind === "command" || a.kind === "web_fetch" ? a.kind : "turn";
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
    record({ type: "pending", ...approval });
    send(socket, { type: "queued", approval_id: id, expires_at: approval.expires_at });
  }

  function onAdminRequest(socket, msg) {
    const approver = str(msg?.approver, 64);
    switch (msg?.op) {
      case "list":
        send(socket, { type: "list", pending: [...pending.values()].map((p) => p.approval) });
        return;
      case "approve":
      case "deny": {
        if (!approver) return send(socket, { type: "error", error: "approver name required" });
        const clearTaint = msg.op === "approve" && msg.clear_taint ? { reason: str(msg.clear_taint.reason, 500) } : null;
        return send(
          socket,
          decide(str(msg.approval_id, 128), msg.op === "approve" ? "approved" : "denied", approver, str(msg.reason), clearTaint),
        );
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
