// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of the approver: submit a held turn on the approver's
// gateway socket and wait for its decision; hear stops, holds and unholds
// for this session.
// The gateway never approves anything itself. If the approver is unreachable,
// a held turn stays held (decision "unavailable").

import net from "node:net";
import { statSync } from "node:fs";

import { readLines, send } from "../approver/protocol.js";

export class ApprovalClient {
  #socketPath;
  #connect;
  #log;
  #socket = null;
  #waiting = new Map();
  #queued = new Map();
  #stopHandlers = [];
  #holdHandlers = [];

  constructor({ socketPath, connect = (p) => net.createConnection(p), log = () => {} }) {
    this.#socketPath = socketPath;
    this.#connect = connect;
    this.#log = log;
  }

  /** Open the connection now so stops are heard before the first held turn. */
  start() {
    this.#ensure();
    return this;
  }

  /** fn(msg, answer): answer({ held, revoked, no_work? }) tells the approver,
   *  on the connection the stop came on, whether this gateway held its
   *  session, or had it with no work yet (no_work). */
  onStop(fn) {
    this.#stopHandlers.push(fn);
  }

  /** fn(msg, answer) for a hold or an unhold (msg.type): answer({ held,
   *  applied, outcome?, no_work? }) tells the approver whether this gateway
   *  had the session and whether the hold took (or was lifted). */
  onHold(fn) {
    this.#holdHandlers.push(fn);
  }

  /** Resolves with the approver's decision message, or {decision:"unavailable"}.
   *  `pages`, a turn's changed files page by page (gateway/work_changes.js
   *  changesPages), follow the request on the same connection. `onQueued`
   *  hears the approver's queued answer: when it expires, and whether its
   *  requester may approve it (self_approvable). */
  request(approval, { pages = [], onQueued = null } = {}) {
    return new Promise((resolve) => {
      this.#waiting.set(approval.approval_id, resolve);
      if (onQueued) this.#queued.set(approval.approval_id, onQueued);
      const socket = this.#ensure();
      if (!socket || !send(socket, { op: "request", approval })) {
        this.#settle(approval.approval_id, { decision: "unavailable", reason: "approver unreachable" });
        return;
      }
      for (const page of pages) send(socket, { op: "changes_page", approval_id: approval.approval_id, ...page });
    });
  }

  /** Tells the approver what came of a decision's clear_taint:
   *  { cleared: true } or { cleared: false, why }. */
  report(approvalId, clearTaint) {
    const socket = this.#socket;
    if (socket && !socket.destroyed) send(socket, { op: "applied", approval_id: approvalId, clear_taint: clearTaint });
  }

  close() {
    this.#socket?.destroy();
    this.#socket = null;
  }

  #settle(id, msg) {
    const resolve = this.#waiting.get(id);
    if (!resolve) return;
    this.#waiting.delete(id);
    this.#queued.delete(id);
    resolve(msg);
  }

  #ensure() {
    if (this.#socket && !this.#socket.destroyed) return this.#socket;
    let socket;
    try {
      socket = this.#connect(this.#socketPath);
    } catch (e) {
      this.#log(`approver connect: ${e.message}`);
      return null;
    }
    this.#socket = socket;
    socket.on("error", (e) => this.#log(`approver socket: ${e.message}`));
    socket.on("close", () => {
      if (this.#socket === socket) this.#socket = null;
      for (const id of [...this.#waiting.keys()]) {
        this.#settle(id, { decision: "unavailable", reason: "approver connection closed" });
      }
    });
    readLines(socket, (msg) => {
      if (msg.type === "queued") this.#queued.get(msg.approval_id)?.(msg);
      else if (msg.type === "decision") this.#settle(msg.approval_id, msg);
      else if (msg.type === "error" && msg.approval_id) this.#settle(msg.approval_id, { decision: "unavailable", reason: msg.error });
      else if (msg.type === "stop") {
        const answer = (report) => {
          if (typeof msg.stop_id === "string") send(socket, { op: "stopped", stop_id: msg.stop_id, held: report.held, revoked: report.revoked, no_work: report.no_work === true });
        };
        for (const fn of this.#stopHandlers) fn(msg, answer);
      } else if (msg.type === "hold" || msg.type === "unhold") {
        const answer = (report) => {
          if (typeof msg.hold_id !== "string") return;
          send(socket, {
            op: "holding",
            hold_id: msg.hold_id,
            held: report.held === true,
            applied: report.applied === true,
            outcome: report.outcome ?? null,
            no_work: report.no_work === true,
          });
        };
        for (const fn of this.#holdHandlers) fn(msg, answer);
      }
    });
    return socket;
  }
}

/**
 * APPROVER_GATEWAY_SOCKET unset: null (held turns stay held). In production the
 * socket must be owned by another uid, so the gateway cannot be its own approver.
 */
export function approvalClientFromEnv(env, { production = false, log = () => {}, getuid = process.getuid } = {}) {
  const socketPath = String(env.APPROVER_GATEWAY_SOCKET || "").trim();
  if (!socketPath) return null;
  if (production && typeof getuid === "function") {
    let owner;
    try {
      owner = statSync(socketPath).uid;
    } catch (e) {
      throw new Error(`APPROVER_GATEWAY_SOCKET ${socketPath}: ${e.message}`);
    }
    if (owner === getuid()) {
      throw new Error(`APPROVER_GATEWAY_SOCKET ${socketPath} is owned by the gateway's uid; run the approver as its own user`);
    }
  }
  return new ApprovalClient({ socketPath, log }).start();
}
