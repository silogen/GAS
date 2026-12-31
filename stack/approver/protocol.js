// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Line-delimited JSON over a local socket, shared by the approver service,
// the gateway's approval client, and the gas-approve CLI.

import { createHash } from "node:crypto";
import net from "node:net";
import { canonicalJson } from "../shared/canonical_json.js";

const MAX_LINE = 64 * 1024;

// The gateway and the approver independently bind the entire reviewed
// action, including its authority and the request it answers. Leave room on
// the wire for the request/response envelope. Never approve a prefix.
export function outsideCallDigest({ approval_id, session, turn, call }) {
  const text = (x) => typeof x === "string" && x.length > 0;
  const sha = (x) => text(x) && /^sha256:[0-9a-f]{64}$/.test(x);
  if (!text(approval_id) || approval_id.length > 128 || !text(session) || session.length > 256 || !Number.isSafeInteger(turn) ||
      !text(call?.server) || !text(call.tool) || call.offered !== `${call.server}__${call.tool}` ||
      !text(call.row) || !text(call.lease_id) || !sha(call.tool_digest) || !sha(call.catalog_digest) ||
      (call.tool_id !== undefined && !(text(call.tool_id) && call.tool_id.startsWith(`${call.offered}@`))) ||
      (call.row_digest !== undefined && !sha(call.row_digest)) ||
      (call.taint_ref !== undefined && call.taint_ref !== null && !(text(call.taint_ref) && call.taint_ref.length <= 128)) ||
      !call.args || typeof call.args !== "object" || Array.isArray(call.args) ||
      !["not_in_row", "destination_held"].includes(call.reason) ||
      !Array.isArray(call.destinations) || (call.reason === "destination_held" && !call.destinations.length) ||
      !call.destinations.every((d) => text(d?.arg) && text(d.value) && text(d.reason))) return null;
  try {
    const action = canonicalJson({ approval_id, session, turn, call });
    if (Buffer.byteLength(action) > MAX_LINE - 8192) return null;
    return `sha256:${createHash("sha256").update(action).digest("hex")}`;
  } catch {
    return null;
  }
}

// An approval releases the catalog rows its labels name, so the labels are
// shown whole: a request with more, or with one longer, is refused, never cut.
export const APPROVAL_LABELS = 8;
export const LABEL_CHARS = 64;

// A held turn's request in the user's own words, as the gateway saw them: shown
// to the developer it may be put to, never what is approved (that is the
// envelope and the rows). The approver's log keeps its digest.
export const ASKED_CHARS = 500;

/** Whether `labels` can be shown to an approver whole. */
export function labelsWhole(labels) {
  return Array.isArray(labels) && labels.length <= APPROVAL_LABELS && labels.every((l) => typeof l === "string" && l.length > 0 && l.length <= LABEL_CHARS);
}

/** Calls onMessage(obj) per JSON line. A line that is too long or not JSON closes the socket. */
export function readLines(socket, onMessage) {
  let buf = "";
  socket.setEncoding("utf8");
  socket.on("data", (chunk) => {
    buf += chunk;
    if (buf.length > MAX_LINE && !buf.includes("\n")) {
      socket.destroy();
      return;
    }
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        socket.destroy();
        return;
      }
      onMessage(msg);
    }
  });
}

export function send(socket, obj) {
  if (socket.destroyed || !socket.writable) return false;
  socket.write(`${JSON.stringify(obj)}\n`);
  return true;
}

/**
 * One request, one reply. Used by the CLI on the admin socket. A list comes
 * as list_item lines and a list_end; it resolves as {type:"list", pending}.
 */
export function requestOnce(socketPath, msg, { timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`no reply from ${socketPath} within ${timeoutMs} ms`));
    }, timeoutMs);
    socket.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    socket.on("connect", () => send(socket, msg));
    const listed = [];
    readLines(socket, (reply) => {
      if (reply?.type === "list_item") {
        listed.push(reply.approval);
        return;
      }
      clearTimeout(timer);
      socket.end();
      resolve(reply?.type === "list_end" ? { type: "list", pending: listed } : reply);
    });
  });
}
