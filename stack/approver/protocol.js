// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Line-delimited JSON over a local socket, shared by the approver service,
// the gateway's approval client, and the gas-approve CLI.

import net from "node:net";

const MAX_LINE = 64 * 1024;

// An approval releases the catalog rows its labels name, so the labels are
// shown whole: a request with more, or with one longer, is refused, never cut.
export const APPROVAL_LABELS = 8;
export const LABEL_CHARS = 64;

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
