// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Line-delimited JSON over a local socket, shared by the approver service,
// the gateway's approval client, and the gas-approve CLI.

import net from "node:net";

const MAX_LINE = 64 * 1024;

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

/** One request, one reply. Used by the CLI on the admin socket. */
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
    readLines(socket, (reply) => {
      clearTimeout(timer);
      socket.end();
      resolve(reply);
    });
  });
}
