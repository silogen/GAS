// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Worker half of client.js's SyncChannel: owns the broker socket, writes the
// requests the gateway thread posts, and hands each reply back through the
// port before bumping the shared counter the gateway thread waits on.

import net from "node:net";
import { workerData } from "node:worker_threads";

import { MAX_LINE } from "./protocol.js";

const { socketPath, signal, port } = workerData;

let socket = null;
let connected = false;
let buf = "";
const queued = [];
const inflight = new Set();

function deliver(reply) {
  port.postMessage(reply);
  Atomics.add(signal, 0, 1);
  Atomics.notify(signal, 0);
}

function failInflight(error) {
  for (const id of inflight) deliver({ id, ok: false, error });
  inflight.clear();
  queued.length = 0;
}

function connect() {
  connected = false;
  buf = "";
  const s = net.createConnection(socketPath);
  socket = s;
  s.setEncoding("utf8");
  s.on("connect", () => {
    connected = true;
    for (const line of queued.splice(0)) s.write(line);
  });
  s.on("data", (chunk) => {
    buf += chunk;
    if (buf.length > MAX_LINE && !buf.includes("\n")) {
      s.destroy();
      return;
    }
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let reply;
      try {
        reply = JSON.parse(line);
      } catch {
        s.destroy();
        return;
      }
      if (!inflight.delete(reply?.id)) continue;
      deliver(reply);
    }
  });
  s.on("error", () => {});
  s.on("close", () => {
    if (socket === s) {
      socket = null;
      connected = false;
    }
    failInflight("broker_unavailable");
  });
}

port.on("message", ({ id, msg }) => {
  inflight.add(id);
  const line = `${JSON.stringify({ ...msg, id })}\n`;
  if (!socket) connect();
  if (connected) socket.write(line);
  else queued.push(line);
});
