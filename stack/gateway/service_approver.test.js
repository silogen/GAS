// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A service's approval at the approver: its id, command and env shown whole,
// submitted on the gateway socket and decided on the admin socket.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { startApprover } from "../approver/server.js";
import { readLines, requestOnce, send } from "../approver/protocol.js";

const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);

async function waitFor(pred, ms = 2000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

test("a service approval: its id, whole command and env, approved on the admin socket; one not shown whole is refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "service-approver-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
  const approver = await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 30 });
  const socket = net.connect(sockets.gateway);
  try {
    await once(socket, "connect");
    const messages = [];
    readLines(socket, (m) => messages.push(m));
    const request = {
      kind: "service",
      session: "s1",
      turn: 2,
      service_id: "web",
      command: "gunicorn --bind unix:$GAS_SERVICE_SOCKET app:app",
      env: { APP_MODE: "dev" },
      lease_id: "L-turn",
    };
    send(socket, { op: "request", approval: { ...request, approval_id: "v1" } });
    await waitFor(() => approver.pending.size === 1);
    const [held] = (await requestOnce(sockets.admin, { op: "list" })).pending;
    assert.deepEqual([held.kind, held.service_id, held.command, held.lease_id], ["service", "web", request.command, "L-turn"]);
    assert.deepEqual(held.env, { APP_MODE: "dev" });
    assert.equal((await requestOnce(sockets.admin, { op: "approve", approval_id: "v1", approver: "bob" })).type, "ok");
    await waitFor(() => messages.some((m) => m.type === "decision"));
    assert.equal(messages.find((m) => m.type === "decision").decision, "approved");

    for (const [id, bad] of [
      ["v2", { command: "" }],
      ["v3", { command: "x".repeat(4097) }],
      ["v4", { service_id: "../web" }],
      ["v5", { env: { "not a name": "x" } }],
      ["v6", { env: Object.fromEntries(Array.from({ length: 17 }, (_, i) => [`K${i}`, "v"])) }],
      ["v7", { env: ["APP_MODE=dev"] }],
    ]) {
      send(socket, { op: "request", approval: { ...request, ...bad, approval_id: id } });
    }
    await waitFor(() => messages.filter((m) => m.type === "error").length === 6);
    assert.equal(approver.pending.size, 0, "a service not shown whole is refused, not held");
  } finally {
    socket.destroy();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
});
