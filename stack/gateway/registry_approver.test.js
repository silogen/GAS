// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The registry hop's amber at the approver: the whole list, each package
// with its class and reason, submitted on the gateway socket and decided on
// the admin socket.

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

test("a packages approval: the whole list with each package's class and reason, approved on the admin socket", async () => {
  const dir = await mkdtemp(join(tmpdir(), "registry-approver-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
  const approver = await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 30 });
  const socket = net.connect(sockets.gateway);
  try {
    await once(socket, "connect");
    const messages = [];
    readLines(socket, (m) => messages.push(m));
    const packages = [
      { name: "requests==2.34.2", class: "green", why: "in the catalog's list", required_by: null },
      { name: "idna==3.20", class: "amber", why: "not in the catalog's list", required_by: "requests==2.34.2" },
    ];
    const request = { kind: "packages", session: "s1", turn: 1, registry: "pypi", stage: "resolved", packages };
    send(socket, { op: "request", approval: { ...request, approval_id: "p1" } });
    await waitFor(() => approver.pending.size === 1);
    const [held] = (await requestOnce(sockets.admin, { op: "list" })).pending;
    assert.deepEqual([held.kind, held.registry, held.stage], ["packages", "pypi", "resolved"]);
    assert.deepEqual(held.packages, packages);
    assert.equal((await requestOnce(sockets.admin, { op: "approve", approval_id: "p1", approver: "bob" })).type, "ok");
    await waitFor(() => messages.some((m) => m.type === "decision"));
    assert.deepEqual(
      (({ decision, approver: who }) => [decision, who])(messages.find((m) => m.type === "decision")),
      ["approved", "bob"],
    );

    send(socket, { op: "request", approval: { ...request, approval_id: "s1", registry: "npm", stage: "scripts", packages: [{ name: "esbuild", class: "amber", why: "runs an install script" }] } });
    await waitFor(() => approver.pending.size === 1);
    const [scripts] = (await requestOnce(sockets.admin, { op: "list" })).pending;
    assert.deepEqual([scripts.registry, scripts.stage, scripts.packages[0].name], ["npm", "scripts", "esbuild"], "an npm install script waits for the approver like any stage");
    assert.equal((await requestOnce(sockets.admin, { op: "deny", approval_id: "s1", approver: "bob" })).type, "ok");
    await waitFor(() => approver.pending.size === 0);

    send(socket, { op: "request", approval: { ...request, approval_id: "p2", packages: [] } });
    send(socket, { op: "request", approval: { ...request, approval_id: "p3", stage: "whenever" } });
    send(socket, { op: "request", approval: { ...request, approval_id: "p4", packages: [{ class: "amber" }] } });
    await waitFor(() => messages.filter((m) => m.type === "error").length === 3);
    assert.equal(approver.pending.size, 0, "a list that is empty, has no stage, or a nameless entry is refused, not shown");
  } finally {
    socket.destroy();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
});
