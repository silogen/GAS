#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The approver daemon. Run it as the approver uid, never as the gateway's.
//
//   APPROVER_GATEWAY_SOCKET  /run/gas-approver/gateway.sock  (group: the gateway's)
//   APPROVER_ADMIN_SOCKET    /run/gas-approver/admin.sock    (group: approvers)
//   APPROVER_TIMEOUT_S       600   a held turn not decided by then is expired
//   APPROVER_LOG             /var/log/gas-approver/decisions.jsonl
//   APPROVER_GATEWAY_GID     group of the gateway socket (the gateway's group)
//   APPROVER_ADMIN_GID       group of the admin socket (approvers; never the gateway user)
//   GATEWAY_UID              refuse to start under this uid

import { startApprover } from "./server.js";

const env = process.env;
const gid = (v) => (String(v ?? "").trim() === "" ? null : Number(v));
const gatewayUid = String(env.GATEWAY_UID || "").trim();
if (gatewayUid && typeof process.getuid === "function" && process.getuid() === Number(gatewayUid)) {
  console.error("[approver] refusing to run as the gateway's uid");
  process.exit(2);
}

const timeoutS = Number(env.APPROVER_TIMEOUT_S || 600);
const approver = await startApprover({
  gatewaySocket: env.APPROVER_GATEWAY_SOCKET || "/run/gas-approver/gateway.sock",
  adminSocket: env.APPROVER_ADMIN_SOCKET || "/run/gas-approver/admin.sock",
  gatewayGid: gid(env.APPROVER_GATEWAY_GID),
  adminGid: gid(env.APPROVER_ADMIN_GID),
  timeoutS: Number.isFinite(timeoutS) && timeoutS > 0 ? timeoutS : 600,
  logPath: env.APPROVER_LOG || "/var/log/gas-approver/decisions.jsonl",
  log: (...a) => console.error("[approver]", ...a),
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => approver.close().then(() => process.exit(0)));
}
