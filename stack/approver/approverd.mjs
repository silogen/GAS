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
//   APPROVER_REQUESTER_SOCKET  /run/gas-approver/requester.sock: the developer answers
//                            their session's questions and decides its plans (gas-ask);
//                            unset, there is none. Linux only: the kernel names who asks
//   APPROVER_REQUESTER_GID   group of the requester socket (the session door's)
//   APPROVER_SELF_APPROVE    off (default), ExecuteLocal or WriteCapable: the most a
//                            developer may approve for their own session's plan;
//                            catalog: what a row that says approver: self holds or
//                            plans, up to that row's envelope (server.js selfApprovable)
//   GATEWAY_UID              refuse to start under this uid, and never a requester
//   GAS_PEERCRED_BIN         the helper that reads an admin connection's uid from the
//                            kernel; without it, one is built in a private directory
//   APPROVER_BROKER_SOCKET   /run/gas-broker/approver.sock: the broker's approver
//                            socket. A turn is approved only once the broker has
//                            recorded it there; the broker mints the approved
//                            lease against that record, not the gateway's word
//   GAS_BROKER_UID           the broker's uid; the socket must be its
//   GAS_PROFILE=production   both of the above are required
//
// On Linux the kernel names each approver, and nobody approves their own
// request. Windows' named pipes carry no peer credentials, and gas.ps1 runs
// the approver as the desk user: there the approver is the name gas-approve
// sends, recorded as claimed.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { brokerApprovalRecorderFromEnv, brokerRowsFromEnv } from "../broker/client.js";
import { peercredHelper, readPeerCred } from "../shared/peercred.js";
import { gasProfile } from "../shared/profile_env.js";
import { SELF_APPROVE, startApprover } from "./server.js";

const env = process.env;
const gid = (v) => (String(v ?? "").trim() === "" ? null : Number(v));
const gatewayUid = String(env.GATEWAY_UID || "").trim();
if (gatewayUid && typeof process.getuid === "function" && process.getuid() === Number(gatewayUid)) {
  console.error("[approver] refusing to run as the gateway's uid");
  process.exit(2);
}

let profile;
try {
  profile = gasProfile(env);
} catch (e) {
  console.error(`[approver] FAIL: ${e.message}`);
  process.exit(2);
}
console.error(`[approver] profile=${profile}`);

let readPeer = null;
if (process.platform === "linux") {
  let bin;
  try {
    const pinned = String(env.GAS_PEERCRED_BIN || "").trim();
    bin = peercredHelper(env, pinned ? undefined : mkdtempSync(join(tmpdir(), "gas-approver-")));
  } catch (e) {
    console.error(`[approver] FAIL: no way to read who asks on the admin socket (${e.message}); set GAS_PEERCRED_BIN`);
    process.exit(2);
  }
  readPeer = (socket) => readPeerCred(socket, bin);
}

const requesterSocket = String(env.APPROVER_REQUESTER_SOCKET || "").trim() || null;
if (requesterSocket && !readPeer) {
  console.error("[approver] FAIL: APPROVER_REQUESTER_SOCKET needs the kernel to name who asks, which only Linux does here");
  process.exit(2);
}
const selfApprove = String(env.APPROVER_SELF_APPROVE || "off").trim();
if (!SELF_APPROVE.includes(selfApprove)) {
  console.error(`[approver] FAIL: APPROVER_SELF_APPROVE is ${SELF_APPROVE.join(", ")}, not ${selfApprove}`);
  process.exit(2);
}

let recordApproval;
let rowAuthority;
try {
  recordApproval = brokerApprovalRecorderFromEnv(env, { production: profile === "production" });
  rowAuthority = brokerRowsFromEnv(env, { production: profile === "production" });
} catch (e) {
  console.error(`[approver] FAIL: ${e.message}`);
  process.exit(2);
}

const timeoutS = Number(env.APPROVER_TIMEOUT_S || 600);
const approver = await startApprover({
  gatewaySocket: env.APPROVER_GATEWAY_SOCKET || "/run/gas-approver/gateway.sock",
  adminSocket: env.APPROVER_ADMIN_SOCKET || "/run/gas-approver/admin.sock",
  gatewayGid: gid(env.APPROVER_GATEWAY_GID),
  adminGid: gid(env.APPROVER_ADMIN_GID),
  requesterSocket,
  requesterGid: gid(env.APPROVER_REQUESTER_GID),
  selfApprove,
  profile,
  gatewayUid: gatewayUid ? Number(gatewayUid) : null,
  timeoutS: Number.isFinite(timeoutS) && timeoutS > 0 ? timeoutS : 600,
  logPath: env.APPROVER_LOG || "/var/log/gas-approver/decisions.jsonl",
  readPeer,
  recordApproval,
  rowAuthority,
  log: (...a) => console.error("[approver]", ...a),
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => approver.close().then(() => process.exit(0)));
}
