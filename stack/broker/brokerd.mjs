#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker daemon. Run it as the broker uid, never as the gateway's.
//
//   BROKER_AUDIT_DB        /var/lib/gas-broker/audit.db   the ledger; only this process writes it
//   BROKER_GATEWAY_SOCKET  /run/gas-broker/gateway.sock   (group: the gateway's)
//   BROKER_HELPER_SOCKET   /run/gas-broker/helper.sock    (group: the sandbox helper's)
//   BROKER_PROXY_SOCKET    /run/gas-broker/proxy.sock     (group: the credential proxy's and file hop's)
//   BROKER_GATEWAY_GID, BROKER_HELPER_GID, BROKER_PROXY_GID   group of each socket
//   BROKER_RECEIPT_TTL_S   900   a receipt not redeemed by then is refused
//   GATEWAY_UID            refuse to start under this uid
//   AXIS_POLICY_DIR, AXIS_POLICY   the envelope policies with their pins, and
//                          the default policy: the same files the gateway uses
//   AXIS_CATALOG           the catalog, pin-checked at start; turn and catalog
//                          leases are minted from its rows, never the gateway's
//   GAS_AUTHORITY_MANIFEST, GAS_AUTHORITY_ANCHORS   the signed manifest of the
//                          catalog and policies, and the keys it must be signed
//                          with; required in production. A version below one
//                          this ledger accepted before is refused.

import { startBroker } from "./server.js";
import { DEFAULT_RECEIPT_TTL_S } from "./checks.js";

const env = process.env;
const gid = (v) => (String(v ?? "").trim() === "" ? null : Number(v));
const gatewayUid = String(env.GATEWAY_UID || "").trim();
if (gatewayUid && typeof process.getuid === "function" && process.getuid() === Number(gatewayUid)) {
  console.error("[broker] refusing to run as the gateway's uid");
  process.exit(2);
}

const ttl = Number(env.BROKER_RECEIPT_TTL_S || DEFAULT_RECEIPT_TTL_S);
const broker = await startBroker({
  dbPath: env.BROKER_AUDIT_DB || "/var/lib/gas-broker/audit.db",
  gatewaySocket: env.BROKER_GATEWAY_SOCKET || "/run/gas-broker/gateway.sock",
  helperSocket: env.BROKER_HELPER_SOCKET || "/run/gas-broker/helper.sock",
  proxySocket: env.BROKER_PROXY_SOCKET || "/run/gas-broker/proxy.sock",
  gatewayGid: gid(env.BROKER_GATEWAY_GID),
  helperGid: gid(env.BROKER_HELPER_GID),
  proxyGid: gid(env.BROKER_PROXY_GID),
  env,
  receiptTtlS: Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_RECEIPT_TTL_S,
  log: (...a) => console.error("[broker]", ...a),
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => broker.close().then(() => process.exit(0)));
}
