#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker daemon. Run it as the broker uid, never as the gateway's.
//
//   BROKER_AUDIT_DB        /var/lib/gas-broker/audit.db   the ledger; only this process writes it
//   BROKER_GATEWAY_SOCKET  /run/gas-broker/gateway.sock   (group: the gateway's)
//   BROKER_HELPER_SOCKET   /run/gas-broker/helper.sock    (group: the sandbox helper's)
//   BROKER_PROXY_SOCKET    /run/gas-broker/proxy.sock     (group: the credential proxy's; under GAS_LAYOUT=user also the file, SQL and mail appliers')
//   BROKER_APPROVER_SOCKET (unset)  e.g. /run/gas-broker/approver.sock (group: the approver's).
//                          The approver records the turns it approves here; with
//                          it, or in production, a turn or catalog lease needing
//                          approval mints only against that record
//   BROKER_GATEWAY_GID, BROKER_HELPER_GID, BROKER_PROXY_GID, BROKER_APPROVER_GID   group of each socket
//   BROKER_RECEIPT_TTL_S   900   a receipt not redeemed by then is refused
//   GATEWAY_UID            refuse to start under this uid
//   GAS_LAYOUT             system (default): refuse to start where another account
//                          could change GAS code, the ledger or its key, or reach a
//                          socket it is not for (shared/gas_layout.js); user: a run
//                          from a checkout, with a warning
//   AXIS_POLICY_DIR, AXIS_POLICY   the envelope policies with their pins, and
//                          the default policy: the same files the gateway uses
//   AXIS_CATALOG           the catalog, pin-checked at start; turn and catalog
//                          leases are minted from its rows, never the gateway's
//   GAS_AUTHORITY_MANIFEST, GAS_AUTHORITY_ANCHORS   the signed manifest of the
//                          catalog and policies, and the keys it must be signed
//                          with; required in production. A version below one
//                          this ledger accepted before is refused.
//   LEDGER_SIGNER, LEDGER_TPM_*, LEDGER_WITNESS_URL, LEDGER_WITNESS_PUBKEY_FILE,
//   LEDGER_SNAPSHOT_DIR, ... the ledger's checkpoints and witness
//                          (gateway/run_unified.sh lists them; production
//                          requires the TPM signer and a witness)
//
// SIGUSR2 (the systemd sleep hook) writes a suspend checkpoint, so the
// witness reads the silence that follows as expected.

import { startBroker } from "./server.js";
import { DEFAULT_RECEIPT_TTL_S } from "./checks.js";
import { brokerLayoutProblems, enforceLayout } from "../shared/gas_layout.js";

const env = {
  ...process.env,
  BROKER_AUDIT_DB: process.env.BROKER_AUDIT_DB || "/var/lib/gas-broker/audit.db",
  BROKER_GATEWAY_SOCKET: process.env.BROKER_GATEWAY_SOCKET || "/run/gas-broker/gateway.sock",
  BROKER_HELPER_SOCKET: process.env.BROKER_HELPER_SOCKET || "/run/gas-broker/helper.sock",
  BROKER_PROXY_SOCKET: process.env.BROKER_PROXY_SOCKET || "/run/gas-broker/proxy.sock",
};
const gid = (v) => (String(v ?? "").trim() === "" ? null : Number(v));
const gatewayUid = String(env.GATEWAY_UID || "").trim();
if (gatewayUid && typeof process.getuid === "function" && process.getuid() === Number(gatewayUid)) {
  console.error("[broker] refusing to run as the gateway's uid");
  process.exit(2);
}
try {
  enforceLayout({ env, component: "broker", checks: brokerLayoutProblems, exposes: "change GAS code and write the ledger" });
} catch (e) {
  console.error(e.message || e);
  process.exit(2);
}

const ttl = Number(env.BROKER_RECEIPT_TTL_S || DEFAULT_RECEIPT_TTL_S);
const log = (...a) => console.error("[broker]", ...a);
let broker;
try {
  broker = await startBroker({
    dbPath: env.BROKER_AUDIT_DB,
    gatewaySocket: env.BROKER_GATEWAY_SOCKET,
    helperSocket: env.BROKER_HELPER_SOCKET,
    proxySocket: env.BROKER_PROXY_SOCKET,
    approverSocket: String(env.BROKER_APPROVER_SOCKET || "").trim() || null,
    gatewayGid: gid(env.BROKER_GATEWAY_GID),
    helperGid: gid(env.BROKER_HELPER_GID),
    proxyGid: gid(env.BROKER_PROXY_GID),
    approverGid: gid(env.BROKER_APPROVER_GID),
    env,
    receiptTtlS: Number.isFinite(ttl) && ttl > 0 ? ttl : DEFAULT_RECEIPT_TTL_S,
    log,
  });
} catch (e) {
  log(`refusing to start: ${e.message || e}`);
  process.exit(1);
}

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => broker.close().then(() => process.exit(0)));
}
if (process.platform !== "win32") {
  process.on("SIGUSR2", () => {
    broker.checkpointer?.tick("suspend").catch((e) => log(`ledger suspend: ${e.message || e}`));
  });
}
