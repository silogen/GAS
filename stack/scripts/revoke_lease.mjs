#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Apply revoke(lease_id) on an existing AUDIT_DB. Used by d4_live_axis.sh
// after two real mcp_probe / AXIS runs. Does not talk to Claude. Does not
// set ATTESTATION_CHOKEPOINT=verified.

import { SqliteEventSink } from "../axis_mcp_connector/src/sqlite_events.js";
import { LEASE_OP, LEASE_STATE } from "../shared/lease_authority.js";

const dbPath = process.argv[2];
const leaseId = process.argv[3];
if (!dbPath || !leaseId) {
  console.error("usage: node revoke_lease.mjs <audit.db> <lease_id>");
  process.exit(2);
}

const sink = new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error(`[revoke] FATAL: cannot open ${dbPath}`);
  process.exit(1);
}

const command_id = `revoke:${leaseId}:${Date.now()}`;
const result = sink.applyLeaseCommand({
  command_id,
  op: LEASE_OP.revoke,
  lease_id: leaseId,
});
sink.close();

if (!result.ok || result.lease?.state !== LEASE_STATE.DRAINING) {
  console.error(
    `[revoke] FATAL: revoke(${leaseId}) failed code=${result.code} state=${result.lease?.state || "none"}`,
  );
  process.exit(1);
}

console.log(`[revoke] OK ${leaseId} -> ${result.lease.state} command_id=${command_id}`);
