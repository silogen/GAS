#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Revoke a lease and every descendant (retireLeaseCone) on an existing
// AUDIT_DB. Used by d4_live_axis.sh after two real mcp_probe / AXIS runs.
// Does not talk to Claude. Does not set ATTESTATION_CHOKEPOINT=verified.
// With GAS_BROKER_SOCKET set, the broker process revokes them in its own
// ledger and <audit.db> is not opened, as for the gateway.

import { brokerLedgerFromEnv } from "../broker/client.js";
import { retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { isProduction } from "../shared/gas_profile.js";
import { LEASE_STATE } from "../shared/lease_authority.js";

const dbPath = process.argv[2];
const leaseId = process.argv[3];
if (!dbPath || !leaseId) {
  console.error("usage: node revoke_lease.mjs <audit.db> <lease_id>");
  process.exit(2);
}

const sink =
  brokerLedgerFromEnv(process.env, { production: isProduction(process.env) }) ?? new SqliteEventSink({ dbPath });
const ledger = sink.health().target;
if (!sink.ok()) {
  console.error(`[revoke] FATAL: cannot open ${ledger}`);
  process.exit(1);
}

const revoked = retireLeaseCone(sink, leaseId);
const state = sink.leases()?.get(leaseId)?.state ?? null;
sink.close();

if (!revoked.includes(leaseId) || state !== LEASE_STATE.DRAINING) {
  console.error(`[revoke] FATAL: revoke(${leaseId}) failed state=${state || "none"} ledger=${ledger}`);
  process.exit(1);
}

console.log(`[revoke] OK ${leaseId} -> ${state} leases_revoked=${revoked.length} ledger=${ledger}`);
