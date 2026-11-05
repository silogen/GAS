#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Stamp axis.session_start when H0 aborts so an empty DB is not evidence.
// Does not set attestation.chokepoint=verified. D0 still owns that field.
// With GAS_BROKER_SOCKET set, the event goes to the broker process's ledger.

import { brokerLedgerFromEnv } from "../broker/client.js";
import {
  SqliteEventSink,
  buildSessionStart,
} from "../gateway/tool_plane/sqlite_events.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { resolveChokepoint } from "../gateway/tool_plane/chokepoint.js";
import { isProduction } from "../shared/gas_profile.js";

const reason = process.argv[2] || "mismatch";
const dbPath = process.env.AUDIT_DB || "./audit.db";
const identity = new SessionIdentity(process.env);
const sink =
  brokerLedgerFromEnv(process.env, { production: isProduction(process.env) }) ?? new SqliteEventSink({ dbPath });
const ledger = sink.health().target;
if (!sink.ok()) {
  console.error(`[policy-digest] cannot write session_start: ledger unavailable (${ledger})`);
  process.exit(1);
}
const extra = {
  policy_digest: process.env.POLICY_DIGEST_ACTUAL || null,
  expected_policy_digest: process.env.EXPECTED_POLICY_DIGEST || null,
  policy_digest_match: false,
  policy_digest_reason: reason,
};
const chokepoint = resolveChokepoint(process.env);
if (chokepoint) extra.chokepoint = chokepoint;
sink.emit(buildSessionStart(identity, extra));
const recorded = sink.ok();
sink.close();
if (!recorded) {
  console.error(`[policy-digest] session_start not recorded (${ledger})`);
  process.exit(1);
}
console.error(
  `[policy-digest] wrote axis.session_start policy_digest_match=false reason=${reason} session=${identity.session}`,
);
