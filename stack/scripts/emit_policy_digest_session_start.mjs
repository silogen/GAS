#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Stamp axis.session_start when H0 aborts so an empty DB is not evidence.
// Does not set attestation.chokepoint=verified. D0 still owns that field.

import {
  SqliteEventSink,
  buildSessionStart,
} from "../axis_mcp_connector/src/sqlite_events.js";
import { SessionIdentity } from "../axis_mcp_connector/src/identity.js";
import { resolveChokepoint } from "../axis_mcp_connector/src/chokepoint.js";

const reason = process.argv[2] || "mismatch";
const dbPath = process.env.AUDIT_DB || "./audit.db";
const identity = new SessionIdentity(process.env);
const sink = new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error(`[policy-digest] cannot write session_start: AUDIT_DB unwritable (${dbPath})`);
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
sink.close();
console.error(
  `[policy-digest] wrote axis.session_start policy_digest_match=false reason=${reason} session=${identity.session}`,
);
