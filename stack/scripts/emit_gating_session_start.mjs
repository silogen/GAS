#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Emit one axis.session_start with attestation.chokepoint (and gating_attested).
// Usage:
//   node emit_gating_session_start.mjs true|false|verified|failed|skipped
// Honors AUDIT_DB / AXIS_SESSION / AXIS_* identity env like the connector, and
// GAS_BROKER_SOCKET: set, the event goes to the broker process's ledger.

import { brokerLedgerFromEnv } from "../broker/client.js";
import {
  SqliteEventSink,
  buildSessionStart,
} from "../gateway/tool_plane/sqlite_events.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { parseChokepointArg, CHOKEPOINT } from "../gateway/tool_plane/chokepoint.js";
import { isProduction } from "../shared/gas_profile.js";

const flag = process.argv[2];
const chokepoint = parseChokepointArg(flag);
if (!chokepoint) {
  console.error(
    "usage: emit_gating_session_start.mjs true|false|verified|failed|skipped",
  );
  process.exit(2);
}
const gating_attested =
  chokepoint === CHOKEPOINT.verified
    ? true
    : chokepoint === CHOKEPOINT.failed
      ? false
      : undefined;
const dbPath = process.env.AUDIT_DB || "./audit.db";
const identity = new SessionIdentity(process.env);
const sink =
  brokerLedgerFromEnv(process.env, { production: isProduction(process.env) }) ?? new SqliteEventSink({ dbPath });
const ledger = sink.health().target;
if (!sink.ok()) {
  console.error(`[gating] cannot write session_start: ledger unavailable (${ledger})`);
  process.exit(1);
}
const extra = { chokepoint };
if (gating_attested !== undefined) extra.gating_attested = gating_attested;
sink.emit(buildSessionStart(identity, extra));
const recorded = sink.ok();
sink.close();
if (!recorded) {
  console.error(`[gating] session_start not recorded (${ledger})`);
  process.exit(1);
}
console.error(
  `[gating] wrote axis.session_start chokepoint=${chokepoint} gating_attested=${gating_attested} session=${identity.session}`,
);
