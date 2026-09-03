#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Emit one axis.session_start with attestation.chokepoint (and gating_attested).
// Usage:
//   node emit_gating_session_start.mjs true|false|verified|failed|skipped
// Honors AUDIT_DB / AXIS_SESSION / AXIS_* identity env like the connector.

import {
  SqliteEventSink,
  buildSessionStart,
} from "../axis_mcp_connector/src/sqlite_events.js";
import { SessionIdentity } from "../axis_mcp_connector/src/identity.js";
import { parseChokepointArg, CHOKEPOINT } from "../axis_mcp_connector/src/chokepoint.js";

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
const sink = new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error(`[gating] cannot write session_start: AUDIT_DB unwritable (${dbPath})`);
  process.exit(1);
}
const extra = { chokepoint };
if (gating_attested !== undefined) extra.gating_attested = gating_attested;
sink.emit(buildSessionStart(identity, extra));
sink.close();
console.error(
  `[gating] wrote axis.session_start chokepoint=${chokepoint} gating_attested=${gating_attested} session=${identity.session}`,
);
