// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { parentPort, workerData } from "node:worker_threads";

import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";

const { op, dbPath, grant, lease_id, command_id } = workerData;
const sink = new SqliteEventSink({ dbPath });
try {
  if (op === "revoke") {
    const r = sink.applyLeaseCommand({
      command_id,
      op: LEASE_OP.revoke,
      lease_id,
    });
    parentPort.postMessage({
      op,
      ok: r.ok,
      code: r.code,
      state: r.lease?.state ?? null,
    });
  } else {
    const r = sink.recordPublishGrant(grant);
    parentPort.postMessage({
      op,
      ok: r.ok,
      reason: r.reason,
      grant: r.grant,
    });
  }
} finally {
  sink.close();
}
