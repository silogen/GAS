#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One reconnect against an existing harness dir. Not a grant.
// Unset AXIS_LEASE_ID → expect resume_unresolved.
// AXIS_LEASE_ID=<root> → expect the same lease_id and a run.

import { join } from "node:path";

import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";

const dir = process.env.HARNESS_DIR;
if (!dir) {
  console.error("set HARNESS_DIR");
  process.exit(1);
}

const dbPath = join(dir, "audit.db");
const sink = new SqliteEventSink({ dbPath });
const fallback = new JsonlFallbackSink({ filePath: join(dir, "reconnect.fallback.jsonl") });
const env = {
  AUDIT_DB: dbPath,
  AXIS_WORKSPACE: dir,
  AUDIT_REQUIRED: "1",
};
if (process.env.AXIS_LEASE_ID) env.AXIS_LEASE_ID = process.env.AXIS_LEASE_ID;
if (process.env.AXIS_NEW_WORK) env.AXIS_NEW_WORK = process.env.AXIS_NEW_WORK;

const out = await handleRun({
  command: "echo reconnect",
  identity: new SessionIdentity({
    AXIS_SESSION: process.env.AXIS_SESSION || `reconnect-${Date.now()}`,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "harness",
    ...env,
  }),
  seq: 0,
  sink,
  fallback,
  env,
  exec: async () => ({
    code: 0,
    stdout: "ok",
    stderr: "",
    stderrRaw: "",
    timedOut: false,
    durationMs: 1,
  }),
});
sink.close();

const reason = out.event?.admission?.reason ?? null;
const lease = out.receipt?.lease_id ?? null;
console.log(
  JSON.stringify(
    { ran: out.ran, reason, lease_id: lease, mcp: out.mcpText ?? null },
    null,
    2,
  ),
);
