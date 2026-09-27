#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sub-demo, not a bench run: flask-5014 is one broker root. No Claude, no Halo.
// AXIS_TASK stays unset. file.read is not minted.

import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import { SessionIdentity } from "../axis_mcp_connector/src/identity.js";
import { JsonlFallbackSink } from "../axis_mcp_connector/src/fallback_sink.js";
import { handleRun } from "../axis_mcp_connector/src/run_handler.js";
import { runCatalogAdmit } from "../axis_mcp_connector/src/catalog_session.js";
import { SqliteEventSink } from "../axis_mcp_connector/src/sqlite_events.js";
import {
  FLASK_5014,
  assertSwebenchOneLeaseEnv,
  defaultFlaskInstancePath,
  instanceIdOf,
  swebenchConnectorEnv,
  uniqueLeaseIds,
} from "../shared/swebench_lease.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../axis_mcp_connector/package.json"));
const Database = require("better-sqlite3");

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  stdoutRaw: "",
  timedOut: false,
  durationMs: 5,
});

async function main() {
  const record = JSON.parse(await readFile(defaultFlaskInstancePath(), "utf8"));
  if (instanceIdOf(record) !== FLASK_5014) {
    throw new Error(`expected ${FLASK_5014}`);
  }

  const dir = await mkdtemp(join(tmpdir(), "swe-one-lease-poster-"));
  const dbPath = join(dir, "audit.db");
  const workspace = join(dir, "flask-5014");
  const env = swebenchConnectorEnv({
    workspace,
    auditDb: dbPath,
    session: "cc-swe-func",
    user: "alice",
  });
  assertSwebenchOneLeaseEnv(env);

  const sink = new SqliteEventSink({ dbPath });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const identity = new SessionIdentity(env);
  const catalog = await runCatalogAdmit({ sink, identity, env });
  if (!catalog.skipped || catalog.reason !== "no_AXIS_TASK") {
    throw new Error("SWE-bench must skip Jev (no AXIS_TASK)");
  }

  const first = await handleRun({
    command: "echo inspect",
    identity,
    seq: 0,
    sink,
    fallback,
    env: { AUDIT_REQUIRED: "1" },
    exec: okExec,
  });
  const second = await handleRun({
    command: "echo patch",
    identity,
    seq: 1,
    sink,
    fallback,
    env: { AUDIT_REQUIRED: "1" },
    exec: okExec,
  });
  if (!first.ran || !second.ran) throw new Error("both steps must admit");
  if (first.receipt.lease_id !== second.receipt.lease_id) {
    throw new Error("flask-5014 reminted a second lease");
  }
  if (first.receipt.handle_id === second.receipt.handle_id) {
    throw new Error("two runs must not share handle_id");
  }

  const db = new Database(dbPath, { readonly: true });
  const leases = db.prepare("SELECT lease_id, parent_lease_id FROM leases").all();
  if (leases.length !== 1 || leases[0].parent_lease_id != null) {
    throw new Error("SWE-bench must be exactly one root");
  }
  const events = db
    .prepare(
      "SELECT json_extract(data, '$.lease_id') AS lease_id FROM events WHERE event IN ('axis.toolcall.intent', 'axis.toolcall')",
    )
    .all();
  if (uniqueLeaseIds(events).join(",") !== first.receipt.lease_id) {
    throw new Error("toolcalls must share the one lease");
  }
  db.close();
  sink.close();
  await rm(dir, { recursive: true, force: true });

  console.log("swebench one-lease poster: PASS");
  console.log(`  instance: ${FLASK_5014}`);
  console.log(`  lease_id: ${first.receipt.lease_id}`);
  console.log("  AXIS_TASK: unset (not catalog children)");
  console.log("  file.read: not minted");
}

main().catch((e) => {
  console.error("swebench one-lease poster: FAIL", e.message || e);
  process.exit(1);
});
