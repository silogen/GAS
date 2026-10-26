// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { runCatalogAdmit } from "../catalog_session.js";
import { SqliteEventSink } from "../sqlite_events.js";
import {
  FLASK_5014,
  assertSwebenchOneLeaseEnv,
  defaultFlaskInstancePath,
  instanceIdOf,
  swebenchConnectorEnv,
  uniqueLeaseIds,
} from "../../../shared/swebench_lease.js";

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  timedOut: false,
  durationMs: 1,
});

test("flask-5014 instance_id is the task name, not a lease_id", async () => {
  const record = JSON.parse(await readFile(defaultFlaskInstancePath(), "utf8"));
  assert.equal(instanceIdOf(record), FLASK_5014);
  const env = swebenchConnectorEnv({
    workspace: "/tmp/flask-5014",
    auditDb: "/tmp/audit.db",
    session: "cc-swe-func",
    user: "alice",
  });
  assertSwebenchOneLeaseEnv(env);
  assert.equal(env.AXIS_WORKSPACE, "/tmp/flask-5014");
  assert.equal("AXIS_LEASE_ID" in env, false);
  assert.equal("AXIS_TASK" in env, false);
});

test("two mcp__run on flask-5014 share one broker root; no catalog children", async () => {
  const dir = await mkdtemp(join(tmpdir(), "swe-one-lease-"));
  const dbPath = join(dir, "audit.db");
  const workspace = join(dir, "flask-5014");
  try {
    const env = swebenchConnectorEnv({
      workspace,
      auditDb: dbPath,
      session: "cc-swe-func",
      user: "alice",
    });
    assertSwebenchOneLeaseEnv(env);
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = new SessionIdentity(env);
    assert.equal(id.lineage.lease_id, null);

    const catalog = await runCatalogAdmit({ sink, identity: id, env });
    assert.equal(catalog.skipped, true);
    assert.equal(catalog.reason, "no_AXIS_TASK");

    const first = await handleRun({
      command: "echo inspect",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    const second = await handleRun({
      command: "echo patch",
      identity: id,
      seq: 1,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(first.ran, true);
    assert.equal(second.ran, true);
    assert.equal(first.receipt.lease_id, second.receipt.lease_id);
    assert.notEqual(first.receipt.handle_id, second.receipt.handle_id);
    assert.equal(id.lineage.parent_lease_id, null);

    const db = new Database(dbPath, { readonly: true });
    const leases = db.prepare("SELECT lease_id, parent_lease_id FROM leases").all();
    assert.equal(leases.length, 1);
    assert.equal(leases[0].parent_lease_id, null);
    const events = db
      .prepare(
        "SELECT json_extract(data, '$.lease_id') AS lease_id FROM events WHERE event IN ('axis.toolcall.intent', 'axis.toolcall')",
      )
      .all();
    assert.deepEqual(uniqueLeaseIds(events), [first.receipt.lease_id]);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("reopen same flask workspace offers the root; resume is explicit", async () => {
  const dir = await mkdtemp(join(tmpdir(), "swe-reopen-"));
  const dbPath = join(dir, "audit.db");
  const workspace = join(dir, "flask-5014");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const base = swebenchConnectorEnv({
      workspace,
      auditDb: dbPath,
      session: "cc-swe-1",
      user: "alice",
    });
    const first = await handleRun({
      command: "echo a",
      identity: new SessionIdentity(base),
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    const root = first.receipt.lease_id;
    const reopenEnv = swebenchConnectorEnv({
      workspace,
      auditDb: dbPath,
      session: "cc-swe-2",
      user: "alice",
    });
    assertSwebenchOneLeaseEnv(reopenEnv);
    const secondId = new SessionIdentity(reopenEnv);
    assert.equal(secondId.lineage.lease_id, null);
    const offered = await handleRun({
      command: "echo b",
      identity: secondId,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(offered.ran, false);
    assert.equal(offered.event.admission.reason, "resume_unresolved");
    const resumeEnv = { ...reopenEnv, AXIS_LEASE_ID: root };
    const second = await handleRun({
      command: "echo b",
      identity: new SessionIdentity(resumeEnv),
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1", AXIS_LEASE_ID: root },
      exec: okExec,
    });
    assert.equal(second.receipt.lease_id, root);
    const otherDir = join(dir, "other-instance");
    const other = await handleRun({
      command: "echo c",
      identity: new SessionIdentity(
        swebenchConnectorEnv({
          workspace: otherDir,
          auditDb: dbPath,
          session: "cc-swe-other",
          user: "alice",
        }),
      ),
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.notEqual(other.receipt.lease_id, root);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
