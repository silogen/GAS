// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../src/identity.js";
import { JsonlFallbackSink } from "../src/fallback_sink.js";
import { handleRun } from "../src/run_handler.js";
import { SqliteEventSink } from "../src/sqlite_events.js";
import { LEASE_OP } from "../../shared/lease_authority.js";

function identity(session, extra = {}) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    ...extra,
  });
}

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  timedOut: false,
  durationMs: 1,
});

test("broker ignores AXIS_HANDLE_ID; handle_id is unique per run", async () => {
  const dir = await mkdtemp(join(tmpdir(), "handle-id-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-h", {
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
      AXIS_HANDLE_ID: "client-forged-H1",
    });
    const first = await handleRun({
      command: "echo a",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1", AXIS_HANDLE_ID: "client-forged-H1" },
      exec: okExec,
    });
    const second = await handleRun({
      command: "echo b",
      identity: id,
      seq: 1,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1", AXIS_HANDLE_ID: "client-forged-H1" },
      exec: okExec,
    });
    assert.equal(first.ran, true);
    assert.equal(second.ran, true);
    assert.notEqual(first.receipt.handle_id, "client-forged-H1");
    assert.notEqual(second.receipt.handle_id, "client-forged-H1");
    assert.notEqual(first.receipt.handle_id, second.receipt.handle_id);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("stale_epoch is not lease_revoked; no new handle; re-grant then run", async () => {
  const dir = await mkdtemp(join(tmpdir(), "stale-epoch-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-stale", { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir });
    const first = await handleRun({
      command: "echo ok",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(first.ran, true);
    assert.equal(id.lineage.lease_epoch, 1);
    const leaseId = first.receipt.lease_id;

    const bumped = sink.applyLeaseCommand({
      command_id: "bump-root",
      op: LEASE_OP.authority_change,
      lease_id: leaseId,
      expected_epoch: 1,
    });
    assert.equal(bumped.ok, true);
    assert.equal(bumped.lease.lease_epoch, 2);

    let execCalls = 0;
    const stale = await handleRun({
      command: "echo stale",
      identity: id,
      seq: 1,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        execCalls += 1;
        return okExec();
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(stale.ran, false);
    assert.equal(stale.receipt, null);
    assert.equal(stale.event.admission.reason, "stale_epoch");
    assert.equal(stale.event.block_reason, "stale_epoch");
    assert.notEqual(stale.event.admission.reason, "lease_revoked");
    assert.equal(id.lineage.lease_epoch, 1, "refuse must not echo the ledger epoch");

    const db = new Database(dbPath, { readonly: true });
    const nHandles = db.prepare("SELECT COUNT(*) AS n FROM handles").get().n;
    assert.equal(nHandles, 1);
    const live = sink.leases().get(leaseId);
    assert.equal(live.lease_epoch, 2);
    db.close();

    id.lineage.lease_epoch = live.lease_epoch;
    const granted = await handleRun({
      command: "echo after-grant",
      identity: id,
      seq: 2,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(granted.ran, true);
    assert.ok(granted.receipt.handle_id);
    assert.notEqual(granted.receipt.handle_id, first.receipt.handle_id);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("revoke is still lease_revoked, not stale_epoch", async () => {
  const dir = await mkdtemp(join(tmpdir(), "revoke-not-stale-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    sink.applyLeaseCommand({
      command_id: "mint:L-A",
      op: LEASE_OP.mint,
      lease_id: "L-A",
    });
    sink.applyLeaseCommand({
      command_id: "revoke-L-A",
      op: LEASE_OP.revoke,
      lease_id: "L-A",
    });
    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: identity("sess-rev", { AXIS_LEASE_ID: "L-A" }),
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        execCalls += 1;
        return okExec();
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(out.event.admission.reason, "lease_revoked");
    assert.notEqual(out.event.admission.reason, "stale_epoch");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
