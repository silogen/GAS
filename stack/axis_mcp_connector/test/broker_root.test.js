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
import { commitLineageStart } from "../src/broker.js";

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

const UUID_V4 =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

test("omit lease_id: broker allocates a UUID v4 root", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-root-mint-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-mint", { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir });
    assert.equal(id.lineage.lease_id, null);
    const out = await handleRun({
      command: "echo ok",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(out.ran, true);
    assert.match(out.receipt.lease_id, UUID_V4);
    assert.equal(id.lineage.lease_id, out.receipt.lease_id);
    assert.equal(id.lineage.campaign_id, out.receipt.lease_id);
    assert.equal(id.lineage.parent_lease_id, null);
    assert.equal(id.lineage.lease_epoch, 1);
    assert.equal(id.lineageBound, true);
    const db = new Database(dbPath, { readonly: true });
    const row = db
      .prepare("SELECT lease_id, parent_lease_id, lease_epoch FROM leases")
      .get();
    assert.equal(row.lease_id, out.receipt.lease_id);
    assert.equal(row.parent_lease_id, null);
    assert.equal(row.lease_epoch, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("presented lease_id missing is unknown_lease; not mint; not lease_revoked", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-root-miss-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: identity("sess-miss", { AXIS_LEASE_ID: "L999" }),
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
    assert.equal(out.ran, false);
    assert.equal(out.receipt, null);
    assert.equal(out.event.admission.reason, "unknown_lease");
    assert.equal(out.event.block_reason, "unknown_lease");
    assert.notEqual(
      out.event.admission.reason,
      "lease_revoked",
      "unknown_lease is not lease_revoked",
    );
    const db = new Database(dbPath, { readonly: true });
    const n = db.prepare("SELECT COUNT(*) AS n FROM leases").get().n;
    assert.equal(n, 0);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("presented id is lookup, not mint", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-root-lookup-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-lookup", { AXIS_LEASE_ID: "L101" });
    const out = await handleRun({
      command: "echo ok",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(out.ran, true);
    assert.equal(out.receipt.lease_id, "L101");
    const db = new Database(dbPath, { readonly: true });
    const n = db.prepare("SELECT COUNT(*) AS n FROM leases").get().n;
    assert.equal(n, 1);
    const mints = db
      .prepare("SELECT COUNT(*) AS n FROM lease_commands WHERE op = 'mint'")
      .get().n;
    assert.equal(mints, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("commitLineageStart does not echo epoch on a later call", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-root-bound-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const id = identity("sess-bound", {
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
    });
    const first = commitLineageStart(sink, { identity: id });
    assert.equal(first.ok, true);
    assert.equal(first.minted, true);
    const leaseId = first.lease.lease_id;
    sink.applyLeaseCommand({
      command_id: "bump",
      op: LEASE_OP.authority_change,
      lease_id: leaseId,
      expected_epoch: 1,
    });
    const second = commitLineageStart(sink, { identity: id });
    assert.equal(second.ok, true);
    assert.equal(id.lineage.lease_epoch, 1);
    assert.equal(sink.leases().get(leaseId).lease_epoch, 2);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
