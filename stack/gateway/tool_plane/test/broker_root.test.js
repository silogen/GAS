// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { SqliteEventSink, buildSessionEnd, buildSessionStart } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { commitLineageStart } from "../broker.js";
import { mintTurnChild } from "../turn_lease.js";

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

test("a root minted for a kernel-named user records its uid; an asserted user's records none", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-root-kernel-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const door = identity("sess-door", { AXIS_NEW_WORK: "1" });
    door.bindKernelUser({ uid: 1001, user: "alice" });
    const asserted = identity("sess-env");
    assert.equal(commitLineageStart(sink, { identity: door, env: { AXIS_NEW_WORK: "1" } }).minted, true);
    assert.equal(commitLineageStart(sink, { identity: asserted, env: { AXIS_NEW_WORK: "1" } }).minted, true);
    sink.close();
    const db = new Database(dbPath, { readonly: true });
    const row = (id) => db.prepare("SELECT principal_user, principal_uid, principal_source FROM leases WHERE lease_id = ?").get(id);
    assert.deepEqual({ ...row(door.lineage.lease_id) }, { principal_user: "alice", principal_uid: 1001, principal_source: "kernel" });
    assert.deepEqual({ ...row(asserted.lineage.lease_id) }, { principal_user: "alice", principal_uid: null, principal_source: null });
    db.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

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
      .prepare("SELECT lease_id, parent_lease_id, campaign_id, lease_epoch FROM leases")
      .get();
    assert.equal(row.lease_id, out.receipt.lease_id);
    assert.equal(row.parent_lease_id, null);
    assert.equal(row.campaign_id, out.receipt.lease_id);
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

test("unknown lease keeps presented lease_id; AXIS_CAMPAIGN_ID is not the join", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-root-claim-miss-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-nope", {
      AXIS_LEASE_ID: "L-NOPE",
      AXIS_CAMPAIGN_ID: "CLAIMED",
    });
    assert.equal(id.lineage.claimed_campaign_id, "CLAIMED");
    const out = await handleRun({
      command: "echo no",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        throw new Error("AXIS must not run");
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.admission.reason, "unknown_lease");
    assert.equal(out.event.lease_id, "L-NOPE");
    assert.equal(out.event.campaign_id, null);
    assert.equal(id.lineage.lease_id, "L-NOPE");
    assert.equal(id.lineage.campaign_id, null);
    assert.equal(id.lineage.claimed_campaign_id, "CLAIMED");
    const db = new Database(dbPath, { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM leases").get().n, 0);
    assert.equal(
      db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.campaign_mismatch'").get().n,
      0,
    );
    const row = db
      .prepare("SELECT campaign_id, lease_id, data FROM events WHERE event = 'axis.toolcall'")
      .get();
    assert.equal(row.lease_id, "L-NOPE");
    assert.equal(row.campaign_id, null);
    const body = JSON.parse(row.data);
    assert.equal(body.lease_id, "L-NOPE");
    assert.equal(body.campaign_id, null);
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

test("forged AXIS_CAMPAIGN_ID is not the join key; mismatch is recorded once", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-campaign-claim-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    sink.applyLeaseCommand({
      command_id: "mint:L-ROOT",
      op: LEASE_OP.mint,
      lease_id: "L-ROOT",
    });
    sink.applyLeaseCommand({
      command_id: "mint:L-CHILD",
      op: LEASE_OP.mint,
      lease_id: "L-CHILD",
      parent_lease_id: "L-ROOT",
    });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-forge", {
      AXIS_LEASE_ID: "L-CHILD",
      AXIS_PARENT_LEASE_ID: "L-ROOT",
      AXIS_CAMPAIGN_ID: "L-OTHER",
    });
    assert.equal(id.lineage.claimed_campaign_id, "L-OTHER");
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
    assert.equal(id.lineage.campaign_id, "L-ROOT");
    assert.equal(out.event.campaign_id, "L-ROOT");
    const db = new Database(dbPath, { readonly: true });
    const mismatch = db
      .prepare("SELECT campaign_id, lease_id, data FROM events WHERE event = 'axis.lineage.campaign_mismatch'")
      .all();
    assert.equal(mismatch.length, 1);
    assert.equal(mismatch[0].campaign_id, "L-ROOT");
    assert.equal(mismatch[0].lease_id, "L-CHILD");
    const body = JSON.parse(mismatch[0].data);
    assert.equal(body.claimed_campaign_id, "L-OTHER");
    assert.equal(body.derived_campaign_id, "L-ROOT");
    const tool = db
      .prepare(
        "SELECT campaign_id, json_extract(data, '$.campaign_id') AS json_campaign FROM events WHERE event = 'axis.toolcall'",
      )
      .get();
    assert.equal(tool.campaign_id, "L-ROOT");
    assert.equal(tool.json_campaign, "L-ROOT");
    const intent = db
      .prepare("SELECT campaign_id FROM events WHERE event = 'axis.toolcall.intent'")
      .get();
    assert.equal(intent.campaign_id, "L-ROOT");
    const handle = db.prepare("SELECT campaign_id FROM handles").get();
    assert.equal(handle.campaign_id, "L-ROOT");
    const cmd = db.prepare("SELECT DISTINCT campaign_id AS c FROM lease_commands").all();
    assert.deepEqual(cmd.map((r) => r.c), ["L-ROOT"]);
    id.lineage.claimed_campaign_id = "L-THIRD";
    const again = await handleRun({
      command: "echo ok",
      identity: id,
      seq: 1,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(again.ran, true);
    const mismatches = db
      .prepare("SELECT json_extract(data, '$.claimed_campaign_id') AS claimed FROM events WHERE event = 'axis.lineage.campaign_mismatch' ORDER BY id")
      .all()
      .map((r) => r.claimed);
    assert.deepEqual(mismatches, ["L-OTHER", "L-THIRD"]);
    db.close();
    sink.close();
  } finally {
    try {
      await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
});

test("session_start after bind materializes derived campaign_id on the event row", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-session-bookend-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const id = identity("sess-bookend", {
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
    });
    const started = commitLineageStart(sink, { identity: id });
    assert.equal(started.ok, true);
    sink.emit(buildSessionStart(id));
    const db = new Database(dbPath, { readonly: true });
    const row = db
      .prepare("SELECT campaign_id, lease_id, json_extract(data, '$.campaign_id') AS json_c FROM events WHERE event = 'axis.session_start'")
      .get();
    db.close();
    assert.equal(row.lease_id, started.lease.lease_id);
    assert.equal(row.campaign_id, started.lease.lease_id);
    assert.equal(row.json_c, started.lease.lease_id);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a session on a delegated lease names on its bookends the lease it was minted under, from the lease row", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-session-parent-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
    sink.applyLeaseCommand({ command_id: "mint:L-TURN", op: LEASE_OP.mint, lease_id: "L-TURN", parent_lease_id: "L-ROOT" });
    sink.applyLeaseCommand({ command_id: "mint:L-SUB", op: LEASE_OP.mint, lease_id: "L-SUB", parent_lease_id: "L-TURN" });
    // A subagent session presents its lease; the parent it names is a claim.
    const sub = identity("sess-sub", { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir, AXIS_LEASE_ID: "L-SUB", AXIS_PARENT_LEASE_ID: "L-OTHER" });
    assert.equal(commitLineageStart(sink, { identity: sub }).ok, true);
    const start = buildSessionStart(sub, { platform: null });
    assert.deepEqual([start.lease_id, start.parent_lease_id, start.campaign_id], ["L-SUB", "L-TURN", "L-ROOT"]);
    assert.equal(buildSessionEnd(sub).parent_lease_id, "L-TURN");
    const root = identity("sess-root", { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir, AXIS_LEASE_ID: "L-ROOT" });
    assert.equal(commitLineageStart(sink, { identity: root }).ok, true);
    assert.equal(buildSessionStart(root, { platform: null }).parent_lease_id, null);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

test("a session's end row names the lease its start did, after a turn's lease rebinds the session", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-session-end-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
    sink.applyLeaseCommand({ command_id: "mint:L-TURN", op: LEASE_OP.mint, lease_id: "L-TURN", parent_lease_id: "L-ROOT" });
    sink.applyLeaseCommand({ command_id: "mint:L-SUB", op: LEASE_OP.mint, lease_id: "L-SUB", parent_lease_id: "L-TURN" });
    const env = { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir };
    const classified = () => ({ envelope: "ReadOnly", approval: "allow", egress: [], category: "Investigation" });
    for (const [session, lease, parent] of [["sess-root-turns", "L-ROOT", null], ["sess-sub-turns", "L-SUB", "L-TURN"]]) {
      const id = identity(session, { ...env, AXIS_LEASE_ID: lease });
      assert.equal(commitLineageStart(sink, { identity: id }).ok, true);
      const start = buildSessionStart(id, { platform: null });
      assert.equal(mintTurnChild({ sink, identity: id, turn: 1, env, envelopeSource: classified }).minted, true);
      assert.notEqual(id.lineage.lease_id, lease, "the session acts on its turn's lease");
      assert.equal(commitLineageStart(sink, { identity: id }).ok, true, "a later start returns the acting lease");
      const end = buildSessionEnd(id);
      assert.deepEqual([end.lease_id, end.parent_lease_id, end.campaign_id], [lease, parent, "L-ROOT"], session);
      assert.deepEqual([start.lease_id, start.parent_lease_id], [end.lease_id, end.parent_lease_id], session);
    }
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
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
