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
import { hashEventData } from "../../shared/sqlite_sink.js";
import { hashChainData } from "../../shared/authority_chain.js";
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

test("broker: receipt before AXIS; intent then outcome on events chain", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-receipt-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const id = identity("sess-receipt", { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir });
    let execCalls = 0;
    const out = await handleRun({
      command: "echo ok",
      identity: id,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        execCalls += 1;
        const db = new Database(dbPath, { readonly: true });
        const intent = db
          .prepare("SELECT event FROM events WHERE event = 'axis.toolcall.intent'")
          .get();
        const outcome = db
          .prepare("SELECT event FROM events WHERE event = 'axis.toolcall'")
          .get();
        db.close();
        assert.ok(intent, "intent row must exist before AXIS");
        assert.equal(outcome, undefined, "outcome must not exist before AXIS");
        return okExec();
      },
    });
    assert.equal(execCalls, 1);
    assert.equal(out.ran, true);
    assert.ok(out.receipt?.command_id);
    assert.ok(out.receipt.handle_id);
    assert.notEqual(out.receipt.handle_id, out.receipt.lease_id);
    assert.equal(out.receipt.lease_id, id.lineage.lease_id);
    assert.match(out.receipt.lease_id, /^[0-9a-f-]{36}$/);
    assert.equal(out.event.command_id, out.receipt.command_id);
    assert.equal(out.event.handle_id, out.receipt.handle_id);

    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT id, event, data FROM events ORDER BY id").all();
    const intent = rows.find((r) => r.event === "axis.toolcall.intent");
    const outcome = rows.find((r) => r.event === "axis.toolcall");
    assert.ok(intent);
    assert.ok(outcome);
    assert.ok(intent.id < outcome.id);
    const intentBody = JSON.parse(intent.data);
    const outcomeBody = JSON.parse(outcome.data);
    assert.equal(intentBody.command_id, out.receipt.command_id);
    assert.equal(outcomeBody.command_id, out.receipt.command_id);
    assert.equal(intentBody.handle_id, out.receipt.handle_id);
    assert.equal(outcomeBody.handle_id, out.receipt.handle_id);
    assert.equal(outcomeBody.prev_hash, hashEventData(intent.data));

    const handle = db
      .prepare("SELECT lease_id, handle_id FROM handles WHERE handle_id = ?")
      .get(out.receipt.handle_id);
    assert.equal(handle.lease_id, out.receipt.lease_id);

    const auth = db
      .prepare("SELECT id, op, data FROM authority_history ORDER BY id")
      .all();
    assert.ok(auth.length >= 1, "authority chain records mint");
    const genesis = JSON.parse(auth[0].data);
    assert.equal(genesis.prev_hash, null);
    assert.equal(auth[0].op, "mint");
    if (auth.length > 1) {
      const second = JSON.parse(auth[1].data);
      assert.equal(second.prev_hash, hashChainData(auth[0].data));
    }
    const ops = auth.map((r) => r.op);
    assert.ok(!ops.includes("axis.toolcall"), "toolcalls stay off the authority chain");
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("broker: no receipt when revoked; AXIS does not run", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-revoke-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const auth = sink.leases();
    auth.apply({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
    auth.apply({ command_id: "revoke-L-A", op: LEASE_OP.revoke, lease_id: "L-A" });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: identity("sess-revoked", { AXIS_LEASE_ID: "L-A" }),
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
    assert.equal(out.event.admission.reason, "lease_revoked");
    const db = new Database(dbPath, { readonly: true });
    const intent = db
      .prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.toolcall.intent'")
      .get();
    assert.equal(intent.n, 0);
    const revokeRow = db
      .prepare("SELECT op FROM authority_history WHERE op = 'revoke'")
      .get();
    assert.ok(revokeRow);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
