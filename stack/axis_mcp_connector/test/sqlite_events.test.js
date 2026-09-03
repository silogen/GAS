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
import {
  SqliteEventSink,
  buildSessionStart,
  buildSessionEnd,
  buildToolCall,
} from "../src/sqlite_events.js";
import { hashEventData } from "../../shared/sqlite_sink.js";

function id() {
  return new SessionIdentity({
    AXIS_SESSION: "sess-sqlite-1",
    AXIS_USER: "alice",
    AXIS_TENANT: "amd-corp",
    AXIS_DEVICE_ID: "dev-7",
    AXIS_POLICY_SOURCE: "local-control",
    AXIS_POLICY_ID: "coding-agent",
  });
}

// ---------------------------------------------------------------------------
// Event builder shape tests (no DB needed)
// ---------------------------------------------------------------------------

test("buildSessionStart carries identity + policy", () => {
  const e = buildSessionStart(id());
  assert.equal(e.event, "axis.session_start");
  assert.equal(e.identity.session, "sess-sqlite-1");
  assert.equal(e.identity.user, "alice");
  assert.equal(e.policy.source, "local-control");
  assert.equal(e.policy.id, "coding-agent");
  assert.equal(typeof e.time, "number");
  assert.ok(!("gating_attested" in e), "omit gating_attested when harness did not probe");
  assert.ok(!("attestation" in e), "omit chokepoint when harness did not probe");
});

test("buildSessionStart carries gating_attested when provided", () => {
  assert.equal(buildSessionStart(id(), { gating_attested: true }).gating_attested, true);
  assert.equal(buildSessionStart(id(), { gating_attested: false }).gating_attested, false);
});

test("buildSessionStart carries attestation.chokepoint enum", () => {
  const v = buildSessionStart(id(), { chokepoint: "verified" });
  assert.equal(v.attestation.chokepoint, "verified");
  assert.equal(v.gating_attested, true);
  const f = buildSessionStart(id(), { chokepoint: "failed" });
  assert.equal(f.attestation.chokepoint, "failed");
  assert.equal(f.gating_attested, false);
  const s = buildSessionStart(id(), { chokepoint: "skipped" });
  assert.equal(s.attestation.chokepoint, "skipped");
  assert.ok(!("gating_attested" in s));
});

test("buildSessionStart REJECTS an unknown chokepoint", () => {
  assert.throws(
    () => buildSessionStart(id(), { chokepoint: "maybe" }),
    /verified\|failed\|skipped/,
  );
});

test("buildSessionEnd carries identity", () => {
  const e = buildSessionEnd(id());
  assert.equal(e.event, "axis.session_end");
  assert.equal(e.identity.session, "sess-sqlite-1");
});

test("buildToolCall has no admission/defenseclaw block and never persists raw argv", () => {
  const e = buildToolCall({
    identity: id(),
    seq: 3,
    argvRedacted: ["bash", "-c", "echo hello"],
    decision: "allow",
    result: { code: 0, durationMs: 10, timedOut: false },
  });
  assert.equal(e.event, "axis.toolcall");
  assert.equal(e.command.seq, 3);
  assert.equal(e.decision, "allow");
  assert.equal(e.result.exit, 0);
  assert.equal(e.result.duration_ms, 10);
  // No pre-execution gate blocks remain — AXIS is the sole enforcement layer.
  assert.ok(!("admission" in e), "event must not have admission block");
  assert.ok(!("defenseclaw" in e), "event must not have defenseclaw block");
  // Only the redacted argv is persisted — never the raw command.
  assert.deepEqual(e.command.argv_redacted, ["bash", "-c", "echo hello"]);
  assert.ok(!("argv" in e.command), "event must not persist raw argv");
});

test("buildToolCall error shape: non-zero exit recorded as 'error', not 'deny'", () => {
  const e = buildToolCall({
    identity: id(),
    seq: 0,
    argvRedacted: ["bash", "-c", "cat ~/.ssh/id_rsa"],
    decision: "error",
    result: { code: 1, durationMs: 12, timedOut: false },
  });
  assert.equal(e.decision, "error");
  assert.equal(e.result.exit, 1);
});

test("buildToolCall block shape: null result → null exit", () => {
  const e = buildToolCall({
    identity: id(),
    seq: 1,
    argvRedacted: ["bash", "-c", "ls"],
    decision: "block",
    result: null,
  });
  assert.equal(e.decision, "block");
  assert.equal(e.result.exit, null);
});

test("buildToolCall carries OTEL envelope fields", () => {
  const trace = { trace_id: "a".repeat(32), root_span_id: "b".repeat(16), turn: 1 };
  const e = buildToolCall({
    identity: id(),
    seq: 1,
    argvRedacted: ["bash", "-c", "echo hi"],
    decision: "allow",
    result: { code: 0, durationMs: 5, timedOut: false },
    trace,
  });
  assert.match(e.event_id, /^[0-9a-f-]{36}$/);
  assert.equal(e.trace_id, "a".repeat(32));
  assert.match(e.span_id, /^[0-9a-f]{16}$/);
  assert.equal(e.parent_span_id, "b".repeat(16));
  assert.equal(e.attributes["axis.turn"], 1);
  assert.equal(e.attributes["tool.name"], "run");
});

// ---------------------------------------------------------------------------
// SqliteEventSink integration tests (real DB, temp file)
// ---------------------------------------------------------------------------

test("SqliteEventSink: ok() is true for a writable DB", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-audit-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    assert.equal(sink.ok(), true);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SqliteEventSink: events are written to the DB", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-audit-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const identity = id();
    sink.emit(buildSessionStart(identity));
    sink.emit(
      buildToolCall({
        identity,
        seq: 0,
        argvRedacted: ["bash", "-c", "echo hi"],
        decision: "allow",
        result: { code: 0, durationMs: 7, timedOut: false },
      }),
    );
    sink.emit(buildSessionEnd(identity));
    sink.close();

    // Read back via a fresh DB connection to verify durability.
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT * FROM events ORDER BY id").all();
    db.close();

    assert.equal(rows.length, 3);
    assert.equal(JSON.parse(rows[0].data).event, "axis.session_start");
    assert.equal(JSON.parse(rows[1].data).event, "axis.toolcall");
    assert.equal(JSON.parse(rows[2].data).event, "axis.session_end");

    // Verify columns populated correctly.
    assert.equal(rows[1].event, "axis.toolcall");
    assert.equal(rows[1].session, "sess-sqlite-1");
    assert.equal(typeof rows[1].time, "number");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SqliteEventSink: emit degrades to a no-op (ok()=false) on an invalid path", () => {
  // A path whose directory component does not exist can't be opened.
  const sink = new SqliteEventSink({ dbPath: "/nonexistent/path/audit.db" });
  assert.equal(sink.ok(), false);
  // Should not throw; the sink degrades gracefully.
  assert.doesNotThrow(() => {
    sink.emit({ event: "axis.session_start", time: Date.now() / 1000 });
  });
  sink.close();
});

test("SqliteEventSink: event table schema has expected columns", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-audit-"));
  const dbPath = join(dir, "audit.db");
  try {
    // Instantiate sink to trigger schema creation.
    const sink = new SqliteEventSink({ dbPath });
    sink.close();

    const db = new Database(dbPath, { readonly: true });
    const cols = db
      .prepare("PRAGMA table_info(events)")
      .all()
      .map((r) => r.name);
    const leaseCols = db
      .prepare("PRAGMA table_info(leases)")
      .all()
      .map((r) => r.name);
    db.close();

    for (const col of ["id", "time", "event", "session", "data"]) {
      assert.ok(cols.includes(col), `column ${col} should exist`);
    }
    for (const col of ["lease_id", "parent_lease_id", "lease_epoch", "created_at"]) {
      assert.ok(leaseCols.includes(col), `leases.${col} should exist`);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("buildToolCall carries D1 lineage and omits admission", () => {
  const identity = id();
  const e = buildToolCall({
    identity,
    seq: 0,
    argvRedacted: ["bash", "-c", "echo hi"],
    decision: "allow",
    result: { code: 0, durationMs: 5, timedOut: false },
  });
  assert.equal(e.schema_version, "1.1");
  assert.equal(e.lease_id, identity.lineage.lease_id);
  assert.equal(e.campaign_id, identity.lineage.campaign_id);
  assert.equal(e.node_id, identity.lineage.node_id);
  assert.equal(e.lease_epoch, 1);
  assert.equal(e.actor, e.principal);
  assert.ok(!("admission" in e));
  assert.ok(!("prev_hash" in e), "prev_hash is stamped by the sink on emit");
});

test("SqliteEventSink: prev_hash chains events; leases table walks two trees", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-lineage-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });

    sink.ensureLease({
      lease_id: "L-A",
      parent_lease_id: null,
      lease_epoch: 1,
      created_at: 1,
    });
    sink.ensureLease({
      lease_id: "L-A-child",
      parent_lease_id: "L-A",
      lease_epoch: 1,
      created_at: 2,
    });
    sink.ensureLease({
      lease_id: "L-B",
      parent_lease_id: null,
      lease_epoch: 1,
      created_at: 3,
    });

    const a = new SessionIdentity({
      AXIS_SESSION: "sess-a",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L-A",
      AXIS_NODE_ID: "N-A",
    });
    const b = new SessionIdentity({
      AXIS_SESSION: "sess-b",
      AXIS_USER: "bob",
      AXIS_LEASE_ID: "L-B",
      AXIS_NODE_ID: "N-B",
    });

    const first = sink.emit(buildSessionStart(a));
    const second = sink.emit(
      buildToolCall({
        identity: a,
        seq: 0,
        argvRedacted: ["bash", "-c", "echo a"],
        decision: "allow",
        result: { code: 0, durationMs: 1, timedOut: false },
      }),
    );
    sink.emit(
      buildToolCall({
        identity: b,
        seq: 0,
        argvRedacted: ["bash", "-c", "echo b"],
        decision: "allow",
        result: { code: 0, durationMs: 1, timedOut: false },
      }),
    );
    sink.close();

    assert.equal(first.prev_hash, null);
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT id, data FROM events ORDER BY id").all();
    const e0 = JSON.parse(rows[0].data);
    const e1 = JSON.parse(rows[1].data);
    assert.equal(e0.prev_hash, null);
    assert.equal(e1.prev_hash, hashEventData(rows[0].data));
    assert.equal(e1.lease_id, "L-A");
    assert.equal(JSON.parse(rows[2].data).lease_id, "L-B");

    const walk = db.prepare(`
      WITH RECURSIVE tree(lease_id) AS (
        SELECT lease_id FROM leases WHERE lease_id = ?
        UNION ALL
        SELECT l.lease_id FROM leases l JOIN tree t ON l.parent_lease_id = t.lease_id
      )
      SELECT lease_id FROM tree ORDER BY lease_id
    `);
    const treeA = walk.all("L-A").map((r) => r.lease_id);
    const treeB = walk.all("L-B").map((r) => r.lease_id);
    db.close();

    assert.deepEqual(treeA, ["L-A", "L-A-child"]);
    assert.deepEqual(treeB, ["L-B"]);
    assert.ok(!treeA.includes("L-B"));
    assert.equal(second.lease_id, "L-A");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
