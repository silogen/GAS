// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Red-team: AUDIT_REQUIRED with a dead SQLite sink. The command must not run
// (injected exec never called; workspace marker absent), and the fail-closed
// block must land in the JSONL fallback — a physically different writer than
// better-sqlite3. If the event is written back through the dead DB, this is
// theater.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { SessionIdentity } from "../identity.js";
import { BLOCK_REASON } from "../disposition.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";

const FALLBACK_SRC = readFileSync(
  join(dirname(fileURLToPath(import.meta.url)), "../fallback_sink.js"),
  "utf8",
);

test("fallback sink does not import better-sqlite3 (dead DB cannot record its own death)", () => {
  assert.doesNotMatch(
    FALLBACK_SRC,
    /from ["']better-sqlite3["']|require\(["']better-sqlite3["']\)/,
  );
  assert.match(FALLBACK_SRC, /appendFileSync/);
});

test("red-team: dead audit DB does not run the command and records audit_unavailable on fallback", async (t) => {
  let SqliteEventSink;
  try {
    ({ SqliteSink: SqliteEventSink } = await import("../../../shared/sqlite_sink.js"));
  } catch {
    t.skip("better-sqlite3 not installed");
    return;
  }
  const dir = await mkdtemp(join(tmpdir(), "axis-failclosed-"));
  const sqlitePath = join(dir, "no-such-dir", "audit.db");
  const fallbackPath = join(dir, "fallback.jsonl");
  const marker = join(dir, "SIDE_EFFECT");
  const logs = [];
  let execCalls = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: sqlitePath });
    assert.equal(sink.ok(), false, "SQLite must be down");
    assert.notEqual(fallbackPath, sqlitePath, "fallback must not be the dead DB path");

    const identity = new SessionIdentity({
      AXIS_SESSION: "sess-failclosed",
      AXIS_USER: "alice",
      AXIS_TENANT: "t",
      AXIS_DEVICE_ID: "d",
      AXIS_LEASE_ID: "fail-closed-stamp",
    });
    const fallback = new JsonlFallbackSink({
      filePath: fallbackPath,
      log: (...a) => logs.push(a.join(" ")),
    });

    const out = await handleRun({
      command: `echo FAILCLOSED_RAN > "${marker}"`,
      identity,
      seq: 0,
      trace: null,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      policyWouldDeny: true,
      exec: async (command) => {
        execCalls += 1;
        writeFileSync(marker, `RAN:${command}`);
        return {
          code: 0,
          stdout: "FAILCLOSED_RAN",
          stderr: "",
          stderrRaw: "",
          timedOut: false,
          durationMs: 1,
        };
      },
    });

    assert.equal(out.ran, false, "command must not run");
    assert.equal(execCalls, 0, "injected exec must never be called");
    assert.equal(existsSync(marker), false, "workspace side effect must be absent");
    assert.equal(out.admission.block_reason, BLOCK_REASON.audit_unavailable);
    assert.notEqual(out.admission.block_reason, BLOCK_REASON.policy);
    assert.equal(out.event.decision, "block");
    assert.equal(out.event.outcome, "not_run");
    assert.equal(out.event.block_reason, "audit_unavailable");
    assert.equal(out.event.admission.decision, "admit");
    assert.notEqual(out.event.admission.decision, "refuse");
    assert.ok(out.event.lease_id);
    assert.match(out.mcpText, /\[blocked\]/);
    assert.doesNotMatch(out.mcpText, /FAILCLOSED_RAN/);

    assert.equal(out.durable.sqliteOk, false);
    assert.equal(out.durable.needFallback, true);
    assert.equal(out.durable.fallbackOk, true);

    const line = await readFile(fallbackPath, "utf8");
    const recorded = JSON.parse(line);
    assert.equal(recorded.decision, "block");
    assert.equal(recorded.outcome, "not_run");
    assert.equal(recorded.block_reason, "audit_unavailable");
    assert.notEqual(recorded.block_reason, "lease_revoked");
    assert.match(logs.join("\n"), /AUDIT_UNAVAILABLE/);
    assert.equal(
      existsSync(sqlitePath),
      false,
      "fail-closed event must not have been written through the dead SQLite path",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a ledger that lost a write refuses every later call, and the refusal lands in the fallback", async () => {
  const { SqliteSink } = await import("../../../shared/sqlite_sink.js");
  const { default: Database } = await import("better-sqlite3");
  const dir = await mkdtemp(join(tmpdir(), "axis-lostwrite-"));
  const dbPath = join(dir, "audit.db");
  let execCalls = 0;
  try {
    const sink = new SqliteSink({ dbPath });
    assert.equal(sink.ok(), true);
    // The DB opened fine; then a write is lost at runtime.
    const other = new Database(dbPath);
    other.exec("DROP TABLE events");
    other.close();
    sink.emit({ event: "axis.session_start", time: 1, identity: { session: "sess-lost" } });
    assert.equal(sink.ok(), false, "a lost write must turn ok() false");
    assert.equal(sink.health().dropped, 1);

    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl"), log: () => {} });
    const out = await handleRun({
      command: "echo SHOULD_NOT_RUN",
      identity: new SessionIdentity({ AXIS_SESSION: "sess-lost", AXIS_USER: "alice", AXIS_LEASE_ID: "lost-write-stamp" }),
      seq: 0,
      trace: null,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        execCalls += 1;
        return { code: 0, stdout: "SHOULD_NOT_RUN", stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(execCalls, 0, "the command must not run after a lost write");
    assert.equal(out.event.block_reason, "audit_unavailable");
    assert.equal(out.durable.fallbackOk, true);
    const recorded = JSON.parse(await readFile(join(dir, "fallback.jsonl"), "utf8"));
    assert.equal(recorded.block_reason, "audit_unavailable");
    await sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("authority store_unavailable is audit_unavailable, never lease_revoked", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-store-down-"));
  try {
    const sink = {
      ok: () => true,
      applyLeaseCommand() {
        return {
          ok: false,
          replay: false,
          code: "store_unavailable",
          lease: null,
          error: "down",
        };
      },
      emit() {},
      close() {},
    };
    let execCalls = 0;
    const out = await handleRun({
      command: "echo should-not-run",
      identity: new SessionIdentity({
        AXIS_SESSION: "sess-store-down",
        AXIS_USER: "alice",
        AXIS_LEASE_ID: "store-down-stamp",
      }),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AUDIT_REQUIRED: "1" },
      policyWouldDeny: true,
      exec: async () => {
        execCalls += 1;
        return {
          code: 0,
          stdout: "no",
          stderr: "",
          stderrRaw: "",
          timedOut: false,
          durationMs: 1,
        };
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(out.event.block_reason, BLOCK_REASON.audit_unavailable);
    assert.notEqual(out.event.block_reason, BLOCK_REASON.lease_revoked);
    assert.notEqual(out.event.block_reason, BLOCK_REASON.cross_lease_state);
    assert.equal(out.event.admission.decision, "admit");
    assert.notEqual(out.event.admission.reason, "lease_revoked");
    assert.notEqual(out.event.admission.reason, "cross_lease_state");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
