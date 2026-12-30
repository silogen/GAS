// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { hashEventData } from "../../../shared/sqlite_sink.js";
import { hashChainData } from "../../../shared/authority_chain.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { VERDICT, proveRevocation } from "../../../shared/revocation_proof.js";
import { execArgv, execDigest } from "../../../isolation_sandbox/client/isolation_sandbox.js";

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

const sha256 = (s) => `sha256:${createHash("sha256").update(s, "utf8").digest("hex")}`;

async function nativeRun(command, { argvSha256 = execDigest(execArgv(command)), timeoutMs = null } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "broker-native-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  const calls = [];
  try {
    const out = await handleRun({
      command,
      identity: identity("sess-native", { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir }),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AUDIT_REQUIRED: "1" },
      toolName: "Bash",
      native: { tool: "Bash", toolUseId: "toolu_b1", argvSha256 },
      timeoutMs,
      exec: async (cmd, ctx) => {
        calls.push({ cmd, ctx });
        return okExec();
      },
    });
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT event, data FROM events ORDER BY id").all().map((r) => ({ event: r.event, ...JSON.parse(r.data) }));
    db.close();
    return { out, calls, rows };
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("a native Bash call runs once, with a receipt naming its tool_use_id and exact command, and its rows carry the binding", async () => {
  const { out, calls, rows } = await nativeRun("make test", { timeoutMs: 5000 });
  assert.equal(out.ran, true);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].cmd, "make test");
  assert.equal(calls[0].ctx.receipt.command_id, out.receipt.command_id, "AXIS gets the receipt");
  assert.equal(calls[0].ctx.timeoutMs, 5000);
  const native = { tool: "Bash", tool_use_id: "toolu_b1", command_sha256: sha256("make test"), argv_sha256: execDigest(execArgv("make test")) };
  assert.deepEqual(out.receipt.native, native);
  assert.deepEqual(rows.find((r) => r.event === "axis.toolcall.intent").native, native);
  assert.deepEqual(rows.find((r) => r.event === "axis.toolcall").native, native);
});

test("a native Bash call whose receipt the broker did not bind never runs", async () => {
  const { out, calls, rows } = await nativeRun("make test", { argvSha256: "not-a-digest" });
  assert.equal(out.ran, false);
  assert.equal(calls.length, 0);
  assert.equal(out.event.block_reason, "receipt_unbound");
  assert.match(out.mcpText, /receipt unbound/);
  assert.equal(rows.find((r) => r.event === "axis.toolcall").native.tool_use_id, "toolu_b1");
});

test("an export or a git push from a native Bash call is refused and never runs: it goes through the run tool", async () => {
  for (const command of ["export notes.txt", "git push origin main"]) {
    const { out, calls } = await nativeRun(command);
    assert.equal(out.ran, false, command);
    assert.equal(calls.length, 0, command);
    assert.match(out.mcpText, /goes through GAS's run tool, not Bash/, command);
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

test("broker: intent and receipt name the authority log position the admit saw", async () => {
  const dir = await mkdtemp(join(tmpdir(), "broker-authority-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const auth = sink.leases();
    auth.apply({ command_id: "mint:L-S", op: LEASE_OP.mint, lease_id: "L-S" });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const run = (seq) =>
      handleRun({
        command: "echo ok",
        identity: identity("sess-authority", { AXIS_LEASE_ID: "L-S" }),
        seq,
        sink,
        fallback,
        env: { AUDIT_REQUIRED: "1" },
        exec: async () => okExec(),
      });

    const before = auth.authorityTip();
    const first = await run(0);
    assert.equal(first.ran, true);
    assert.deepEqual(first.receipt.authority, before);
    assert.match(before.head, /^[0-9a-f]{64}$/);

    auth.apply({ command_id: "revoke-L-S", op: LEASE_OP.revoke, lease_id: "L-S" });
    const second = await run(1);
    assert.equal(second.ran, false);
    assert.equal(second.event.admission.reason, "lease_revoked");

    const db = new Database(dbPath, { readonly: true });
    const revoke = db
      .prepare("SELECT seq, head FROM authority_log WHERE type = 'revoke' AND lease_id = 'L-S' ORDER BY seq LIMIT 1")
      .get();
    const intents = db
      .prepare("SELECT data FROM events WHERE event = 'axis.toolcall.intent' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data));
    const atRow = db.prepare("SELECT head FROM authority_log WHERE seq = ?").get(before.seq);
    const proof = proveRevocation(db, { lease_id: "L-S" });
    db.close();
    assert.equal(intents.length, 1);
    assert.deepEqual(intents[0].authority, before);
    assert.equal(atRow.head, before.head);
    assert.ok(revoke.seq > intents[0].authority.seq, "the admitted call was decided before the revoke");
    // No witness here: the order holds, but nothing outside the desk shows it.
    assert.equal(proof.verdict, VERDICT.notProven);
    assert.deepEqual(proof.gaps.map((g) => g.condition), ["witness_key", "witness_latest", "revoke_witnessed", "checks_witnessed"]);
    assert.equal(proof.effects.checked, 1);
    assert.equal(proof.effects.unstamped, 0);
    assert.deepEqual(proof.effects.violations, []);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
