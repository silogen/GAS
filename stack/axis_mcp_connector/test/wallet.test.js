// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../src/identity.js";
import { JsonlFallbackSink } from "../src/fallback_sink.js";
import { handleRun } from "../src/run_handler.js";
import { SqliteEventSink } from "../src/sqlite_events.js";
import { LEASE_OP } from "../../shared/lease_authority.js";
import {
  lookup,
  remember,
  walletKey,
  walletPathFromAuditDb,
} from "../../shared/wallet.js";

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

test("wallet path sits beside AUDIT_DB", () => {
  const p = walletPathFromAuditDb("/tmp/audit.db");
  assert.equal(p.endsWith("audit.wallet.json"), true);
});

test("wallet remember and lookup round-trip by user×tenant×workspace", async () => {
  const dir = await mkdtemp(join(tmpdir(), "wallet-store-"));
  try {
    const path = join(dir, "audit.wallet.json");
    const key = walletKey({
      user: "alice",
      tenant: "t",
      workspace: dir,
    });
    assert.equal(lookup(path, key), null);
    remember(path, key, { lease_id: "L101", campaign_id: "L101" });
    assert.deepEqual(lookup(path, key), {
      lease_id: "L101",
      campaign_id: "L101",
    });
    const other = walletKey({ user: "bob", tenant: "t", workspace: dir });
    assert.equal(lookup(path, other), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("reopen without AXIS_LEASE_ID reuses the stored root", async () => {
  const dir = await mkdtemp(join(tmpdir(), "wallet-reopen-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({
      filePath: join(dir, "fallback.jsonl"),
    });
    const envBase = {
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
      AUDIT_REQUIRED: "1",
    };
    const first = await handleRun({
      command: "echo ok",
      identity: identity("sess-1", {
        ...envBase,
        AXIS_LEASE_ID: "L101",
      }),
      seq: 0,
      sink,
      fallback,
      env: envBase,
      exec: okExec,
    });
    assert.equal(first.ran, true);
    assert.equal(first.receipt.lease_id, "L101");

    const walletPath = walletPathFromAuditDb(dbPath);
    const raw = JSON.parse(await readFile(walletPath, "utf8"));
    assert.equal(raw.entries[walletKey({
      user: "alice",
      tenant: "t",
      workspace: dir,
    })].lease_id, "L101");

    const secondId = identity("sess-2", envBase);
    assert.equal(secondId.walletHit, true);
    assert.equal(secondId.lineage.lease_id, "L101");

    const second = await handleRun({
      command: "echo again",
      identity: secondId,
      seq: 0,
      sink,
      fallback,
      env: envBase,
      exec: okExec,
    });
    assert.equal(second.ran, true);
    assert.equal(second.receipt.lease_id, "L101");

    const db = new Database(dbPath, { readonly: true });
    const rows = db
      .prepare(
        "SELECT json_extract(data, '$.lease_id') AS lease_id FROM events WHERE event IN ('axis.toolcall.intent', 'axis.toolcall')",
      )
      .all();
    assert.ok(rows.length >= 4);
    for (const r of rows) assert.equal(r.lease_id, "L101");
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("revoked wallet hit still refuses", async () => {
  const dir = await mkdtemp(join(tmpdir(), "wallet-revoke-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const auth = sink.leases();
    auth.apply({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
    auth.apply({ command_id: "revoke-L-A", op: LEASE_OP.revoke, lease_id: "L-A" });
    const walletPath = walletPathFromAuditDb(dbPath);
    const key = walletKey({ user: "alice", tenant: "t", workspace: dir });
    remember(walletPath, key, { lease_id: "L-A", campaign_id: "L-A" });

    const id = identity("sess-revoked", {
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
    });
    assert.equal(id.lineage.lease_id, "L-A");
    assert.equal(id.walletHit, true);

    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: id,
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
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
    assert.equal(lookup(walletPath, key).lease_id, "L-A");
    assert.equal(id.lineage.lease_id, "L-A");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("AXIS_LEASE_ID still wins over a stored wallet root", async () => {
  const dir = await mkdtemp(join(tmpdir(), "wallet-env-"));
  try {
    const dbPath = join(dir, "audit.db");
    const walletPath = walletPathFromAuditDb(dbPath);
    const key = walletKey({ user: "alice", tenant: "t", workspace: dir });
    remember(walletPath, key, { lease_id: "L101", campaign_id: "L101" });
    const id = identity("sess-env", {
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
      AXIS_LEASE_ID: "L202",
    });
    assert.equal(id.walletHit, false);
    assert.equal(id.lineage.lease_id, "L202");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
