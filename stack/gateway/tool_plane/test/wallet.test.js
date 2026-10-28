// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import {
  listCandidates,
  lookup,
  remember,
  walletKey,
  walletPathFromAuditDb,
} from "../../../shared/wallet.js";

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
    remember(path, key, { lease_id: "L102", campaign_id: "L102" });
    const listed = listCandidates(path, key);
    assert.equal(listed[0].lease_id, "L102");
    assert.equal(listed[1].lease_id, "L101");
    assert.equal(lookup(path, key).lease_id, "L102");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("reopen without AXIS_LEASE_ID refuses a live wallet candidate (anti-attach)", async () => {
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
      identity: identity("sess-1", envBase),
      seq: 0,
      sink,
      fallback,
      env: envBase,
      exec: okExec,
    });
    assert.equal(first.ran, true);
    const root = first.receipt.lease_id;
    assert.ok(root);

    const walletPath = walletPathFromAuditDb(dbPath);
    const raw = JSON.parse(await readFile(walletPath, "utf8"));
    assert.equal(raw.entries[walletKey({
      user: "alice",
      tenant: "t",
      workspace: dir,
    })].lease_id, root);

    const secondId = identity("sess-2", envBase);
    assert.equal(secondId.walletHit, true);
    assert.equal(secondId.lineage.lease_id, null);

    let execCalls = 0;
    const second = await handleRun({
      command: "echo again",
      identity: secondId,
      seq: 0,
      sink,
      fallback,
      env: envBase,
      exec: async () => {
        execCalls += 1;
        return okExec();
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(second.ran, false);
    assert.equal(second.receipt, null);
    assert.equal(second.event.admission.reason, "resume_unresolved");
    assert.match(second.mcpText, new RegExp(root));
    assert.equal(lookup(walletPath, walletKey({
      user: "alice",
      tenant: "t",
      workspace: dir,
    })).lease_id, root);

    const db = new Database(dbPath, { readonly: true });
    const offers = db
      .prepare("SELECT data FROM events WHERE event = 'axis.lineage.resume_offer'")
      .all()
      .map((r) => JSON.parse(r.data));
    assert.ok(offers.some((o) => o.candidates?.some((c) => c.lease_id === root)));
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
      AXIS_LEASE_ID: "L-A",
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

test("wallet remembers the durable root, not the acting turn/subagent child", async () => {
  const dir = await mkdtemp(join(tmpdir(), "wallet-root-"));
  try {
    const dbPath = join(dir, "audit.db");
    const env = { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir, AXIS_TENANT: "t" };
    const id = identity("sess-root", env);
    // Establish a root, then switch the acting lease to a child (as a turn/
    // subagent would). campaign_id stays the root.
    id.lineage.lease_id = "ROOT-1";
    id.lineage.campaign_id = "ROOT-1";
    id.bindLease({ lease_id: "CHILD-1", parent_lease_id: "ROOT-1", lease_epoch: 1, envelope: "ExecuteLocal" });
    assert.equal(id.lineage.lease_id, "CHILD-1");
    id.rememberWallet({ lease_id: "CHILD-1" });

    const walletPath = walletPathFromAuditDb(dbPath);
    const key = walletKey({ user: "alice", tenant: "t", workspace: dir });
    assert.deepEqual(lookup(walletPath, key), { lease_id: "ROOT-1", campaign_id: "ROOT-1" });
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
    assert.equal(id.walletHit, true);
    assert.equal(id.lineage.lease_id, "L202");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
