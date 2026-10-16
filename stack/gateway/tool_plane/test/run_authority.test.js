// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";

import { loadCatalogFile } from "../../../shared/catalog.js";
import { decideBroker } from "../../../shared/catalog_admit.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { withCatalogBind } from "../run_authority_bind.js";
import { handleRun } from "../run_handler.js";
import { JsonlFallbackSink } from "../fallback_sink.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CATALOG_PATH = join(HERE, "../../../catalog/deskside.catalog.json");
const JEV_PATH = join(HERE, "../../../demos/jev_broker_poster/jev.replay.json");

async function fixtures() {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const jev = JSON.parse(await readFile(JEV_PATH, "utf8"));
  const broker = decideBroker({ catalog, jev });
  const authorities = broker.decisions.map((d) => {
    if (d.label === "Investigation") return { ...d, lease_id: "L102" };
    if (d.label === "Testing") return { ...d, lease_id: "L103" };
    return { ...d, lease_id: null };
  });
  return { catalog, catalogAdmit: { skipped: false, authorities } };
}

test("withCatalogBind restores the process holder after throw", async () => {
  const dir = await mkdtemp(join(tmpdir(), "bind-restore-"));
  try {
    const { catalog, catalogAdmit } = await fixtures();
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    sink.applyLeaseCommand({ command_id: "mint:L101", op: LEASE_OP.mint, lease_id: "L101" });
    sink.applyLeaseCommand({
      command_id: "mint:L102",
      op: LEASE_OP.mint,
      lease_id: "L102",
      parent_lease_id: "L101",
      envelope: "ReadOnly",
    });
    sink.applyLeaseCommand({
      command_id: "mint:L103",
      op: LEASE_OP.mint,
      lease_id: "L103",
      parent_lease_id: "L101",
      envelope: "ExecuteLocal",
    });
    const identity = new SessionIdentity({
      AXIS_SESSION: "bind-restore",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L101",
      AXIS_CAMPAIGN_ID: "L101",
      AUDIT_DB: dbPath,
    });
    identity.bindLease(sink.leases().get("L101"));
    await assert.rejects(
      () =>
        withCatalogBind(
          { identity, sink, catalog, catalogAdmit, claimedRaw: 1, seq: 0 },
          async () => {
            assert.equal(identity.lineage.lease_id, "L103");
            throw new Error("boom");
          },
        ),
      /boom/,
    );
    assert.equal(identity.lineage.lease_id, "L101");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("revoked Testing ordinal refuses and still commits the toolcall row", async () => {
  const dir = await mkdtemp(join(tmpdir(), "revoked-ordinal-"));
  try {
    const { catalog, catalogAdmit } = await fixtures();
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    sink.applyLeaseCommand({ command_id: "mint:L101", op: LEASE_OP.mint, lease_id: "L101" });
    sink.applyLeaseCommand({
      command_id: "mint:L102",
      op: LEASE_OP.mint,
      lease_id: "L102",
      parent_lease_id: "L101",
      envelope: "ReadOnly",
    });
    sink.applyLeaseCommand({
      command_id: "mint:L103",
      op: LEASE_OP.mint,
      lease_id: "L103",
      parent_lease_id: "L101",
      envelope: "ExecuteLocal",
    });
    sink.applyLeaseCommand({ command_id: "revoke:L103", op: LEASE_OP.revoke, lease_id: "L103" });
    const identity = new SessionIdentity({
      AXIS_SESSION: "revoked-ord",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L101",
      AXIS_CAMPAIGN_ID: "L101",
      AUDIT_DB: dbPath,
    });
    identity.bindLease(sink.leases().get("L101"));
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") });
    let execs = 0;
    const out = await withCatalogBind(
      { identity, sink, catalog, catalogAdmit, claimedRaw: 1, seq: 0 },
      () =>
        handleRun({
          command: "echo SHOULD_NOT_RUN",
          identity,
          seq: 0,
          sink,
          fallback,
          env: { AUDIT_REQUIRED: "1" },
          exec: async () => {
            execs += 1;
            return { code: 0, stdout: "nope", stderr: "", timedOut: false, durationMs: 1 };
          },
        }),
    );
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, "lease_revoked");
    assert.equal(out.durable.sqliteOk, true);
    assert.equal(execs, 0);
    assert.equal(identity.lineage.lease_id, "L101");
    const db = new Database(dbPath, { readonly: true });
    const refused = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.lease_id')='L103'
         AND json_extract(data,'$.admission.reason')='lease_revoked'`,
      )
      .get().n;
    assert.equal(refused, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
