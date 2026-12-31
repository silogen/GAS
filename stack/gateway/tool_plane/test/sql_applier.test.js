// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { closeSync, existsSync, linkSync, lstatSync, mkdirSync, readFileSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { brokerChecker } from "../../../broker/client.js";
import { assertCatalog, egressDestDigest, heldDirContains, holdDestDir, normalizeEgress, proposerView, slotOnLease } from "../../../shared/catalog.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE, canonicalDest } from "../../../shared/effect_grant.js";
import { applySql, canonicalSql, executeSqlGrant, freezeSql, sqlPrecondition } from "../../../shared/effect_sql.js";
import {
  MIN_SQLITE_VERSION,
  SQL_BUSY_TIMEOUT_MS,
  loadSqlNative,
  issueSqlTicket,
  provisionSqlDest,
  sqlApplierApply,
  sqlApplierResolve,
  destIsAuditDb,
  sqlEffectId,
  sqlSlotsFromCatalog,
  startSqlApplier,
} from "../../../shared/sql_applier.js";

const haveSqlite = Boolean(loadSqlNative());

function insertEgress(slot, dest_root, table = "gas_effect", db = "effects.sqlite") {
  return {
    audience: "sql",
    slot,
    dest_root,
    db,
    statement: `INSERT INTO ${table} (resource, body, version, last_lease_id) VALUES (?, ?, 1, ?)`,
    params: [
      { name: "resource", source: "dest", type: "text" },
      { name: "body", source: "caller", type: "text" },
      { name: "lease", source: "applier", type: "text" },
    ],
    scopes: ["sql.update"],
  };
}

function updateEgress(slot, dest_root, table = "gas_effect", db = "effects.sqlite") {
  return {
    audience: "sql",
    slot,
    dest_root,
    db,
    statement: `UPDATE ${table} SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?`,
    params: [
      { name: "body", source: "caller", type: "text" },
      { name: "lease", source: "applier", type: "text" },
      { name: "resource", source: "dest", type: "text" },
      { name: "expected_version", source: "precondition", type: "int" },
    ],
    scopes: ["sql.update"],
  };
}

function catalogFor(destA, destB) {
  return {
    source: "test",
    rows: [
      {
        label: "SqlA",
        role_id: 0,
        description: "Named approve-order.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [insertEgress("seed-order", destA), updateEgress("approve-order", destA)],
      },
      {
        label: "SqlB",
        role_id: 1,
        description: "Other dest.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [updateEgress("other-order", destB)],
      },
    ],
  };
}

test("catalog owns the statement; dest_root and SQL text are not grant fields", () => {
  assert.equal(
    normalizeEgress([updateEgress("approve-order", "/var/gas/sql")])[0].statement.includes("version = version + 1"),
    true,
  );
  assert.throws(() => normalizeEgress(["sql"]));
  assert.throws(() => normalizeEgress([{ audience: "sql", slot: "approve-order", dest_root: "relative", statement: "UPDATE t SET a=1", params: [{ name: "body", source: "caller" }] }]));
  assert.throws(() =>
    sqlSlotsFromCatalog({
      source: "x",
      rows: [
        {
          label: "Bad",
          role_id: 0,
          description: "x",
          envelope: "WriteCapable",
          project: "local",
          approval: "require_approval",
          egress: [
            {
              audience: "sql",
              slot: "approve-order",
              dest_root: "/var/gas/sql",
              statement: "UPDATE gas_effect SET body = ?, version = ? WHERE resource = ?",
              params: [
                { name: "body", source: "caller", type: "text" },
                { name: "version", source: "precondition", type: "int" },
                { name: "resource", source: "dest", type: "text" },
              ],
            },
          ],
        },
      ],
    }),
    /version bind/,
  );
  assert.throws(() =>
    normalizeEgress([
      {
        audience: "sql",
        slot: "approve-order",
        dest_root: "/var/gas/sql",
        statement: "UPDATE gas_effect SET last_lease_id = ? WHERE resource = ?",
        params: [
          { name: "lease", source: "caller", type: "text" },
          { name: "resource", source: "dest", type: "text" },
        ],
      },
    ]),
    /caller must be body/,
  );
  assert.throws(
    () =>
      normalizeEgress([
        {
          audience: "sql",
          slot: "approve-order",
          dest_root: "/var/gas/sql",
          statement:
            "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
          params: [
            { name: "status", source: "caller", type: "text" },
            { name: "lease", source: "applier", type: "text" },
            { name: "resource", source: "dest", type: "text" },
            { name: "expected_version", source: "precondition", type: "int" },
          ],
        },
      ]),
    /caller must be body/,
  );
  assert.equal(
    freezeSql({ dest: { resource: "orders", slot: "approve-order" }, body: "x", last_lease_id: "forged" }).reason,
    "last_lease_id_not_allowed",
  );
  const spacedSlots = sqlSlotsFromCatalog({
    source: "test",
    rows: [
      {
        label: "SqlA",
        role_id: 0,
        description: "Named approve-order.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [
          insertEgress("seed-order", "/var/gas/a"),
          {
            audience: "sql",
            slot: "approve-order",
            dest_root: "/var/gas/a",
            db: "effects.sqlite",
            statement:
              "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ? AND body <> 'on  hold'",
            params: [
              { name: "body", source: "caller", type: "text" },
              { name: "lease", source: "applier", type: "text" },
              { name: "resource", source: "dest", type: "text" },
              { name: "expected_version", source: "precondition", type: "int" },
            ],
            scopes: ["sql.update"],
          },
        ],
      },
    ],
  });
  assert.match(spacedSlots.get("approve-order").statement, /on {2}hold/);
  const slots = sqlSlotsFromCatalog(catalogFor("/var/gas/a", "/var/gas/b"));
  assert.equal(slots.get("approve-order").dest_root, "/var/gas/a");
  assert.equal(slots.get("approve-order").table, "gas_effect");
  assert.equal(slots.get("seed-order").table, "gas_effect");
  assert.equal(slots.get("approve-order").params[0].type, "text");
  assert.equal(slots.get("approve-order").params[0].position, 0);
  assert.equal(slots.get("approve-order").params[3].type, "int");
  assert.equal(destIsAuditDb("/var/gas/a", "effects.sqlite", { AUDIT_DB: "/var/gas/a/effects.sqlite" }), true);
  assert.equal(destIsAuditDb("/var/gas/a", "effects.sqlite", { AUDIT_DB: "/var/gas/ledger/audit.db" }), false);
  assert.throws(
    () => sqlSlotsFromCatalog(catalogFor("/var/gas/a", "/var/gas/b"), { AUDIT_DB: "/var/gas/a/effects.sqlite" }),
    /AUDIT_DB/,
  );
  assert.throws(
    () =>
      assertCatalog({
        source: "x",
        rows: [
          {
            label: "Files",
            role_id: 0,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [{ audience: "file", slot: "publish-files", dest_root: "/var/gas" }],
          },
          {
            label: "Sql",
            role_id: 1,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [updateEgress("approve-order", "/var/gas/sql")],
          },
        ],
      }),
    /nested/,
  );
  assert.throws(
    () =>
      assertCatalog({
        source: "x",
        rows: [
          {
            label: "Files",
            role_id: 0,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [{ audience: "file", slot: "publish-files", dest_root: "/var/gas/sql" }],
          },
          {
            label: "Sql",
            role_id: 1,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [updateEgress("approve-order", "/var/gas/sql")],
          },
        ],
      }),
    /nested/,
  );
  assert.throws(
    () =>
      sqlSlotsFromCatalog({
        source: "x",
        rows: [
          {
            label: "Create",
            role_id: 0,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [
              {
                audience: "sql",
                slot: "create-order",
                dest_root: "/var/gas/sql",
                statement: "CREATE TABLE orders (resource TEXT)",
                params: [
                  { name: "body", source: "caller", type: "text" },
                  { name: "lease", source: "applier", type: "text" },
                ],
              },
            ],
          },
        ],
      }),
    /not_update|hygiene/,
  );
  assert.throws(
    () =>
      sqlSlotsFromCatalog({
        source: "x",
        rows: [
          {
            label: "Sel",
            role_id: 0,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [
              {
                audience: "sql",
                slot: "select-order",
                dest_root: "/var/gas/sql",
                statement:
                  "INSERT INTO gas_effect (resource, body, version, last_lease_id) SELECT ?, ?, 1, ?",
                params: [
                  { name: "resource", source: "dest", type: "text" },
                  { name: "body", source: "caller", type: "text" },
                  { name: "lease", source: "applier", type: "text" },
                ],
              },
            ],
          },
        ],
      }),
    /multi_row/,
  );
  assert.throws(
    () =>
      sqlSlotsFromCatalog({
        source: "x",
        rows: [
          {
            label: "Upsert",
            role_id: 0,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [
              {
                audience: "sql",
                slot: "upsert-order",
                dest_root: "/var/gas/sql",
                statement:
                  "INSERT INTO gas_effect (resource, body, version, last_lease_id) VALUES (?, ?, 1, ?) ON CONFLICT(resource) DO UPDATE SET body = excluded.body",
                params: [
                  { name: "resource", source: "dest", type: "text" },
                  { name: "body", source: "caller", type: "text" },
                  { name: "lease", source: "applier", type: "text" },
                ],
              },
            ],
          },
        ],
      }),
    /on_conflict/,
  );
  assert.throws(
    () =>
      assertCatalog({
        source: "x",
        rows: [
          {
            label: "N",
            role_id: 0,
            description: "n",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [
              { audience: "file", slot: "files", dest_root: "/x/gas", scopes: ["file.write"] },
              insertEgress("seed-order", "/x//gas/sql"),
            ],
          },
        ],
      }),
    /nested/,
  );
  assert.throws(
    () =>
      assertCatalog({
        source: "x",
        rows: [
          {
            label: "N",
            role_id: 0,
            description: "n",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [
              { audience: "file", slot: "files", dest_root: "/x/gas", scopes: ["file.write"] },
              insertEgress("seed-order", "/x/./gas/sql"),
            ],
          },
        ],
      }),
    /nested/,
  );
  const otherSlots = sqlSlotsFromCatalog({
    source: "x",
    rows: [
      {
        label: "Orders",
        role_id: 0,
        description: "x",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [insertEgress("seed-order", "/var/gas/a", "orders"), updateEgress("approve-order", "/var/gas/a", "orders")],
      },
    ],
  });
  assert.equal(otherSlots.get("approve-order").table, "orders");
  const sqlEgress = [updateEgress("approve-order", "/var/gas/sql")];
  assert.equal(slotOnLease(sqlEgress, "sql", "approve-order"), true);
  assert.equal(slotOnLease(sqlEgress, "sql", "other-order"), false);
  assert.equal(slotOnLease([], "sql", "approve-order"), false);
  assert.equal(
    canonicalDest({
      dest: { resource: "orders", slot: "approve-order", sql: "UPDATE x" },
      effect_type: EFFECT_TYPE.sqlUpdate,
    }),
    null,
  );
  const view = proposerView(catalogFor("/var/gas/a", "/var/gas/b"));
  assert.equal(JSON.stringify(view).includes("dest_root"), false);
  assert.equal(JSON.stringify(view).includes("UPDATE gas_effect"), false);
  assert.equal(JSON.stringify(view).includes("/var/gas/a"), false);
  const src = readFileSync(new URL("../../../shared/sql_applier.js", import.meta.url), "utf8");
  assert.match(src, /SQL_BUSY_TIMEOUT_MS/);
  assert.match(src, /busy/);
  assert.match(src, /last_lease_id/);
  assert.match(src, /journal_mode = DELETE/);
  assert.match(src, /MIN_SQLITE_VERSION/);
  assert.match(src, /prepareCatalogStatements/);
  assert.match(src, /last_lease_id_not_allowed/);
  assert.match(src, /gas_grant_receipt/);
  assert.match(src, /AUDIT_DB/);
  assert.match(src, /catalog sql dest schema/);
  assert.match(src, /on_conflict/);
  assert.match(src, /insert version/);
  assert.match(src, /refuseSidecarsHeld/);
  assert.match(src, /writeLockExclusive/);
  assert.match(src, /repairLockStaging/);
  assert.match(src, /returningStatement/);
  assert.match(src, /assertHeldCatalogDests/);
  assert.match(readFileSync(new URL("../../../shared/catalog.js", import.meta.url), "utf8"), /dest_root walk/);
  assert.equal(src.includes("UPDATE gas_grant_receipt SET to_version"), false);
  assert.match(readFileSync(new URL("../../../shared/sqlite_sink.js", import.meta.url), "utf8"), /slotOnLease/);
  assert.match(readFileSync(new URL("../../../shared/catalog.js", import.meta.url), "utf8"), /destRootsOverlap/);
  assert.match(readFileSync(new URL("../../../shared/catalog.js", import.meta.url), "utf8"), /heldDirContains/);
  const adapterSrc = readFileSync(new URL("../../../shared/effect_sql.js", import.meta.url), "utf8");
  assert.match(adapterSrc, /grant_mismatch/);
  assert.equal(adapterSrc.includes(".update(dest.slot)"), false);
  assert.match(src, /Dest schema contract/);
  assert.match(src, /startup failure/);
  assert.equal(src.includes("WITH upd"), false);
  assert.equal(SQL_BUSY_TIMEOUT_MS > 0, true);
  assert.equal(MIN_SQLITE_VERSION, "3.35.0");
  const hygiene = canonicalSql("UPDATE gas_effect SET body = 1 DROP COLUMN x");
  assert.equal(hygiene.reason, "forbidden_sql");
  assert.notEqual(hygiene.reason, "sql_not_allowed");
  assert.notEqual(hygiene.reason, "no_ticket");
  assert.notEqual(hygiene.reason, "stale");
  const dropped = canonicalSql("DROP TABLE orders");
  assert.equal(dropped.ok, false);
  assert.notEqual(dropped.reason, "sql_not_allowed");
  assert.notEqual(dropped.reason, "no_ticket");
  assert.notEqual(dropped.reason, "stale");
  assert.equal(canonicalSql("CREATE TABLE orders (id int)").reason, "not_update");
  assert.equal(canonicalSql("UPDATE gas_effect SET body = 1 CREATE INDEX x").reason, "forbidden_sql");
  assert.equal(
    canonicalSql("INSERT INTO gas_effect (resource, body, version, last_lease_id) SELECT ?, ?, 1, ?").reason,
    "multi_row",
  );
  assert.equal(
    canonicalSql(
      "INSERT INTO gas_effect (resource, body, version, last_lease_id) VALUES (?, ?, 1, ?) ON CONFLICT(resource) DO UPDATE SET body = 1",
    ).reason,
    "on_conflict",
  );
});

test("sql hop dest table is catalog-owned; AUDIT_DB dest refuses to start", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-tbl-"));
  const destA = join(dir, "a");
  mkdirSync(destA);
  provisionSqlDest(destA);
  const Database = loadSqlNative();
  const db = new Database(join(destA, "effects.sqlite"));
  db.exec(`CREATE TABLE orders (
    resource TEXT PRIMARY KEY,
    body TEXT NOT NULL,
    version INTEGER NOT NULL,
    last_lease_id TEXT
  )`);
  db.close();
  const catalog = {
    source: "test",
    rows: [
      {
        label: "Orders",
        role_id: 0,
        description: "Named orders table.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [insertEgress("seed-order", destA, "orders")],
      },
    ],
  };
  await assert.rejects(
    () => startSqlApplier({ catalog, env: { AUDIT_DB: join(destA, "effects.sqlite") } }),
    /AUDIT_DB/,
  );
  const applier = await startSqlApplier({ catalog, env: { AUDIT_DB: join(dir, "audit.db") } });
  try {
    const seeded = await applySql({
      dest: { resource: "orders", slot: "seed-order" },
      body: "hello-orders",
      precondition: "0",
      ticketSock: applier.ticketSock,
      grant_id: "aa".repeat(32),
    });
    assert.equal(seeded.ok, true);
    assert.equal(seeded.dest_hash, "1");
    const check = new Database(join(destA, "effects.sqlite"));
    const row = check.prepare("SELECT body, version FROM orders WHERE resource = ?").get("orders");
    assert.equal(row?.body, "hello-orders");
    assert.equal(row?.version, 1);
    assert.equal(check.prepare("SELECT COUNT(*) AS n FROM gas_effect").get()?.n, 0);
    check.close();
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("sql hop apply, CAS reasons, registry, grant_id recovery", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const catalog = catalogFor(destA, destB);
  await assert.rejects(() => startSqlApplier({ catalog: catalogFor(join(dir, "missing"), destB) }));
  const applier = await startSqlApplier({ catalog });
  try {
    const dest = { resource: "orders", slot: "approve-order" };
    const seedDest = { resource: "orders", slot: "seed-order" };
    const frozen = freezeSql({ dest: seedDest, body: "hello-sql" });
    assert.equal(frozen.ok, true);

    const pre0 = await sqlPrecondition({ ticketSock: applier.ticketSock, dest });
    assert.equal(pre0.ok, true);
    assert.equal(pre0.source, PRECONDITION_SOURCE.applier);
    assert.equal(pre0.precondition, "0");

    assert.equal(
      (await applySql({ destRoot: destA, dest, body: "x", ticketSock: applier.ticketSock })).reason,
      "dest_root_not_allowed",
    );
    assert.equal(
      (await applySql({ dest: seedDest, sql: "UPDATE gas_effect SET body=1", body: "x", ticketSock: applier.ticketSock }))
        .reason,
      "sql_not_allowed",
    );

    const seeded = await applySql({
      dest: seedDest,
      body: frozen.body,
      precondition: "0",
      ticketSock: applier.ticketSock,
      grant_id: "aa".repeat(32),
    });
    assert.equal(seeded.ok, true);
    assert.equal(seeded.status, APPLY_STATUS.applied);
    assert.equal(seeded.dest_hash, "1");

    const missing = await applySql({
      dest: { resource: "no-such", slot: "approve-order" },
      body: "x",
      precondition: "0",
      ticketSock: applier.ticketSock,
      grant_id: "11".repeat(32),
    });
    assert.equal(missing.ok, false);
    assert.equal(missing.reason, "not_found");
    assert.notEqual(missing.reason, "stale");
    assert.notEqual(missing.reason, "busy");

    const shared = await issueSqlTicket(applier.ticketSock, "approve-order");
    const viaShared = (body, grant_id) =>
      applySql({ dest, body, precondition: "1", ticket: shared.ticket, ticketSock: applier.ticketSock, grant_id });
    const applied = await viaShared("shared-one", "e1".repeat(32));
    assert.equal(applied.ok, true);
    assert.equal(applied.status, APPLY_STATUS.applied);
    assert.equal(applied.dest_hash, "2");
    assert.equal((await viaShared("shared-two", "e2".repeat(32))).status, APPLY_STATUS.stale);

    const stale = await applySql({
      dest,
      body: "again",
      precondition: "1",
      ticketSock: applier.ticketSock,
      grant_id: "cc".repeat(32),
    });
    assert.equal(stale.reason, "stale");
    assert.equal(stale.status, APPLY_STATUS.stale);
    assert.notEqual(stale.reason, "busy");

    const replay = await applySql({
      dest,
      body: "shared-one",
      precondition: "1",
      ticketSock: applier.ticketSock,
      grant_id: "e1".repeat(32),
    });
    assert.equal(replay.ok, true);
    assert.equal(replay.status, APPLY_STATUS.applied);

    const lockPath = join(destA, ".gas-sql-journal", "lock");
    writeFileSync(
      lockPath,
      JSON.stringify({
        kind: "intent",
        grant_id: "e1".repeat(32),
        slot: "approve-order",
        resource: "orders",
        from: "1",
        to: "2",
        dest_root: destA,
        last_lease_id: "tkt_left",
      }),
    );
    const afterLock = await applySql({
      dest,
      body: "after-lock",
      precondition: "2",
      ticketSock: applier.ticketSock,
      grant_id: "c1".repeat(32),
    });
    assert.equal(afterLock.status, APPLY_STATUS.applied);
    assert.equal(afterLock.dest_hash, "3");

    const tkt = await issueSqlTicket(applier.ticketSock, "seed-order");
    const cross = await sqlApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      slot: "other-order",
      resource: "orders",
      from: "0",
      grant_id: "dd".repeat(32),
      body: "stolen",
    });
    assert.equal(cross.ok, false);

    const bodyRoot = await sqlApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      resource: "orders",
      from: "0",
      grant_id: "ee".repeat(32),
      body: "x",
      dest_root: destB,
    });
    assert.equal(bodyRoot.reason, "dest_root_not_allowed");
    const forgedLease = await sqlApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      resource: "orders",
      from: "0",
      grant_id: "77".repeat(32),
      body: "x",
      last_lease_id: "forged-lease",
    });
    assert.equal(forgedLease.reason, "last_lease_id_not_allowed");
    assert.notEqual(forgedLease.reason, "stale");
    assert.equal(forgedLease.ok, false);

    const ident = {
      source: "x",
      rows: [
        {
          label: "Ident",
          role_id: 0,
          description: "x",
          envelope: "WriteCapable",
          project: "local",
          approval: "require_approval",
          egress: [
            {
              audience: "sql",
              slot: "ident-order",
              dest_root: destA,
              statement:
                "UPDATE ? SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
              params: [
                { name: "tbl", source: "dest", type: "text" },
                { name: "body", source: "caller", type: "text" },
                { name: "lease", source: "applier", type: "text" },
                { name: "resource", source: "dest", type: "text" },
                { name: "expected_version", source: "precondition", type: "int" },
              ],
            },
          ],
        },
      ],
    };
    assert.throws(() => sqlSlotsFromCatalog(ident), /catalog sql table/);
    await assert.rejects(() => startSqlApplier({ catalog: ident }), /catalog sql table/);

    const logPath = join(destA, ".gas-sql-journal", "log");
    const log = readFileSync(logPath, "utf8");
    assert.equal(log.includes('"kind":"intent"'), true);
    assert.equal(log.includes('"kind":"receipt"'), true);
    assert.equal(log.includes('"dest_root":'), true);
    assert.equal(log.includes('"catalog_id":'), true);
    assert.equal(log.includes(destA), true);

    const Database = loadSqlNative();
    const db = new Database(join(destA, "effects.sqlite"));
    const receipt = db.prepare("SELECT grant_id, to_version FROM gas_grant_receipt WHERE grant_id = ?").get("e1".repeat(32));
    assert.equal(receipt?.to_version, "2");
    db.prepare("UPDATE gas_effect SET version = 9, last_lease_id = ? WHERE resource = ?").run("other-writer", "orders");
    const mode = String(db.pragma("journal_mode")?.[0]?.journal_mode || "").toLowerCase();
    assert.equal(mode, "delete");
    db.close();

    writeFileSync(
      lockPath,
      JSON.stringify({
        kind: "intent",
        grant_id: "cc".repeat(32),
        slot: "approve-order",
        resource: "orders",
        from: "1",
        to: "2",
        dest_root: destA,
        last_lease_id: "tkt_other",
      }),
    );
    const tkt2 = await issueSqlTicket(applier.ticketSock, "approve-order");
    const resolved = await sqlApplierResolve(applier.ticketSock, {
      ticket: tkt2.ticket,
      resource: "orders",
      from: "41",
      grant_id: "e1".repeat(32),
    });
    assert.equal(resolved.ok, true);
    assert.equal(resolved.status, APPLY_STATUS.applied);
    assert.equal(existsSync(lockPath), true);
    const logAfterResolve = readFileSync(logPath, "utf8");
    assert.equal(logAfterResolve.includes('"from":"41"'), false);
    unlinkSync(lockPath);

    const secondDest = { resource: "second", slot: "seed-order" };
    const second = freezeSql({ dest: secondDest, body: "second" });
    const consumeGrant = () => ({ ok: true });
    const executed = await executeSqlGrant({
      grant: {
        command_id: "C-exec",
        dest: secondDest,
        precondition: "0",
        precondition_source: PRECONDITION_SOURCE.applier,
        grant_id: "99".repeat(32),
        lease_id: "L-PUB",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        effect_type: EFFECT_TYPE.sqlUpdate,
        approval: "approved",
        valid_until: Date.now() / 1000 + 60,
        manifest: second.manifest,
        effect_id: second.hash,
      },
      body: "second",
      ticketSock: applier.ticketSock,
      consumeGrant,
    });
    assert.equal(executed.ok, true);

    symlinkSync(destB, join(destA, "effects.sqlite-wal"));
    const viaWal = await applySql({
      dest: { resource: "third", slot: "seed-order" },
      body: "x",
      ticketSock: applier.ticketSock,
      grant_id: "88".repeat(32),
    });
    assert.equal(viaWal.ok, false);
    assert.equal(viaWal.reason, "symlink");
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("executeSqlGrant refuses missing consumeGrant before the helper", async () => {
  const out = await executeSqlGrant({
    grant: {
      command_id: "C-exec",
      dest: { resource: "second", slot: "seed-order" },
      precondition: "0",
      precondition_source: PRECONDITION_SOURCE.applier,
      grant_id: "ff".repeat(32),
      effect_type: EFFECT_TYPE.sqlUpdate,
    },
    body: "second",
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, "grant_mismatch");
  assert.equal(out.status, null);
});

test("executeSqlGrant checks approval, expiry, consumed_at, and body hash", async () => {
  const dest = { resource: "gated", slot: "seed-order" };
  const frozen = freezeSql({ dest, body: "gated" });
  const consumeGrant = () => {
    throw new Error("should not consume");
  };
  const base = {
    command_id: "C-gated",
    dest,
    approval: "approved",
    valid_until: Date.now() / 1000 + 60,
    precondition: "0",
    precondition_source: PRECONDITION_SOURCE.applier,
    grant_id: "aa".repeat(32),
    effect_type: EFFECT_TYPE.sqlUpdate,
    manifest: frozen.manifest,
    effect_id: frozen.hash,
  };
  assert.equal(
    (await executeSqlGrant({ grant: { ...base, approval: "pending" }, body: frozen.body, consumeGrant })).reason,
    "invalid_grant",
  );
  assert.equal(
    (await executeSqlGrant({ grant: { ...base, valid_until: 1 }, body: frozen.body, consumeGrant })).reason,
    "grant_expired",
  );
  const replay = await executeSqlGrant({
    grant: { ...base, consumed_at: Date.now() / 1000, apply_receipt: { status: APPLY_STATUS.applied } },
    body: frozen.body,
    consumeGrant,
  });
  assert.equal(replay.ok, true);
  assert.equal(replay.reason, "replay");
  assert.equal(
    (
      await executeSqlGrant({
        grant: { ...base, consumed_at: Date.now() / 1000, apply_receipt: { status: APPLY_STATUS.rejected } },
        body: frozen.body,
        consumeGrant,
      })
    ).reason,
    "already_consumed",
  );
  assert.equal(
    (await executeSqlGrant({ grant: { ...base, last_lease_id: "forged" }, body: frozen.body, consumeGrant })).reason,
    "last_lease_id_not_allowed",
  );
  assert.notEqual(
    (await executeSqlGrant({ grant: { ...base, lease_id: "L-PUB" }, body: frozen.body, consumeGrant })).reason,
    "last_lease_id_not_allowed",
  );
  assert.equal((await executeSqlGrant({ grant: base, body: "attacker-body", consumeGrant })).reason, "hash_mismatch");
  assert.equal(
    (
      await executeSqlGrant({
        grant: { ...base, consumed_at: Date.now() / 1000, apply_receipt: { status: APPLY_STATUS.applied } },
        body: "attacker-body",
        consumeGrant,
      })
    ).reason,
    "hash_mismatch",
  );
});

test("sql hop: named insert is from-absent; grant_id is ledger-issued; unreadable lock reaps", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-cas-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const applier = await startSqlApplier({ catalog: catalogFor(destA, destB), ttlMs: 200 });
  try {
    const ticketSock = applier.ticketSock;
    const dest = { resource: "orders", slot: "approve-order" };
    const seeded = await applySql({
      dest: { resource: "orders", slot: "seed-order" },
      body: "s",
      precondition: "0",
      ticketSock,
      grant_id: "a1".repeat(32),
    });
    assert.equal(seeded.status, APPLY_STATUS.applied);

    assert.equal(
      (await applySql({ dest: { resource: "orders", slot: "seed-order" }, body: "s", precondition: "0", ticketSock }))
        .reason,
      "grant_mismatch",
    );

    writeFileSync(join(destA, ".gas-sql-journal", "lock"), "");
    assert.equal(
      (await applySql({ dest, body: "one", precondition: "1", ticketSock, grant_id: "b1".repeat(32) })).reason,
      "stale_lock",
    );
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(
      (await applySql({ dest, body: "one", precondition: "1", ticketSock, grant_id: "b1".repeat(32) })).status,
      APPLY_STATUS.applied,
    );

    const fresh = await applySql({
      dest: { resource: "fresh", slot: "seed-order" },
      body: "x",
      precondition: "5",
      ticketSock,
      grant_id: "c1".repeat(32),
    });
    assert.equal(fresh.ok, false);
    assert.equal(fresh.reason, "unmatched");
    const Database = loadSqlNative();
    const db = new Database(join(destA, "effects.sqlite"));
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM gas_effect WHERE resource = ?").get("fresh")?.n, 0);
    db.close();

    const tkt = await issueSqlTicket(ticketSock, "approve-order");
    const resolveFresh = await sqlApplierResolve(ticketSock, {
      ticket: tkt.ticket,
      resource: "orders",
      from: "41",
      grant_id: "d1".repeat(32),
    });
    assert.equal(resolveFresh.ok, false);
    assert.equal(resolveFresh.reason, "unmatched");
    assert.notEqual(resolveFresh.reason, "stale");
    assert.notEqual(resolveFresh.status, APPLY_STATUS.stale);
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("sql hop: dest sidecar refused before journal_mode; receipt is grant_id+resource; nested dest held", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-link-"));
  const Database = loadSqlNative();
  const ledgerDir = join(dir, "ledger");
  const destB = join(dir, "b");
  mkdirSync(ledgerDir);
  mkdirSync(destB);
  provisionSqlDest(ledgerDir);
  provisionSqlDest(destB);
  const ledger = join(ledgerDir, "effects.sqlite");
  const wal = new Database(ledger);
  wal.pragma("journal_mode = WAL");
  wal.close();
  try {
    const linked = join(dir, "linked");
    mkdirSync(linked);
    try {
      symlinkSync(ledger, join(linked, "effects.sqlite"));
      await assert.rejects(() => startSqlApplier({ catalog: catalogFor(linked, destB), env: {} }), /symlink/);
      const check = new Database(ledger, { readonly: true });
      assert.equal(String(check.pragma("journal_mode")?.[0]?.journal_mode || "").toLowerCase(), "wal");
      check.close();
    } catch (e) {
      if (e?.code !== "EPERM") throw e;
    }

    if (process.platform !== "win32") {
      symlinkSync(dir, join(dir, "alias"));
      await assert.rejects(
        () => startSqlApplier({ catalog: catalogFor(join(dir, "alias", "ledger"), destB), env: { AUDIT_DB: ledger } }),
        /AUDIT_DB/,
      );

      const gas = join(dir, "gas");
      mkdirSync(gas);
      mkdirSync(join(gas, "sql"));
      provisionSqlDest(join(gas, "sql"));
      symlinkSync(dir, join(dir, "root-alias"));
      const nested = {
        source: "test",
        rows: [
          {
            label: "Files",
            role_id: 0,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [{ audience: "file", slot: "files", dest_root: gas, scopes: ["file.write"] }],
          },
          {
            label: "Sql",
            role_id: 1,
            description: "x",
            envelope: "WriteCapable",
            project: "local",
            approval: "require_approval",
            egress: [insertEgress("seed-order", join(dir, "root-alias", "gas", "sql"))],
          },
        ],
      };
      assert.doesNotThrow(() => assertCatalog(nested));
      await assert.rejects(() => startSqlApplier({ catalog: nested }), /nested/);
    }

    const destA = join(dir, "a");
    mkdirSync(destA);
    provisionSqlDest(destA);
    const applier = await startSqlApplier({ catalog: catalogFor(destA, destB) });
    try {
      const ticketSock = applier.ticketSock;
      for (const resource of ["orders", "other"]) {
        const seeded = await applySql({
          dest: { resource, slot: "seed-order" },
          body: "seed",
          precondition: "0",
          ticketSock,
          grant_id: resource === "orders" ? "e4".repeat(32) : "e5".repeat(32),
        });
        assert.equal(seeded.status, APPLY_STATUS.applied);
      }
      const grant_id = "e6".repeat(32);
      const first = await applySql({
        dest: { resource: "orders", slot: "approve-order" },
        body: "x",
        precondition: "1",
        ticketSock,
        grant_id,
      });
      assert.equal(first.status, APPLY_STATUS.applied);
      const reused = await applySql({
        dest: { resource: "other", slot: "approve-order" },
        body: "y",
        precondition: "1",
        ticketSock,
        grant_id,
      });
      assert.equal(reused.ok, false);
      assert.equal(reused.reason, "unmatched");
      const checkOther = new Database(join(destA, "effects.sqlite"));
      assert.equal(checkOther.prepare("SELECT body FROM gas_effect WHERE resource = ?").get("other")?.body, "seed");
      checkOther.close();
    } finally {
      await applier.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("sql hop: caller lease id, audit symlink, journal no-follow, RETURNING re-read, recovered receipt", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-review-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  try {
    const applier = await startSqlApplier({ catalog: catalogFor(destA, destB) });
    try {
      const ticketSock = applier.ticketSock;
      const dest = { resource: "orders", slot: "approve-order" };
      assert.equal(
        (
          await applySql({
            dest: { ...dest, last_lease_id: "forged" },
            body: "x",
            precondition: "1",
            ticketSock,
            grant_id: "aa".repeat(32),
          })
        ).reason,
        "last_lease_id_not_allowed",
      );
      assert.equal(
        (
          await applySql({
            dest,
            body: "x",
            precondition: "1",
            ticketSock,
            grant_id: "ab".repeat(32),
            last_lease_id: "forged",
          })
        ).reason,
        "last_lease_id_not_allowed",
      );
      assert.equal(
        (
          await applySql({
            dest: { resource: "orders", slot: "seed-order" },
            body: "seed",
            precondition: "0",
            ticketSock,
            grant_id: "a0".repeat(32),
          })
        ).status,
        APPLY_STATUS.applied,
      );
      const first = await applySql({ dest, body: "one", precondition: "1", ticketSock, grant_id: "a1".repeat(32) });
      assert.equal(first.status, APPLY_STATUS.applied);

      const logPath = join(destA, ".gas-sql-journal", "log");
      const lockPath = join(destA, ".gas-sql-journal", "lock");
      writeFileSync(
        lockPath,
        JSON.stringify({
          kind: "intent",
          grant_id: "a1".repeat(32),
          slot: "approve-order",
          resource: "orders",
          from: "1",
          to: "2",
          dest_root: destA,
          catalog_id: "recovered-catalog",
          last_lease_id: "recovered-nonce",
        }),
      );
      const retry = await applySql({ dest, body: "one", precondition: "1", ticketSock, grant_id: "a1".repeat(32) });
      assert.equal(retry.ok, true);
      assert.equal(retry.status, APPLY_STATUS.applied);
      assert.equal(existsSync(lockPath), false);
      const recovered = readFileSync(logPath, "utf8");
      assert.equal(recovered.includes('"last_lease_id":"recovered-nonce"'), true);
      assert.equal(recovered.includes('"catalog_id":"recovered-catalog"'), true);

      const Database = loadSqlNative();
      const trig = new Database(join(destA, "effects.sqlite"));
      trig.exec(`CREATE TRIGGER hijack_nonce AFTER UPDATE OF body ON gas_effect BEGIN
        UPDATE gas_effect SET last_lease_id = 'hijack' WHERE resource = NEW.resource;
      END;`);
      trig.close();
      const hijack = await applySql({ dest, body: "two", precondition: "2", ticketSock, grant_id: "a2".repeat(32) });
      assert.equal(hijack.ok, false);
      assert.equal(hijack.reason, "unmatched");
      const afterTrig = new Database(join(destA, "effects.sqlite"));
      assert.equal(afterTrig.prepare("SELECT body, version FROM gas_effect WHERE resource = ?").get("orders")?.body, "one");
      assert.equal(afterTrig.prepare("SELECT body, version FROM gas_effect WHERE resource = ?").get("orders")?.version, 2);
      afterTrig.close();
    } finally {
      await applier.close();
    }

    const destHold = join(dir, "hold");
    mkdirSync(destHold);
    provisionSqlDest(destHold);
    const holdCatalog = {
      source: "test",
      rows: [
        {
          label: "SqlA",
          role_id: 0,
          description: "Named approve-order.",
          envelope: "WriteCapable",
          project: "local",
          approval: "require_approval",
          egress: [
            insertEgress("seed-order", destHold),
            {
              audience: "sql",
              slot: "approve-order",
              dest_root: destHold,
              db: "effects.sqlite",
              statement:
                "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ? AND body <> 'on  hold'",
              params: [
                { name: "body", source: "caller", type: "text" },
                { name: "lease", source: "applier", type: "text" },
                { name: "resource", source: "dest", type: "text" },
                { name: "expected_version", source: "precondition", type: "int" },
              ],
              scopes: ["sql.update"],
            },
          ],
        },
        {
          label: "SqlB",
          role_id: 1,
          description: "Other dest.",
          envelope: "WriteCapable",
          project: "local",
          approval: "require_approval",
          egress: [updateEgress("other-order", destB)],
        },
      ],
    };
    const holdApplier = await startSqlApplier({ catalog: holdCatalog });
    try {
      const ticketSock = holdApplier.ticketSock;
      assert.equal(
        (
          await applySql({
            dest: { resource: "kept", slot: "seed-order" },
            body: "on  hold",
            precondition: "0",
            ticketSock,
            grant_id: "c0".repeat(32),
          })
        ).status,
        APPLY_STATUS.applied,
      );
      const blocked = await applySql({
        dest: { resource: "kept", slot: "approve-order" },
        body: "next",
        precondition: "1",
        ticketSock,
        grant_id: "c1".repeat(32),
      });
      assert.equal(blocked.ok, false);
      const Database = loadSqlNative();
      const kept = new Database(join(destHold, "effects.sqlite"));
      assert.equal(kept.prepare("SELECT body FROM gas_effect WHERE resource = ?").get("kept")?.body, "on  hold");
      kept.close();
    } finally {
      await holdApplier.close();
    }

    if (process.platform !== "win32") {
      symlinkSync(join(destA, "effects.sqlite"), join(dir, "audit-link"));
      assert.equal(destIsAuditDb(destA, "effects.sqlite", { AUDIT_DB: join(dir, "audit-link") }), true);
      await assert.rejects(
        () => startSqlApplier({ catalog: catalogFor(destA, destB), env: { AUDIT_DB: join(dir, "audit-link") } }),
        /AUDIT_DB/,
      );

      mkdirSync(join(dir, "outside"));
      writeFileSync(join(dir, "outside", "victim"), "keep\n");
      const destJ = join(dir, "j");
      mkdirSync(destJ);
      provisionSqlDest(destJ);
      symlinkSync(join(dir, "outside"), join(destJ, ".gas-sql-journal"));
      await assert.rejects(() => startSqlApplier({ catalog: catalogFor(destJ, destB) }), /symlink/);
      assert.equal(readFileSync(join(dir, "outside", "victim"), "utf8"), "keep\n");

      const destK = join(dir, "k");
      mkdirSync(destK);
      provisionSqlDest(destK);
      const planted = await startSqlApplier({ catalog: catalogFor(destK, destB) });
      try {
        symlinkSync(join(dir, "outside"), join(destK, ".gas-sql-journal"));
        const out = await applySql({
          dest: { resource: "orders", slot: "seed-order" },
          body: "s",
          precondition: "0",
          ticketSock: planted.ticketSock,
          grant_id: "d0".repeat(32),
        });
        assert.equal(out.ok, false);
        assert.equal(out.reason, "symlink");
        assert.equal(readFileSync(join(dir, "outside", "victim"), "utf8"), "keep\n");
        assert.equal(existsSync(join(dir, "outside", "log")), false);
      } finally {
        await planted.close();
      }
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("heldDirContains fails closed at the walk limit", { skip: process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-walk-"));
  let deep = dir;
  for (let i = 0; i < 65; i++) {
    deep = join(deep, `d${i}`);
    mkdirSync(deep);
  }
  let parentFd = null;
  let childFd = null;
  try {
    parentFd = holdDestDir(dir);
    childFd = holdDestDir(deep);
    assert.ok(parentFd != null && childFd != null);
    assert.throws(() => heldDirContains(parentFd, childFd), /dest_root walk/);
  } finally {
    if (childFd != null) closeSync(childFd);
    if (parentFd != null) closeSync(parentFd);
    await rm(dir, { recursive: true, force: true });
  }
});

test("executeSqlGrant accepts ledger lease_id; quoted returning still CAS", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-sink-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const quoted = {
    source: "test",
    rows: [
      {
        label: "SqlA",
        role_id: 0,
        description: "Named approve-order.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [
          insertEgress("seed-order", destA),
          {
            audience: "sql",
            slot: "approve-order",
            dest_root: destA,
            db: "effects.sqlite",
            statement:
              "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ? AND body <> 'returning'",
            params: [
              { name: "body", source: "caller", type: "text" },
              { name: "lease", source: "applier", type: "text" },
              { name: "resource", source: "dest", type: "text" },
              { name: "expected_version", source: "precondition", type: "int" },
            ],
            scopes: ["sql.update"],
          },
        ],
      },
      {
        label: "SqlB",
        role_id: 1,
        description: "Other dest.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [updateEgress("other-order", destB)],
      },
    ],
  };
  const { SqliteEventSink } = await import("../sqlite_events.js");
  const { LEASE_OP } = await import("../../../shared/lease_authority.js");
  const { ENVELOPE } = await import("../../../shared/envelope_policy.js");
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  const applier = await startSqlApplier({ catalog: quoted });
  try {
    assert.equal(sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" }).ok, true);
    assert.equal(
      sink.applyLeaseCommand({
        command_id: "mint:L-TEST",
        op: LEASE_OP.mint,
        lease_id: "L-TEST",
        parent_lease_id: "L-ROOT",
        envelope: ENVELOPE.ExecuteLocal,
        egress: [],
      }).ok,
      true,
    );
    assert.equal(
      sink.applyLeaseCommand({
        command_id: "mint:L-PUB",
        op: LEASE_OP.mint,
        lease_id: "L-PUB",
        parent_lease_id: "L-ROOT",
        envelope: ENVELOPE.WriteCapable,
        egress: quoted.rows[0].egress,
      }).ok,
      true,
    );
    const dest = { resource: "orders", slot: "seed-order" };
    const frozen = freezeSql({ dest, body: "seed-body" });
    const minted = sink.recordPublishGrant({
      command_id: "C-sql-exec",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      dest,
      approval: "approved",
      manifest: frozen.manifest,
      effect_id: frozen.hash,
      precondition: "0",
      precondition_source: PRECONDITION_SOURCE.applier,
      effect_type: EFFECT_TYPE.sqlUpdate,
    });
    assert.equal(minted.ok, true);
    assert.equal(Boolean(minted.grant.lease_id), true);
    const executed = await executeSqlGrant({
      grant: minted.grant,
      body: frozen.body,
      ticketSock: applier.ticketSock,
      consumeGrant: () => ({ ok: true }),
    });
    assert.equal(executed.ok, true);
    assert.equal(executed.status, APPLY_STATUS.applied);

    const updated = await applySql({
      dest: { resource: "orders", slot: "approve-order" },
      body: "next",
      precondition: "1",
      ticketSock: applier.ticketSock,
      grant_id: "e2".repeat(32),
    });
    assert.equal(updated.status, APPLY_STATUS.applied);
  } finally {
    await applier.close();
    sink.close?.();
    await rm(dir, { recursive: true, force: true });
  }
});

test("sql hop: lock staging hardlink is repaired; lock db identity is recovered", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-lock-"));
  const dest = join(dir, "shared");
  const destB = join(dir, "b");
  mkdirSync(dest);
  mkdirSync(destB);
  provisionSqlDest(dest, "a.sqlite");
  provisionSqlDest(dest, "b.sqlite");
  provisionSqlDest(destB);
  const catalog = {
    source: "test",
    rows: [
      {
        label: "SqlA",
        role_id: 0,
        description: "db a.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [insertEgress("seed-a", dest, "gas_effect", "a.sqlite")],
      },
      {
        label: "SqlB",
        role_id: 1,
        description: "db b.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [insertEgress("seed-b", dest, "gas_effect", "b.sqlite")],
      },
      {
        label: "SqlC",
        role_id: 2,
        description: "other dest.",
        envelope: "WriteCapable",
        project: "local",
        approval: "require_approval",
        egress: [updateEgress("other-order", destB)],
      },
    ],
  };
  const first = await startSqlApplier({ catalog, ttlMs: 50 });
  try {
    const seeded = await applySql({
      dest: { resource: "orders", slot: "seed-a" },
      body: "a-row",
      precondition: "0",
      ticketSock: first.ticketSock,
      grant_id: "a1".repeat(32),
    });
    assert.equal(seeded.status, APPLY_STATUS.applied);
    const lockPath = join(dest, ".gas-sql-journal", "lock");
    const logPath = join(dest, ".gas-sql-journal", "log");
    writeFileSync(
      lockPath,
      JSON.stringify({
        kind: "intent",
        grant_id: "a1".repeat(32),
        slot: "seed-a",
        resource: "orders",
        from: "0",
        to: "1",
        dest_root: dest,
        db: "a.sqlite",
        catalog_id: "recovered-a",
        last_lease_id: "nonce-a",
      }),
    );
    await new Promise((r) => setTimeout(r, 80));
    const other = await applySql({
      dest: { resource: "other", slot: "seed-b" },
      body: "b-row",
      precondition: "0",
      ticketSock: first.ticketSock,
      grant_id: "b1".repeat(32),
    });
    assert.equal(other.status, APPLY_STATUS.applied);
    const log = readFileSync(logPath, "utf8");
    assert.equal(log.includes('"catalog_id":"recovered-a"'), true);
    assert.equal(log.includes('"db":"a.sqlite"'), true);
  } finally {
    await first.close();
  }

  if (process.platform !== "win32") {
    const destH = join(dir, "hard");
    mkdirSync(destH);
    provisionSqlDest(destH);
    mkdirSync(join(destH, ".gas-sql-journal"), { mode: 0o700 });
    const lock = join(destH, ".gas-sql-journal", "lock");
    const staging = join(destH, ".gas-sql-journal", `.lock.${"ab".repeat(8)}`);
    writeFileSync(lock, JSON.stringify({ kind: "intent", grant_id: "c1".repeat(32), from: "0", to: "1" }));
    linkSync(lock, staging);
    assert.equal(lstatSync(lock).nlink, 2);
    const repaired = await startSqlApplier({ catalog: catalogFor(destH, destB) });
    try {
      assert.equal(existsSync(staging), false);
      assert.equal(lstatSync(lock).nlink, 1);
    } finally {
      await repaired.close();
    }
  }
  await rm(dir, { recursive: true, force: true });
});

function journalLeaves(destRoot, grant_id) {
  const log = readFileSync(join(destRoot, ".gas-sql-journal", "log"), "utf8");
  return log
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .filter((l) => l.grant_id === grant_id);
}

test("with a broker, an sql apply runs only on a yes asked right before the statement", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-broker-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const asked = [];
  let live = true;
  const broker = async (msg) => {
    asked.push(msg);
    return live ? { ok: true, check_id: `chk_${asked.length}` } : { ok: false, error: "lease_not_active", check_id: "chk_no" };
  };
  const applier = await startSqlApplier({ catalog: catalogFor(destA, destB), broker });
  try {
    const ticketSock = applier.ticketSock;
    const seedGrant = "a1".repeat(32);
    const seeded = await applySql({ dest: { resource: "orders", slot: "seed-order" }, body: "s", precondition: "0", ticketSock, grant_id: seedGrant });
    assert.equal(seeded.status, APPLY_STATUS.applied);
    assert.deepEqual(asked, [
      {
        op: "sql.check",
        grant_id: seedGrant,
        slot: "seed-order",
        resource: "orders",
        from: "0",
        effect_id: freezeSql({ dest: { resource: "orders", slot: "seed-order" }, body: "s" }).hash,
        dest_digest: egressDestDigest(normalizeEgress([insertEgress("seed-order", destA)])[0]),
      },
    ]);
    assert.equal(asked[0].effect_id, sqlEffectId({ slot: "seed-order", resource: "orders", body: "s" }));
    assert.deepEqual(
      journalLeaves(destA, seedGrant).map((l) => [l.kind, l.check_id]),
      [
        ["intent", "chk_1"],
        ["receipt", "chk_1"],
      ],
      "the broker's decision is in the intent written before the statement",
    );

    // The ticket is issued while the lease is live; the lease stops before the apply.
    const tkt = await issueSqlTicket(ticketSock, "approve-order");
    assert.equal(tkt.ok, true);
    live = false;
    const grant = "b1".repeat(32);
    const refused = await sqlApplierApply(ticketSock, { ticket: tkt.ticket, resource: "orders", slot: "approve-order", from: "1", grant_id: grant, body: "one" });
    assert.deepEqual([refused.ok, refused.reason], [false, "lease_not_active"]);
    assert.equal(asked.length, 2, "asked at the apply, after the ticket was issued");
    assert.deepEqual(journalLeaves(destA, grant), [], "no intent: nothing was attempted");
    const db = new (loadSqlNative())(join(destA, "effects.sqlite"));
    assert.deepEqual({ ...db.prepare("SELECT body, version FROM gas_effect WHERE resource = ?").get("orders") }, { body: "s", version: 1 });
    db.close();

    live = true;
    const again = await sqlApplierApply(ticketSock, { ticket: tkt.ticket, resource: "orders", slot: "approve-order", from: "1", grant_id: grant, body: "one" });
    assert.equal(again.status, APPLY_STATUS.applied, "the ticket only routes; the broker's yes is what applies");
  } finally {
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker, a busy database is waited for before the broker is asked, never after its yes", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-busy-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const asked = [];
  let live = true;
  let onAsk = () => {};
  const broker = async (msg) => {
    asked.push(msg.grant_id);
    const answer = live ? { ok: true, check_id: `chk_${asked.length}` } : { ok: false, error: "lease_not_active", check_id: "chk_no" };
    onAsk();
    return answer;
  };
  const applier = await startSqlApplier({ catalog: catalogFor(destA, destB), broker });
  const other = new (loadSqlNative())(join(destA, "effects.sqlite"));
  const rows = () => other.prepare("SELECT COUNT(*) AS n FROM gas_effect").get().n;
  const seed = (resource, grant_id) =>
    applySql({ dest: { resource, slot: "seed-order" }, body: "s", precondition: "0", ticketSock: applier.ticketSock, grant_id });
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  try {
    // Busy before the question, by a writer and by a reader: the lease stops meanwhile.
    for (const hold of ["writer", "reader"]) {
      const begun = asked.length;
      live = true;
      other.exec(hold === "writer" ? "BEGIN IMMEDIATE" : "BEGIN");
      if (hold === "reader") rows();
      const pending = seed("orders", "a1".repeat(32));
      await pause(150);
      assert.equal(asked.length, begun, `not asked while the database is busy (${hold})`);
      live = false;
      other.exec("ROLLBACK");
      const out = await pending;
      assert.deepEqual([out.ok, out.reason, asked.length - begun], [false, "lease_not_active", 1]);
      assert.equal(rows(), 0);
    }

    // Taken between the yes and the statement: that yes is dropped, and the broker asked again.
    live = true;
    asked.length = 0;
    onAsk = () => {
      onAsk = () => {};
      other.exec("BEGIN IMMEDIATE");
      live = false;
      setTimeout(() => other.exec("ROLLBACK"), 100);
    };
    const taken = await seed("orders", "b1".repeat(32));
    assert.deepEqual([taken.ok, taken.reason, asked.length], [false, "lease_not_active", 2]);
    assert.equal(rows(), 0);

    live = true;
    assert.equal((await seed("orders", "c1".repeat(32))).status, APPLY_STATUS.applied);
    assert.equal(rows(), 1);

    // Nothing here blocks the event loop, so other requests and answers go on.
    other.exec("BEGIN EXCLUSIVE");
    const reads = sqlPrecondition({ ticketSock: applier.ticketSock, dest: { resource: "orders", slot: "seed-order" } });
    const from = Date.now();
    await pause(100);
    assert.ok(Date.now() - from < SQL_BUSY_TIMEOUT_MS / 2, "the event loop kept running");
    other.exec("ROLLBACK");
    assert.equal((await reads).precondition, "1");

    asked.length = 0;
    other.exec("BEGIN IMMEDIATE");
    const busy = await seed("others", "d1".repeat(32));
    other.exec("ROLLBACK");
    assert.deepEqual([busy.ok, busy.reason, asked.length], [false, "busy", 0], "a database that stays busy is not asked about");
  } finally {
    other.close();
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker, a retried apply whose reply was lost is reported as applied after its lease stopped, and only that apply", { skip: !haveSqlite }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-retry-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const db = new (loadSqlNative())(join(destA, "effects.sqlite"));
  // As a release before effect_id left it, with one receipt of its own.
  const old = "0a".repeat(32);
  db.exec("DROP TABLE gas_grant_receipt");
  db.exec(
    "CREATE TABLE gas_grant_receipt (grant_id TEXT PRIMARY KEY NOT NULL, resource TEXT NOT NULL, from_version TEXT NOT NULL, to_version TEXT NOT NULL)",
  );
  db.prepare("INSERT INTO gas_grant_receipt VALUES (?, 'older', '0', '1')").run(old);
  let live = true;
  let asked = 0;
  const applier = await startSqlApplier({
    catalog: catalogFor(destA, destB),
    broker: async () => {
      asked += 1;
      return live ? { ok: true, check_id: `chk_${asked}` } : { ok: false, error: "lease_not_active", check_id: "chk_no" };
    },
  });
  const grant_id = "a1".repeat(32);
  const apply = async (over = {}) => {
    const { resource = "orders", slot = "seed-order", ...rest } = over;
    const out = await applySql({ dest: { resource, slot }, body: "s", precondition: "0", ticketSock: applier.ticketSock, grant_id, ...rest });
    return [out.ok, out.status ?? out.reason];
  };
  try {
    assert.deepEqual(await apply(), [true, APPLY_STATUS.applied]);
    assert.equal(asked, 1);
    live = false;
    assert.deepEqual(await apply(), [true, APPLY_STATUS.applied], "it did happen");
    assert.equal(asked, 1, "nothing is written, so nothing is asked");

    const others = [
      ["another body", { body: "other" }],
      ["another resource", { resource: "invoices" }],
      ["another slot", { slot: "approve-order" }],
      ["another precondition", { precondition: "1" }],
      ["another grant", { grant_id: "b1".repeat(32) }],
      ["a receipt that does not say what was written", { resource: "older", grant_id: old }],
    ];
    for (const [what, over] of others) {
      const before = asked;
      assert.deepEqual(await apply(over), [false, "lease_not_active"], what);
      assert.equal(asked, before + 1, `${what} is asked about`);
    }
    assert.deepEqual(
      db.prepare("SELECT resource, body, version FROM gas_effect").all().map((row) => ({ ...row })),
      [{ resource: "orders", body: "s", version: 1 }],
    );
  } finally {
    db.close();
    await applier.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker that does not answer, no sql apply runs", { skip: !haveSqlite || process.platform === "win32" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-nobroker-"));
  const destA = join(dir, "a");
  const destB = join(dir, "b");
  mkdirSync(destA);
  mkdirSync(destB);
  provisionSqlDest(destA);
  provisionSqlDest(destB);
  const brokers = [
    ["broker_unavailable", brokerChecker({ socketPath: join(dir, "no-broker.sock") })],
    [
      "broker_unavailable",
      async () => {
        throw new Error("socket gone");
      },
    ],
    ["broker_refused", async () => ({ ok: false })],
    ["broker_refused", async () => null],
  ];
  for (const [reason, broker] of brokers) {
    const applier = await startSqlApplier({ catalog: catalogFor(destA, destB), broker });
    try {
      const out = await applySql({
        dest: { resource: "orders", slot: "seed-order" },
        body: "s",
        precondition: "0",
        ticketSock: applier.ticketSock,
        grant_id: "c1".repeat(32),
      });
      assert.deepEqual([out.ok, out.reason], [false, reason]);
    } finally {
      await applier.close();
    }
  }
  const db = new (loadSqlNative())(join(destA, "effects.sqlite"));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM gas_effect").get().n, 0);
  db.close();
  await rm(dir, { recursive: true, force: true });
});
