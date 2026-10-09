// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, symlinkSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress, proposerView } from "../../../shared/catalog.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE, canonicalDest } from "../../../shared/effect_grant.js";
import { applySql, canonicalSql, executeSqlGrant, freezeSql, sqlPrecondition } from "../../../shared/effect_sql.js";
import {
  MIN_SQLITE_VERSION,
  SQL_BUSY_TIMEOUT_MS,
  loadSqlNative,
  issueSqlTicket,
  prepareCatalogStatements,
  provisionSqlDest,
  sqlApplierApply,
  sqlApplierResolve,
  sqlSlotsFromCatalog,
  startSqlApplier,
} from "../../../shared/sql_applier.js";

const haveSqlite = Boolean(loadSqlNative());

function insertEgress(slot, dest_root) {
  return {
    audience: "sql",
    slot,
    dest_root,
    db: "effects.sqlite",
    statement: "INSERT INTO gas_effect (resource, body, version, last_lease_id) VALUES (?, ?, 1, ?)",
    params: [
      { name: "resource", source: "dest", type: "text" },
      { name: "body", source: "caller", type: "text" },
      { name: "lease", source: "applier", type: "text" },
    ],
    scopes: ["sql.update"],
  };
}

function updateEgress(slot, dest_root) {
  return {
    audience: "sql",
    slot,
    dest_root,
    db: "effects.sqlite",
    statement:
      "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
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
        description: "Named approve-order.",
        envelope: "WriteCapable",
        authority_boundary: true,
        approval: "require_approval",
        egress: [insertEgress("seed-order", destA), updateEgress("approve-order", destA)],
      },
      {
        label: "SqlB",
        description: "Other dest.",
        envelope: "WriteCapable",
        authority_boundary: true,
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
          description: "x",
          envelope: "WriteCapable",
          authority_boundary: true,
          approval: "require_approval",
          egress: [
            {
              audience: "sql",
              slot: "approve-order",
              dest_root: "/var/gas/sql",
              statement: "UPDATE gas_effect SET body = ?, version = ? WHERE resource = ?",
              params: [
                { name: "body", source: "caller" },
                { name: "version", source: "precondition" },
                { name: "resource", source: "dest" },
              ],
            },
          ],
        },
      ],
    }),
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
  );
  const slots = sqlSlotsFromCatalog(catalogFor("/var/gas/a", "/var/gas/b"));
  assert.equal(slots.get("approve-order").dest_root, "/var/gas/a");
  assert.equal(slots.get("approve-order").params[0].type, "text");
  assert.equal(slots.get("approve-order").params[0].position, 0);
  assert.equal(slots.get("approve-order").params[3].type, "int");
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
});

test("sql hop apply, CAS reasons, registry, last_lease_id recovery", { skip: !haveSqlite }, async () => {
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

    const applied = await applySql({
      dest,
      body: "next",
      precondition: "1",
      ticketSock: applier.ticketSock,
      grant_id: "bb".repeat(32),
    });
    assert.equal(applied.ok, true);
    assert.equal(applied.status, APPLY_STATUS.applied);
    assert.equal(applied.dest_hash, "2");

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
      body: "next",
      precondition: "1",
      ticketSock: applier.ticketSock,
      grant_id: "bb".repeat(32),
    });
    assert.equal(replay.ok, true);
    assert.equal(replay.status, APPLY_STATUS.applied);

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
          description: "x",
          envelope: "WriteCapable",
          authority_boundary: true,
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
    const identSlots = sqlSlotsFromCatalog(ident);
    assert.throws(() => prepareCatalogStatements(identSlots));
    await assert.rejects(() => startSqlApplier({ catalog: ident }));

    const logPath = join(destA, ".gas-sql-journal", "log");
    const log = readFileSync(logPath, "utf8");
    assert.equal(log.includes('"kind":"intent"'), true);
    assert.equal(log.includes('"kind":"receipt"'), true);
    assert.equal(log.includes('"dest_root":'), true);
    assert.equal(log.includes('"catalog_id":'), true);
    assert.equal(log.includes(destA), true);

    const Database = loadSqlNative();
    const db = new Database(join(destA, "effects.sqlite"));
    db.prepare("UPDATE gas_effect SET version = 3, last_lease_id = ? WHERE resource = ?").run("other-writer", "orders");
    const mode = String(db.pragma("journal_mode")?.[0]?.journal_mode || "").toLowerCase();
    assert.equal(mode, "delete");
    db.close();

    const tkt2 = await issueSqlTicket(applier.ticketSock, "approve-order");
    const resolved = await sqlApplierResolve(applier.ticketSock, {
      ticket: tkt2.ticket,
      resource: "orders",
      from: "2",
      grant_id: "bb".repeat(32),
    });
    assert.equal(resolved.ok, false);
    assert.equal(resolved.reason, "stale");
    assert.notEqual(resolved.status, APPLY_STATUS.applied);

    const executed = await executeSqlGrant({
      grant: {
        command_id: "C-exec",
        dest: { resource: "second", slot: "seed-order" },
        precondition: "0",
        precondition_source: PRECONDITION_SOURCE.applier,
        grant_id: "99".repeat(32),
        effect_type: EFFECT_TYPE.sqlUpdate,
      },
      body: "second",
      ticketSock: applier.ticketSock,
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
