#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: sql.update hop. Catalog owns the statement. Ticket is a slot index.
// One transaction (not a CTE). Recovery matches last_lease_id. Not a
// boundary: the gateway can still write. SQLite dest proves grant+CAS, not
// credential isolation.

import { mkdirSync, readFileSync, symlinkSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE } from "../shared/envelope_policy.js";
import { APPLY_STATUS, EFFECT_TYPE, PRECONDITION_SOURCE } from "../shared/effect_grant.js";
import { applySql, canonicalSql, executeSqlGrant, freezeSql, sqlPrecondition } from "../shared/effect_sql.js";
import {
  issueSqlTicket,
  loadSqlNative,
  sqlApplierApply,
  sqlApplierResolve,
  provisionSqlDest,
  startSqlApplier,
} from "../shared/sql_applier.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

if (!loadSqlNative()) fail("better-sqlite3 required");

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

const isolate = resolve(process.env.SQL_HALO_ISOLATE || join(STACK, "artifacts", "sql-hop-halo"));
await rm(isolate, { recursive: true, force: true });
await mkdir(isolate, { recursive: true });
const destA = join(isolate, "dest-a");
const destB = join(isolate, "dest-b");
mkdirSync(destA, { recursive: true });
mkdirSync(destB, { recursive: true });
provisionSqlDest(destA);
provisionSqlDest(destB);

const catalog = {
  source: "halo-sql-hop",
  note: "Operator-pinned statement registry. Jev never sees egress.",
  rows: [
    {
      label: "SqlPublish",
      description: "Named approve-order on the operator dest.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [insertEgress("seed-order", destA), updateEgress("approve-order", destA)],
    },
    {
      label: "SqlOther",
      description: "Second operator dest.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [updateEgress("other-order", destB)],
    },
  ],
};

const applier = await startSqlApplier({ catalog });
const sink = new SqliteEventSink({ dbPath: join(isolate, "audit.db") });
sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
sink.applyLeaseCommand({
  command_id: "mint:L-TEST",
  op: LEASE_OP.mint,
  lease_id: "L-TEST",
  parent_lease_id: "L-ROOT",
  envelope: ENVELOPE.ExecuteLocal,
  egress: [],
});
sink.applyLeaseCommand({
  command_id: "mint:L-PUB",
  op: LEASE_OP.mint,
  lease_id: "L-PUB",
  parent_lease_id: "L-ROOT",
  envelope: ENVELOPE.WriteCapable,
  egress: catalog.rows[0].egress,
});

const seedDest = { resource: "orders", slot: "seed-order" };
const dest = { resource: "orders", slot: "approve-order" };
const frozen = freezeSql({ dest: seedDest, body: "halo-sql-hop" });
if (!frozen.ok) fail("freeze");

const drop = freezeSql({ sql: "DROP TABLE orders", dest: seedDest, body: "x" });
if (drop.reason !== "sql_not_allowed") fail(`caller sql ${drop.reason}`);
if (drop.reason === "forbidden_sql" || drop.reason === "no_ticket") fail("hygiene vs grant");
const hygiene = canonicalSql("UPDATE gas_effect SET body = 1 DROP COLUMN x");
if (hygiene.reason !== "forbidden_sql") fail(`hygiene ${hygiene.reason}`);
if (hygiene.reason === "sql_not_allowed" || hygiene.reason === "no_ticket" || hygiene.reason === "stale") {
  fail("hygiene looked like grant");
}

const pre = await sqlPrecondition({ ticketSock: applier.ticketSock, dest });
if (!pre.ok || pre.source !== PRECONDITION_SOURCE.applier) fail(`precondition ${pre.reason}`);
if (pre.precondition !== "0") fail("empty dest should be 0");

const rooted = await applySql({
  destRoot: destA,
  dest: seedDest,
  body: frozen.body,
  ticketSock: applier.ticketSock,
});
if (rooted.reason !== "dest_root_not_allowed") fail(`dest_root arg ${rooted.reason}`);

const minted = sink.recordPublishGrant({
  command_id: "C-sql",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest: seedDest,
  approval: "approved",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: pre.precondition,
  precondition_source: pre.source,
  effect_type: EFFECT_TYPE.sqlUpdate,
});
if (!minted.ok) fail(`grant ${minted.reason}`);
if (JSON.stringify(minted.grant.dest).includes("dest_root")) fail("grant dest leaked dest_root");
if (JSON.stringify(minted.grant.dest).includes("UPDATE")) fail("grant dest leaked statement");

const applied = await executeSqlGrant({
  grant: minted.grant,
  body: frozen.body,
  ticketSock: applier.ticketSock,
  consumeGrant: (id, receipt) => sink.consumePublishGrant(id, receipt),
});
if (!applied.ok || applied.status !== APPLY_STATUS.applied) fail(`apply ${applied.reason}`);
if (applied.dest_hash !== "1") fail("seed version");

const stale = await applySql({
  dest,
  body: "next",
  precondition: "0",
  ticketSock: applier.ticketSock,
});
if (stale.reason !== "stale" || stale.status !== APPLY_STATUS.stale) fail(`stale ${stale.reason}`);
if (stale.reason === "busy") fail("stale must not be busy");

const missing = await applySql({
  dest: { resource: "no-row", slot: "approve-order" },
  body: "x",
  precondition: "0",
  ticketSock: applier.ticketSock,
});
if (missing.reason !== "not_found") fail(`not_found ${missing.reason}`);
if (missing.reason === "stale") fail("not_found collapsed into stale");

const next = await applySql({
  dest,
  body: "next",
  precondition: "1",
  ticketSock: applier.ticketSock,
  grant_id: "bb".repeat(32),
});
if (!next.ok) fail(`update ${next.reason}`);

const tktA = await issueSqlTicket(applier.ticketSock, "seed-order");
const cross = await sqlApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  slot: "other-order",
  resource: "orders",
  from: "0",
  grant_id: "ab".repeat(32),
  body: frozen.body,
});
if (cross.ok) fail("cross-slot");

const destRootBody = await sqlApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  resource: "orders",
  from: "0",
  grant_id: "cd".repeat(32),
  body: frozen.body,
  dest_root: destB,
});
if (destRootBody.reason !== "dest_root_not_allowed") fail(`body dest_root ${destRootBody.reason}`);

const forgedLease = await sqlApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  resource: "orders",
  from: "0",
  grant_id: "99".repeat(32),
  body: frozen.body,
  last_lease_id: "forged-lease",
});
if (forgedLease.reason !== "last_lease_id_not_allowed") fail(`caller lease ${forgedLease.reason}`);

const sqlBody = await sqlApplierApply(applier.ticketSock, {
  ticket: tktA.ticket,
  resource: "orders",
  from: "0",
  grant_id: "ef".repeat(32),
  body: frozen.body,
  sql: "UPDATE gas_effect SET body=1",
});
if (sqlBody.reason !== "sql_not_allowed") fail(`body sql ${sqlBody.reason}`);

const Database = loadSqlNative();
const db = new Database(join(destA, "effects.sqlite"));
const mode = String(db.pragma("journal_mode")?.[0]?.journal_mode || "").toLowerCase();
if (mode !== "delete") fail(`journal_mode ${mode}`);
db.prepare("UPDATE gas_effect SET version = 3, last_lease_id = ? WHERE resource = ?").run("other-writer", "orders");
db.close();

const tktB = await issueSqlTicket(applier.ticketSock, "approve-order");
const resolved = await sqlApplierResolve(applier.ticketSock, {
  ticket: tktB.ticket,
  resource: "orders",
  from: "2",
  grant_id: "bb".repeat(32),
});
if (resolved.ok || resolved.status === APPLY_STATUS.applied) fail("recovery last_lease_id");
if (resolved.reason !== "stale") fail(`recovery reason ${resolved.reason}`);

const log = readFileSync(join(destA, ".gas-sql-journal", "log"), "utf8");
if (!log.includes('"kind":"intent"') || !log.includes('"kind":"receipt"')) fail("journal");
if (!log.includes('"dest_root":') || !log.includes('"catalog_id":') || !log.includes(destA)) {
  fail("journal dest_root/catalog_id");
}

symlinkSync(destB, join(destA, "effects.sqlite-wal"));
const viaWal = await applySql({
  dest: { resource: "third", slot: "seed-order" },
  body: "x",
  ticketSock: applier.ticketSock,
});
if (viaWal.ok || viaWal.reason !== "symlink") fail(`wal sidecar ${viaWal.reason}`);

const grant = sink.publishGrant("C-sql");
if (!grant?.consumed_at || grant.apply_receipt?.status !== APPLY_STATUS.applied) fail("receipt");
if (grant.precondition_source !== PRECONDITION_SOURCE.applier) fail("precondition_source");

await applier.close();
sink.close();
console.log("PASS sql hop");
console.log(`DEST ${destA}`);
console.log(`GRANT ${grant.grant_id}`);
void STACK;
