// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";

import {
  APPLY_STATUS,
  EFFECT_TYPE,
  FILE_WRITE_DESCRIPTOR,
  MAIL_SEND_DESCRIPTOR,
  REVERSIBILITY,
  SQL_UPDATE_DESCRIPTOR,
  VERIFIABILITY,
  canonicalDest,
  destLooksLikeSecret,
  descriptorFor,
  isNamedHuman,
  requiresNamedHuman,
} from "../../../shared/effect_grant.js";
import { applyFile, FILE_EMPTY, freezeFile } from "../../../shared/effect_file.js";
import { applySql, freezeSql, SQL_EMPTY, sqlPrecondition } from "../../../shared/effect_sql.js";
import { applyMail, freezeMail } from "../../../shared/effect_mail.js";
import { SqliteEventSink } from "../sqlite_events.js";

test("sql/file/mail descriptors stamp from the registry; unknown stays closed", () => {
  assert.equal(descriptorFor("sql.update").verifiability, VERIFIABILITY.transition);
  assert.equal(descriptorFor("sql.update").reversibility, REVERSIBILITY.recoverableEffort);
  assert.equal(descriptorFor("sql.update").credential_handle, "cred://sql");
  assert.equal(descriptorFor("file.write").verifiability, VERIFIABILITY.verification);
  assert.equal(descriptorFor("mail.send").verifiability, VERIFIABILITY.attribution);
  assert.equal(descriptorFor("mail.send").reversibility, REVERSIBILITY.irreversible);
  assert.equal(requiresNamedHuman(MAIL_SEND_DESCRIPTOR), true);
  assert.equal(requiresNamedHuman(SQL_UPDATE_DESCRIPTOR), false);
  assert.equal(requiresNamedHuman(FILE_WRITE_DESCRIPTOR), false);
  assert.equal(descriptorFor("smtp.send"), null);
  assert.equal(isNamedHuman("ops"), false);
  assert.equal(isNamedHuman("alice@amd.com"), true);
});

test("canonical dest refuses DSNs and git-shaped sql rows", () => {
  assert.equal(
    canonicalDest({ dest: { resource: "postgres://x:y@h/db" }, effect_type: EFFECT_TYPE.sqlUpdate }),
    null,
  );
  assert.equal(
    canonicalDest({
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      effect_type: EFFECT_TYPE.sqlUpdate,
    }),
    null,
  );
  assert.deepEqual(
    canonicalDest({ dest: { resource: "orders" }, effect_type: EFFECT_TYPE.sqlUpdate }),
    { resource: "orders" },
  );
  assert.equal(destLooksLikeSecret("postgres://u:p@h/db"), true);
  assert.equal(destLooksLikeSecret("orders"), false);
});

test("ledger mints sql/file/mail; git-shaped sql and mail without a named human fail", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-led-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    const statement = [{ path: "statement", hash: "sha256:" + "a".repeat(64) }];
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-sql-git",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest: statement,
        commit_sha: "b".repeat(40),
        precondition: "0".repeat(40),
        effect_type: EFFECT_TYPE.sqlUpdate,
      }).ok,
      false,
    );
    const sql = sink.recordPublishGrant({
      command_id: "C-sql",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      dest: { resource: "orders" },
      approval: "approved",
      manifest: statement,
      precondition: "0".repeat(40),
      effect_type: EFFECT_TYPE.sqlUpdate,
    });
    assert.equal(sql.ok, true);
    assert.equal(sql.grant.effect_type, "sql.update");
    assert.equal(sql.grant.verifiability, VERIFIABILITY.transition);
    assert.equal(sql.grant.credential_handle, "cred://sql");
    assert.deepEqual(sql.grant.dest, { resource: "orders" });
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-mail-ops",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { to: "alice@amd.com" },
        approval: "approved",
        named_approver: "ops",
        manifest: [{ path: "message", hash: "sha256:" + "c".repeat(64) }],
        precondition: "0".repeat(40),
        effect_type: EFFECT_TYPE.mailSend,
      }).ok,
      false,
    );
    const mail = sink.recordPublishGrant({
      command_id: "C-mail",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      dest: { to: "alice@amd.com" },
      approval: "approved",
      named_approver: "alice@amd.com",
      manifest: [{ path: "message", hash: "sha256:" + "c".repeat(64) }],
      precondition: "0".repeat(40),
      effect_type: EFFECT_TYPE.mailSend,
    });
    assert.equal(mail.ok, true);
    assert.equal(mail.grant.verifiability, VERIFIABILITY.attribution);
    assert.equal(mail.grant.named_approver, "alice@amd.com");
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("file apply CAS-writes; stale dest does not land", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-file-"));
  try {
    const dest = { path: "out/MARKER" };
    const frozen = freezeFile("vm-only\n");
    const first = applyFile({
      destRoot: dir,
      dest,
      precondition: FILE_EMPTY,
      bytes: "vm-only\n",
      ticket: "tkt_file",
    });
    assert.equal(first.ok, true);
    assert.equal(first.status, APPLY_STATUS.applied);
    assert.equal(await readFile(join(dir, "out/MARKER"), "utf8"), "vm-only\n");
    const stale = applyFile({
      destRoot: dir,
      dest,
      precondition: FILE_EMPTY,
      bytes: "other\n",
      ticket: "tkt_file",
    });
    assert.equal(stale.ok, false);
    assert.equal(stale.reason, "stale_dest");
    assert.equal(await readFile(join(dir, "out/MARKER"), "utf8"), "vm-only\n");
    const replay = applyFile({
      destRoot: dir,
      dest,
      precondition: frozen.hash,
      bytes: "vm-only\n",
      ticket: "tkt_file",
    });
    assert.equal(replay.ok, true);
    assert.equal(applyFile({ destRoot: dir, dest, precondition: FILE_EMPTY, bytes: "x", ticket: "ghp_no" }).ok, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("sql apply CAS-updates a version token; DSN dest and DROP refuse", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-sql-"));
  const dbPath = join(dir, "dest.db");
  try {
    assert.equal(freezeSql({ sql: "DROP TABLE orders" }).ok, false);
    assert.equal(freezeSql({ sql: "UPDATE orders SET n=1; DROP TABLE x" }).ok, false);
    const frozen = freezeSql({ sql: "UPDATE orders SET n = ?", params: [1] });
    assert.equal(frozen.ok, true);
    const dest = { resource: "orders" };
    const pre = sqlPrecondition(dbPath, dest);
    assert.equal(pre.precondition, SQL_EMPTY);
    const first = applySql({
      dbPath,
      dest,
      precondition: SQL_EMPTY,
      sql: "UPDATE orders SET n = ?",
      params: [1],
      ticket: "tkt_sql",
    });
    assert.equal(first.ok, true);
    assert.equal(first.status, APPLY_STATUS.applied);
    const stale = applySql({
      dbPath,
      dest,
      precondition: SQL_EMPTY,
      sql: "UPDATE orders SET n = ?",
      params: [2],
      ticket: "tkt_sql",
    });
    assert.equal(stale.reason, "stale_dest");
    const next = sqlPrecondition(dbPath, dest);
    const second = applySql({
      dbPath,
      dest,
      precondition: next.precondition,
      sql: "UPDATE orders SET n = ?",
      params: [2],
      ticket: "tkt_sql",
    });
    assert.equal(second.ok, true);
    assert.equal(
      applySql({
        dbPath,
        dest: { resource: "postgres://u:p@h/db" },
        precondition: SQL_EMPTY,
        sql: "UPDATE orders SET n = ?",
        params: [1],
        ticket: "tkt_sql",
      }).ok,
      false,
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("mail apply needs a named human and a ticket; transport never sees a password", async () => {
  const frozen = freezeMail({ subject: "pub", body: "ok" });
  assert.equal(frozen.ok, true);
  let seen;
  const refuse = applyMail({
    dest: { to: "alice@amd.com" },
    named_approver: "ops",
    subject: "pub",
    body: "ok",
    ticket: "tkt_mail",
    transport: () => ({ ok: true }),
  });
  assert.equal(refuse.reason, "named_human_required");
  const sent = applyMail({
    dest: { to: "alice@amd.com" },
    named_approver: "alice@amd.com",
    subject: "pub",
    body: "ok",
    ticket: "tkt_mail",
    transport: (args) => {
      seen = args;
      return { ok: true };
    },
  });
  assert.equal(sent.ok, true);
  assert.equal(sent.status, APPLY_STATUS.applied);
  assert.equal(seen.to, "alice@amd.com");
  assert.equal(seen.ticket, "tkt_mail");
  assert.equal(JSON.stringify(seen).includes("password"), false);
});

test("broker.js does not learn SQL or SMTP", () => {
  const broker = readFileSync(new URL("../broker.js", import.meta.url), "utf8");
  assert.equal(/postgres:\/\//i.test(broker), false);
  assert.equal(/smtp/i.test(broker), false);
  assert.equal(/UPDATE orders/i.test(broker), false);
  assert.equal(broker.includes("gas_effect"), false);
});
