// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";

import {
  EFFECT_TYPE,
  FILE_WRITE_DESCRIPTOR,
  MAIL_SEND_DESCRIPTOR,
  PRECONDITION_SOURCE,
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
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { ENVELOPE } from "../../../shared/envelope_policy.js";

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
  assert.equal(
    canonicalDest({
      dest: { path: "out/MARKER", slot: "publish-files", dest_root: "/tmp/evil" },
      effect_type: EFFECT_TYPE.fileWrite,
    }),
    null,
  );
  assert.deepEqual(
    canonicalDest({ dest: { path: "out/MARKER", slot: "publish-files" }, effect_type: EFFECT_TYPE.fileWrite }),
    { path: "out/MARKER", slot: "publish-files" },
  );
  assert.equal(
    canonicalDest({ dest: { path: "out/MARKER" }, effect_type: EFFECT_TYPE.fileWrite }),
    null,
  );
  assert.equal(destLooksLikeSecret("postgres://u:p@h/db"), true);
  assert.equal(destLooksLikeSecret("orders"), false);
  assert.equal(destLooksLikeSecret("gho_standingtoken"), true);
  assert.equal(destLooksLikeSecret("ghu_standingtoken"), true);
  assert.equal(destLooksLikeSecret("ghs_standingtoken"), true);
  assert.equal(destLooksLikeSecret("ghr_standingtoken"), true);
  assert.equal(destLooksLikeSecret("github_pat_standing"), true);
});

test("ledger mints sql/file/mail; git-shaped sql and mail without a named human fail", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-led-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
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
        egress: [{ audience: "file", slot: "publish-files", dest_root: "/tmp/gas-files", scopes: ["file.write"] }],
      }).ok,
      true,
    );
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
    const files = [{ path: "bytes", hash: "sha256:" + "d".repeat(64) }];
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-file-root",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { path: "out/MARKER", slot: "publish-files", dest_root: "/tmp/evil" },
        approval: "approved",
        manifest: files,
        precondition: "0".repeat(40),
        precondition_source: PRECONDITION_SOURCE.applier,
        effect_type: EFFECT_TYPE.fileWrite,
      }).ok,
      false,
    );
    const fileGrant = sink.recordPublishGrant({
      command_id: "C-file",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      dest: { path: "out/MARKER", slot: "publish-files" },
      approval: "approved",
      manifest: files,
      precondition: "0".repeat(40),
      precondition_source: PRECONDITION_SOURCE.applier,
      effect_type: EFFECT_TYPE.fileWrite,
    });
    assert.equal(fileGrant.ok, true);
    assert.equal(fileGrant.grant.precondition_source, PRECONDITION_SOURCE.applier);
    assert.deepEqual(fileGrant.grant.dest, { path: "out/MARKER", slot: "publish-files" });
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-file-slot",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { path: "out/MARKER", slot: "other-files" },
        approval: "approved",
        manifest: files,
        precondition: "0".repeat(40),
        precondition_source: PRECONDITION_SOURCE.applier,
        effect_type: EFFECT_TYPE.fileWrite,
      }).ok,
      false,
    );
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-file-nosrc",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { path: "out/MARKER", slot: "publish-files" },
        approval: "approved",
        manifest: files,
        precondition: "0".repeat(40),
        effect_type: EFFECT_TYPE.fileWrite,
      }).ok,
      false,
    );
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("file apply refuses dest_root and needs the applier; sql/mail stay not_wired", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-file-"));
  try {
    const dest = { path: "out/MARKER", slot: "publish-files" };
    const frozen = freezeFile("vm-only\n");
    assert.equal(frozen.ok, true);
    const fileOut = await applyFile({
      dest,
      precondition: FILE_EMPTY,
      bytes: "vm-only\n",
      ticket: "tkt_file",
    });
    assert.equal(fileOut.ok, false);
    assert.equal(fileOut.reason, process.platform === "linux" ? "no_file_applier" : "file_effects_linux_only");
    assert.notEqual(fileOut.reason, "not_wired");
    assert.notEqual(fileOut.reason, "no_ticket");
    const rooted = await applyFile({
      destRoot: dir,
      dest,
      precondition: FILE_EMPTY,
      bytes: "x",
      ticket: "tkt_file",
    });
    assert.equal(rooted.reason, "dest_root_not_allowed");
    assert.notEqual(rooted.reason, "no_ticket");
    assert.notEqual(rooted.reason, "not_wired");
    assert.equal(freezeSql({ sql: "DROP TABLE orders" }).ok, false);
    assert.equal(freezeSql({ sql: "UPDATE orders SET n=1; DROP TABLE x" }).ok, false);
    const sqlFrozen = freezeSql({ sql: "UPDATE orders SET n = ?", params: [1] });
    assert.equal(sqlFrozen.ok, true);
    const pre = sqlPrecondition(join(dir, "dest.db"), { resource: "orders" });
    assert.equal(pre.precondition, SQL_EMPTY);
    const sqlOut = applySql({
      dbPath: join(dir, "dest.db"),
      dest: { resource: "orders" },
      precondition: SQL_EMPTY,
      sql: "UPDATE orders SET n = ?",
      params: [1],
      ticket: "tkt_sql",
    });
    assert.equal(sqlOut.ok, false);
    assert.equal(sqlOut.reason, "not_wired");
    assert.notEqual(sqlOut.reason, "no_ticket");
    const mailFrozen = freezeMail({ subject: "pub", body: "ok" });
    assert.equal(mailFrozen.ok, true);
    const mailOut = applyMail({
      dest: { to: "alice@amd.com" },
      named_approver: "alice@amd.com",
      subject: "pub",
      body: "ok",
      ticket: "tkt_mail",
      transport: () => ({ ok: true }),
    });
    assert.equal(mailOut.ok, false);
    assert.equal(mailOut.reason, "not_wired");
    assert.notEqual(mailOut.reason, "no_ticket");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("broker.js does not learn SQL or SMTP", () => {
  const broker = readFileSync(new URL("../broker.js", import.meta.url), "utf8");
  assert.equal(/postgres:\/\//i.test(broker), false);
  assert.equal(/smtp/i.test(broker), false);
  assert.equal(/UPDATE orders/i.test(broker), false);
  assert.equal(broker.includes("gas_effect"), false);
});
