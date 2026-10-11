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
import { applySql, canonicalSql, freezeSql, sqlPrecondition } from "../../../shared/effect_sql.js";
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
  assert.equal(
    canonicalDest({ dest: { resource: "orders" }, effect_type: EFFECT_TYPE.sqlUpdate }),
    null,
  );
  assert.deepEqual(
    canonicalDest({ dest: { resource: "orders", slot: "approve-order" }, effect_type: EFFECT_TYPE.sqlUpdate }),
    { slot: "approve-order", resource: "orders" },
  );
  assert.equal(
    canonicalDest({
      dest: { resource: "orders", slot: "approve-order", dest_root: "/tmp/evil" },
      effect_type: EFFECT_TYPE.sqlUpdate,
    }),
    null,
  );
  assert.equal(
    canonicalDest({
      dest: { resource: "orders", slot: "approve-order", sql: "UPDATE gas_effect SET body=1" },
      effect_type: EFFECT_TYPE.sqlUpdate,
    }),
    null,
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
  assert.deepEqual(
    canonicalDest({ dest: { slot: "ops-notice" }, effect_type: EFFECT_TYPE.mailSend }),
    { slot: "ops-notice" },
  );
  assert.equal(
    canonicalDest({ dest: { slot: "ops-notice", to: "alice@amd.com" }, effect_type: EFFECT_TYPE.mailSend }),
    null,
  );
  assert.equal(canonicalDest({ dest: { to: "alice@amd.com" }, effect_type: EFFECT_TYPE.mailSend }), null);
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
        egress: [
          { audience: "file", slot: "publish-files", dest_root: "/tmp/gas-files", scopes: ["file.write"] },
          {
            audience: "sql",
            slot: "approve-order",
            dest_root: "/tmp/gas-sql",
            statement:
              "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
            params: [
              { name: "body", source: "caller", type: "text" },
              { name: "lease", source: "applier", type: "text" },
              { name: "resource", source: "dest", type: "text" },
              { name: "expected_version", source: "precondition", type: "int" },
            ],
            scopes: ["sql.update"],
          },
        ],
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
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-sql-nosrc",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { resource: "orders", slot: "approve-order" },
        approval: "approved",
        manifest: statement,
        precondition: "0",
        effect_type: EFFECT_TYPE.sqlUpdate,
      }).ok,
      false,
    );
    const sql = sink.recordPublishGrant({
      command_id: "C-sql",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      dest: { resource: "orders", slot: "approve-order" },
      approval: "approved",
      manifest: statement,
      precondition: "0",
      precondition_source: PRECONDITION_SOURCE.applier,
      effect_type: EFFECT_TYPE.sqlUpdate,
    });
    assert.equal(sql.ok, true);
    assert.equal(sql.grant.effect_type, "sql.update");
    assert.equal(sql.grant.verifiability, VERIFIABILITY.transition);
    assert.equal(sql.grant.credential_handle, "cred://sql");
    assert.equal(sql.grant.precondition_source, PRECONDITION_SOURCE.applier);
    assert.deepEqual(sql.grant.dest, { slot: "approve-order", resource: "orders" });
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
      egress: [
        {
          audience: "mail",
          slot: "ops-notice",
          from: "gas@amd.com",
          to: "alice@amd.com",
          scopes: ["mail.send"],
        },
      ],
    });
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-sql-slot",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { resource: "orders", slot: "other-order" },
        approval: "approved",
        manifest: statement,
        precondition: "0",
        precondition_source: PRECONDITION_SOURCE.applier,
        effect_type: EFFECT_TYPE.sqlUpdate,
      }).ok,
      false,
    );
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-mail-ops",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { slot: "ops-notice" },
        approval: "approved",
        named_approver: "ops",
        manifest: [{ path: "message", hash: "sha256:" + "c".repeat(64) }],
        precondition: "0".repeat(40),
        effect_type: EFFECT_TYPE.mailSend,
      }).ok,
      false,
    );
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-mail-slot",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        dest: { slot: "other-notice" },
        approval: "approved",
        named_approver: "alice@amd.com",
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
      dest: { slot: "ops-notice" },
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

test("file apply refuses dest_root; sql refuses caller SQL and dest_root; mail missing sock is no_mail_applier", async () => {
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
    assert.equal(fileOut.reason, "no_file_applier");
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
    const drop = freezeSql({ sql: "DROP TABLE orders" });
    assert.equal(drop.ok, false);
    assert.equal(drop.reason, "sql_not_allowed");
    assert.notEqual(drop.reason, "forbidden_sql");
    assert.notEqual(drop.reason, "no_ticket");
    assert.notEqual(drop.reason, "stale");
    const hygiene = canonicalSql("UPDATE gas_effect SET body = 1 DROP COLUMN x");
    assert.equal(hygiene.ok, false);
    assert.equal(hygiene.reason, "forbidden_sql");
    assert.notEqual(hygiene.reason, "sql_not_allowed");
    assert.notEqual(hygiene.reason, "no_ticket");
    assert.equal(freezeSql({ sql: "UPDATE orders SET n=1; DROP TABLE x" }).reason, "sql_not_allowed");
    const sqlFrozen = freezeSql({ dest: { resource: "orders", slot: "approve-order" }, body: "n=1" });
    assert.equal(sqlFrozen.ok, true);
    const pre = await sqlPrecondition({ dest: { resource: "orders", slot: "approve-order" } });
    assert.equal(pre.ok, false);
    assert.equal(pre.reason, "no_sql_applier");
    assert.notEqual(pre.reason, "not_wired");
    const sqlOut = await applySql({
      dbPath: join(dir, "dest.db"),
      dest: { resource: "orders", slot: "approve-order" },
      precondition: "0",
      body: "n=1",
      ticket: "tkt_sql",
    });
    assert.equal(sqlOut.ok, false);
    assert.equal(sqlOut.reason, "dest_root_not_allowed");
    assert.notEqual(sqlOut.reason, "not_wired");
    assert.notEqual(sqlOut.reason, "no_ticket");
    const sqlText = await applySql({
      dest: { resource: "orders", slot: "approve-order" },
      sql: "UPDATE gas_effect SET body = 1",
      body: "n=1",
      ticket: "tkt_sql",
    });
    assert.equal(sqlText.reason, "sql_not_allowed");
    assert.notEqual(sqlText.reason, "forbidden_sql");
    assert.notEqual(sqlText.reason, "no_ticket");
    assert.notEqual(sqlText.reason, "stale");
    const sqlNeed = await applySql({
      dest: { resource: "orders", slot: "approve-order" },
      body: "n=1",
      ticket: "tkt_sql",
    });
    assert.equal(sqlNeed.reason, "no_sql_applier");
    assert.notEqual(sqlNeed.reason, "not_wired");
    assert.notEqual(sqlNeed.reason, "no_ticket");
    const mailFrozen = freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "ok" });
    assert.equal(mailFrozen.ok, true);
    const mailOut = await applyMail({
      dest: { slot: "ops-notice" },
      named_approver: "alice@amd.com",
      subject: "pub",
      body: "ok",
      ticket: "tkt_mail",
      smtp: "smtp://127.0.0.1:25",
    });
    assert.equal(mailOut.ok, false);
    assert.equal(mailOut.reason, "smtp_not_allowed");
    const mailNeed = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "ok",
      ticket: "tkt_mail",
    });
    assert.equal(mailNeed.reason, "no_mail_applier");
    assert.notEqual(mailNeed.reason, "not_wired");
    assert.notEqual(mailNeed.reason, "no_ticket");
    assert.equal(freezeMail({ subject: "pub", body: "ok" }).reason, "bad_dest");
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
