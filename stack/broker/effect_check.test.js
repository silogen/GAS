// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The appliers' last question before an effect. The broker reads the ledger
// at the time of asking, so a lease revoked after the ticket or the grant
// was issued is refused there, and it records each answer before it gives it.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { checkMailGrant, checkSqlGrant, checkTicket } from "./checks.js";
import { brokerChecker, brokerCheckerFromEnv } from "./client.js";
import { requestOnce } from "./protocol.js";
import { restoreRow, withdrawRow } from "./row_withdrawal.js";
import { startBroker } from "./server.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import {
  commitLineageStart,
  commitPublishExport,
  commitPublishGrant,
  commitRunAdmit,
  commitTurnChild,
  consumePublishGrant,
  freezePublishExport,
  recordLeaseDependencies,
  retireLeaseCone,
  retireTurnCone,
} from "../gateway/tool_plane/broker.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { egressDestDigest, loadCatalogFile } from "../shared/catalog.js";
import { applyMail } from "../shared/effect_mail.js";
import { applySql } from "../shared/effect_sql.js";
import { MAIL_STATES, mailApplierConfirm, mailEffectId, startFakeSmtp, startMailApplier } from "../shared/mail_applier.js";
import { provisionSqlDest, sqlEffectId, startSqlApplier } from "../shared/sql_applier.js";


// The mail applier refuses a hold root on tmpfs, and its sockets live in it:
// /var/tmp is short and on disk, as in mail_applier.test.js.
const HOLD_BASE = process.platform === "linux" ? join("/var/tmp", `gas-mail-test-${process.getuid()}`) : tmpdir();
function holdDir(prefix) {
  mkdirSync(HOLD_BASE, { recursive: true });
  return mkdtempSync(join(HOLD_BASE, prefix));
}
const SQL_SLOT = "approve-order";
const MAIL_SLOT = "ops-notice";
const SQL = {
  audience: "sql",
  slot: SQL_SLOT,
  dest_root: mkdtempSync(join(tmpdir(), "gas-effect-sql-")),
  db: "effects.sqlite",
  statement: "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
  params: [
    { name: "body", source: "caller", type: "text" },
    { name: "lease", source: "applier", type: "text" },
    { name: "resource", source: "dest", type: "text" },
    { name: "expected_version", source: "precondition", type: "int" },
  ],
  scopes: ["sql.update"],
};
const MAIL = { audience: "mail", slot: MAIL_SLOT, from: "gas@example.com", to: "alice@example.com", scopes: ["mail.send"] };
const GITHUB = [{ audience: "github", scopes: ["repo.push"] }];

const CATALOG_DIR = mkdtempSync(join(tmpdir(), "gas-effect-check-"));
after(() => {
  rmSync(CATALOG_DIR, { recursive: true, force: true });
  rmSync(SQL.dest_root, { recursive: true, force: true });
});
const CATALOG = join(CATALOG_DIR, "catalog.json");
const role = (role_id, label, envelope, approval, egress) =>
  ({ role_id, label, description: label, envelope, project: "local", approval, egress });
writeFileSync(
  CATALOG,
  JSON.stringify({
    rows: [
      role(0, "Build", ENVELOPE.ExecuteLocal, "allow", []),
      role(1, "ShipSql", ENVELOPE.WriteCapable, "require_approval", [SQL]),
      role(2, "ShipMail", ENVELOPE.WriteCapable, "require_approval", [MAIL]),
      role(3, "Ship", ENVELOPE.WriteCapable, "require_approval", GITHUB),
    ],
  }),
);

async function brokerHere(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-effect-broker-"));
  const proxySocket = join(dir, "proxy.sock");
  const b = await startBroker({
    dbPath: join(dir, "audit.db"),
    gatewaySocket: join(dir, "gateway.sock"),
    proxySocket,
    env: {
      PATH: process.env.PATH,
      GAS_LAYOUT: "user",
      AXIS_CATALOG: CATALOG,
      AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
    },
  });
  t.after(async () => {
    await b.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    sink: b.sink,
    proxySocket,
    proxy: (msg) => requestOnce(proxySocket, msg),
    checked: () => {
      const db = new Database(join(dir, "audit.db"), { readonly: true });
      try {
        return db
          .prepare("SELECT data FROM events WHERE event = 'axis.ticket.checked' ORDER BY id")
          .all()
          .map((r) => JSON.parse(r.data));
      } finally {
        db.close();
      }
    },
  };
}

/** A root, a writer turn with an admitted export, and a publisher turn with an admitted run. */
function publishSetup(sink, session, category, egress) {
  const identity = new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: session, AXIS_TENANT: "t1" });
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const writer = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} }).lease;
  const publisher = commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, category, approver: "alice", egress, env: {} }).lease;
  assert.ok(writer && publisher, "both turns minted");
  const run = (lease, seq) => {
    const as = identity.forCall();
    as.bindLease(lease);
    return commitRunAdmit(sink, { identity: as, seq, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [] }).receipt;
  };
  const wrote = run(writer, 0);
  const paths = [{ path: "out.txt", hash: `sha256:${"a".repeat(64)}` }];
  assert.equal(commitPublishExport(sink, { command_id: wrote.command_id, lease_id: writer.lease_id, campaign_id: root, paths: ["out.txt"] }).ok, true);
  assert.equal(freezePublishExport(sink, wrote.command_id, paths).ok, true);
  return { identity, root, writer, publisher, pub: run(publisher, 1) };
}

function sqlGrant(sink, session) {
  const s = publishSetup(sink, session, "ShipSql", [SQL]);
  const resource = "order-7";
  const body = "approved";
  const from = "3";
  const effect_id = sqlEffectId({ slot: SQL_SLOT, resource, body });
  const minted = commitPublishGrant(sink, {
    command_id: s.pub.command_id,
    publish_lease_id: s.publisher.lease_id,
    writer_lease_id: s.writer.lease_id,
    effect_type: "sql.update",
    dest: { slot: SQL_SLOT, resource },
    approval: "approved",
    manifest: [{ path: "params", hash: effect_id }],
    precondition: from,
    precondition_source: "applier",
    effect_id,
  });
  assert.equal(minted.ok, true, minted.reason);
  return { ...s, grant: minted.grant, ask: { grant_id: minted.grant.grant_id, slot: SQL_SLOT, resource, from, effect_id, dest_digest: egressDestDigest(SQL) } };
}

function mailGrant(sink, session) {
  const s = publishSetup(sink, session, "ShipMail", [MAIL]);
  const effect_id = mailEffectId({ slot: MAIL_SLOT, subject: "halo", body: "halo-mail-hop" });
  const minted = commitPublishGrant(sink, {
    command_id: s.pub.command_id,
    publish_lease_id: s.publisher.lease_id,
    writer_lease_id: s.writer.lease_id,
    effect_type: "mail.send",
    dest: { slot: MAIL_SLOT },
    approval: "approved",
    named_approver: "alice@example.com",
    manifest: [{ path: "message", hash: effect_id }],
    precondition: "0".repeat(40),
    effect_id,
  });
  assert.equal(minted.ok, true, minted.reason);
  const valid_until = Math.floor(minted.grant.valid_until);
  return { ...s, grant: minted.grant, ask: { grant_id: minted.grant.grant_id, slot: MAIL_SLOT, effect_id, valid_until, dest_digest: egressDestDigest(MAIL) } };
}

test("the SQL hop's apply needs a matching, unspent sql grant whose leases are live now", async (t) => {
  const b = await brokerHere(t);
  const g = sqlGrant(b.sink, "s-sql");
  const check = (over = {}) => b.proxy({ op: "sql.check", ...g.ask, ...over });
  const yes = await check();
  assert.equal(yes.ok, true, yes.error);
  assert.match(yes.check_id, /^chk_[0-9a-f]{24}$/);
  assert.equal((await check({ resource: "order-8" })).error, "grant_mismatch");
  assert.equal((await check({ from: "4" })).error, "grant_mismatch");
  assert.equal((await check({ effect_id: sqlEffectId({ slot: SQL_SLOT, resource: "order-7", body: "other" }) })).error, "grant_mismatch");
  assert.equal((await check({ slot: "other-slot" })).error, "grant_mismatch");
  assert.equal((await check({ grant_id: "f".repeat(64) })).error, "unknown_grant");
  assert.equal((await b.proxy({ op: "file.check", ...g.ask, path: "x", to: g.ask.effect_id })).error, "not_a_file_grant");

  retireLeaseCone(b.sink, g.publisher.lease_id);
  const no = await check();
  assert.equal(no.error, "lease_not_active", "the grant was minted live; the lease stopped since");
  assert.match(no.check_id, /^chk_/, "a refusal is recorded too");

  const rows = b.checked().filter((r) => r.kind === "sql");
  const last = rows.at(-1);
  assert.deepEqual(
    [last.stage, last.ok, last.reason, last.grant_id, last.lease_id, last.writer_lease_id, last.check_id],
    ["effect", false, "lease_not_active", g.ask.grant_id, g.publisher.lease_id, g.writer.lease_id, no.check_id],
  );
  assert.equal(rows[0].check_id, yes.check_id);
});

test("the check refuses a destination that is not the publish lease's, and one the applier did not name", async (t) => {
  const b = await brokerHere(t);
  const cases = [
    ["sql.check", sqlGrant(b.sink, "s-sql-dest"), SQL, {
      dest_root: "/tmp/gas-other",
      db: "other.sqlite",
      statement: SQL.statement.replace("body = ?", "body = upper(?)"),
      params: [SQL.params[0], SQL.params[1], SQL.params[3], SQL.params[2]],
    }],
    ["mail.check", mailGrant(b.sink, "s-mail-dest"), MAIL, { from: "other@example.com", to: "bob@example.com" }],
  ];
  for (const [op, g, item, changes] of cases) {
    const check = (over) => b.proxy({ op, ...g.ask, ...over });
    assert.equal((await check({})).ok, true);
    for (const [field, value] of Object.entries(changes)) {
      const no = await check({ dest_digest: egressDestDigest({ ...item, [field]: value }) });
      assert.equal(no.error, "dest_mismatch", `${op} ${field}`);
      assert.match(no.check_id, /^chk_/);
    }
    for (const dest_digest of [undefined, null, "", 7]) assert.equal((await check({ dest_digest })).error, "dest_missing");
    const row = b.checked().at(-1);
    assert.deepEqual([row.ok, row.reason, row.lease_id], [false, "dest_missing", g.publisher.lease_id]);
    retireLeaseCone(b.sink, g.publisher.lease_id);
    assert.equal((await check({ dest_digest: "sha256:0" })).error, "lease_not_active", "a stopped lease is the reason given first");
  }
});

/** An sql and a mail applier on their own catalog, each asking `socketPath`, or `broker` when given. */
async function appliersHere(t, { socketPath, sql, mail, timeoutMs, broker = brokerChecker({ socketPath, timeoutMs }) }) {
  const dir = holdDir("gas-effect-appliers-");
  const catalog = { source: "t", rows: [
    role(0, "ShipSql", ENVELOPE.WriteCapable, "require_approval", [sql]),
    role(1, "ShipMail", ENVELOPE.WriteCapable, "require_approval", [mail]),
  ] };
  const smtp = await startFakeSmtp();
  const sqlApplier = await startSqlApplier({ catalog, broker });
  const mailApplier = await startMailApplier({
    catalog, broker, smtp: { host: smtp.host, port: smtp.port }, holdMs: 0, holdRoot: join(dir, "holds"),
    confirmPeerUid: process.getuid(),
  });
  t.after(async () => {
    await mailApplier.close();
    await sqlApplier.close();
    await smtp.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const hold = (g) => applyMail({
    dest: { slot: MAIL_SLOT }, subject: "halo", body: "halo-mail-hop", grant_id: g.ask.grant_id, valid_until: g.grant.valid_until,
    ticketSock: mailApplier.ticketSock,
  });
  const confirm = async (g, held) => {
    const grant_id = g.ask.grant_id;
    assert.equal((await mailApplierConfirm(mailApplier.confirmSock, { grant_id, digest: held.digest })).status, MAIL_STATES.confirmed);
    const past = new Date(Date.now() - 1000);
    utimesSync(join(mailApplier.dirs.confirmed, grant_id), past, past);
  };
  return {
    smtp,
    mailApplier,
    hold,
    confirm,
    update: (g) => applySql({
      dest: { slot: SQL_SLOT, resource: g.ask.resource }, body: "approved", precondition: g.ask.from,
      grant_id: g.ask.grant_id, ticketSock: sqlApplier.ticketSock,
    }),
    /** Hold, confirm and drain; the hold's own answer when it was not held. */
    send: async (g, { confirmed = () => {} } = {}) => {
      const held = await hold(g);
      if (held.status !== MAIL_STATES.held) return held;
      await confirm(g, held);
      confirmed();
      return (await mailApplier.drain())[0];
    },
  };
}

/** A database whose order-7 is at version 3. */
function orderDb(root) {
  provisionSqlDest(root);
  const open = (fn) => {
    const db = new Database(join(root, "effects.sqlite"));
    try {
      return fn(db);
    } finally {
      db.close();
    }
  };
  open((db) => db.prepare("INSERT INTO gas_effect (resource, body, version) VALUES ('order-7', 'old', 3)").run());
  return { root, body: () => open((db) => db.prepare("SELECT body FROM gas_effect").get().body) };
}

test("an applier acts when its catalog is the broker's; where they differ it changes nothing and mails no one", async (t) => {
  const b = await brokerHere(t);
  const db = orderDb(SQL.dest_root);
  const otherRoot = mkdtempSync(join(tmpdir(), "gas-effect-sql-"));
  t.after(() => rmSync(otherRoot, { recursive: true, force: true }));
  const otherDb = orderDb(otherRoot);

  const stale = await appliersHere(t, { socketPath: b.proxySocket, sql: { ...SQL, dest_root: otherRoot }, mail: { ...MAIL, to: "bob@example.com" } });
  assert.equal((await stale.update(sqlGrant(b.sink, "s-sql-stale"))).reason, "dest_mismatch");
  const mail = await stale.send(mailGrant(b.sink, "s-mail-stale"));
  assert.deepEqual([mail.reason, mail.status], ["dest_mismatch", null], "no hold for bob is made");
  assert.deepEqual([db.body(), otherDb.body(), stale.smtp.messages.length], ["old", "old", 0]);

  const same = await appliersHere(t, { socketPath: b.proxySocket, sql: SQL, mail: MAIL });
  assert.equal((await same.update(sqlGrant(b.sink, "s-sql-same"))).status, "applied");
  assert.equal((await same.send(mailGrant(b.sink, "s-mail-same"))).status, MAIL_STATES.receipted);
  assert.deepEqual([db.body(), otherDb.body(), same.smtp.messages.map((m) => m.to)], ["approved", "old", [["alice@example.com"]]]);
});

test("an applier does nothing when the broker is older, hangs, or replies garbage or half a yes; the mail waits", async (t) => {
  const b = await brokerHere(t);
  const db = orderDb(mkdtempSync(join(CATALOG_DIR, "db-")));
  const sql = { ...SQL, dest_root: db.root };
  const line = (d, reply) => `${JSON.stringify({ id: JSON.parse(d).id, ...reply })}\n`;
  const brokers = [
    ["older", "op_not_allowed", (conn, d) => conn.end(line(d, { ok: false, error: "op_not_allowed" }))],
    ["hangs", "broker_timeout", () => {}],
    ["garbage", "broker_unavailable", (conn) => conn.write("%% not json\n")],
    ["half", "broker_unavailable", (conn, d) => conn.end(line(d, { ok: true, check_id: "chk_x" }).slice(0, -3))],
  ];
  for (const [name, reason, answer] of brokers) {
    const socketPath = join(CATALOG_DIR, `${name}.sock`);
    const conns = new Set();
    const asked = [];
    let holdsToo = false;
    const server = net.createServer((conn) => {
      conns.add(conn);
      conn.on("error", () => {});
      conn.once("data", (d) => {
        const { op, stage } = JSON.parse(d);
        asked.push(stage ? `${op}:${stage}` : op);
        if (stage === "hold" && !holdsToo) conn.end(line(d, { ok: true, check_id: "chk_hold", stage: "hold" }));
        else answer(conn, d);
      });
    });
    await new Promise((resolve) => server.listen(socketPath, resolve));
    t.after(() => {
      for (const conn of conns) conn.destroy();
      server.close();
    });
    const a = await appliersHere(t, { socketPath, sql, mail: MAIL, timeoutMs: name === "hangs" ? 300 : 5000 });
    assert.equal((await a.update(sqlGrant(b.sink, `s-sql-${name}`))).reason, reason, name);
    const mail = await a.send(mailGrant(b.sink, `s-mail-${name}`));
    assert.deepEqual([mail.reason, mail.status], [reason, MAIL_STATES.confirmed], name);
    assert.deepEqual([asked, db.body(), a.smtp.messages.length], [["sql.check", "mail.check:hold", "mail.check:send"], "old", 0], name);

    holdsToo = true;
    const g = mailGrant(b.sink, `s-mail-hold-${name}`);
    const held = await a.hold(g);
    assert.deepEqual([held.reason, held.status], [reason, null], `${name}: no hold without an answer`);
    assert.ok(Object.values(a.mailApplier.dirs).every((d) => !existsSync(join(d, g.ask.grant_id))), name);
  }
});

test("an sql check walks the ancestry and the writer, and refuses a spent grant", async (t) => {
  const b = await brokerHere(t);
  const parent = sqlGrant(b.sink, "s-sql-root");
  retireLeaseCone(b.sink, parent.root);
  const above = await b.proxy({ op: "sql.check", ...parent.ask });
  assert.equal(above.ok, false);
  assert.match(above.error, /^(lease|parent)_not_active$/, "a stopped root stops the publisher under it");

  const writer = sqlGrant(b.sink, "s-sql-writer");
  retireLeaseCone(b.sink, writer.writer.lease_id);
  assert.equal((await b.proxy({ op: "sql.check", ...writer.ask })).error, "writer_lease_not_active");

  const spent = sqlGrant(b.sink, "s-sql-spent");
  assert.equal(consumePublishGrant(b.sink, spent.pub.command_id, { status: "applied" }).ok, true);
  assert.equal((await b.proxy({ op: "sql.check", ...spent.ask })).error, "grant_spent");
});

test("the mail hop's send needs a matching mail grant whose leases are live now, spent at the hold or not", async (t) => {
  const b = await brokerHere(t);
  const g = mailGrant(b.sink, "s-mail");
  const check = (over = {}) => b.proxy({ op: "mail.check", ...g.ask, ...over });
  assert.equal((await check()).ok, true);
  assert.equal(consumePublishGrant(b.sink, g.pub.command_id, { status: "held" }).ok, true);
  const confirmed = await check();
  assert.equal(confirmed.ok, true, "the hold spent the grant; the send still asks about the leases");
  assert.equal((await check({ effect_id: mailEffectId({ slot: MAIL_SLOT, subject: "halo", body: "other" }) })).error, "grant_mismatch");
  assert.equal((await check({ slot: "other-notice" })).error, "grant_mismatch");
  assert.equal((await b.proxy({ op: "sql.check", ...g.ask, resource: "r", from: "0" })).error, "not_a_sql_grant");

  retireLeaseCone(b.sink, g.publisher.lease_id);
  const no = await check();
  assert.equal(no.error, "lease_not_active", "a person's confirm does not stand for a stopped lease");
  const last = b.checked().filter((r) => r.kind === "mail").at(-1);
  assert.deepEqual([last.stage, last.ok, last.reason, last.lease_id, last.check_id], ["effect", false, "lease_not_active", g.publisher.lease_id, no.check_id]);

  const viaClient = await brokerChecker({ socketPath: b.proxySocket })({ op: "mail.check", ...g.ask });
  assert.deepEqual(viaClient, { ok: false, error: "lease_not_active", check_id: viaClient.check_id });
  assert.match(viaClient.check_id, /^chk_/, "the appliers' client keeps the recorded refusal's check_id");

  const w = mailGrant(b.sink, "s-mail-writer");
  retireLeaseCone(b.sink, w.writer.lease_id);
  assert.equal((await b.proxy({ op: "mail.check", ...w.ask })).error, "writer_lease_not_active");
});

test("the mail hop's hold needs a live, unspent, unexpired mail grant for exactly this message, deadline and destination", async (t) => {
  const b = await brokerHere(t);
  const g = mailGrant(b.sink, "s-hold");
  const hold = (over = {}) => b.proxy({ op: "mail.check", ...g.ask, stage: "hold", ...over });
  const yes = await hold();
  assert.equal(yes.ok, true, yes.error);
  assert.equal(yes.stage, "hold", "the yes says what was checked");
  const row = b.checked().at(-1);
  assert.deepEqual(
    [row.kind, row.stage, row.ok, row.check_id, row.grant_id, row.lease_id, row.writer_lease_id],
    ["mail", "hold", true, yes.check_id, g.ask.grant_id, g.publisher.lease_id, g.writer.lease_id],
  );

  const message = (fields) => mailEffectId({ slot: MAIL_SLOT, subject: "halo", body: "halo-mail-hop", ...fields });
  const refusals = [
    ["another slot", { slot: "other-notice" }, "grant_mismatch"],
    ["another subject", { effect_id: message({ subject: "other" }) }, "grant_mismatch"],
    ["another body", { effect_id: message({ body: "other" }) }, "grant_mismatch"],
    ["no message digest", { effect_id: undefined }, "grant_mismatch"],
    ["a later deadline", { valid_until: g.ask.valid_until + 60 }, "grant_mismatch"],
    ["an earlier deadline", { valid_until: g.ask.valid_until - 1 }, "grant_mismatch"],
    ["a deadline in part seconds", { valid_until: g.ask.valid_until + 0.5 }, "grant_mismatch"],
    ["a deadline as text", { valid_until: String(g.ask.valid_until) }, "grant_mismatch"],
    ["no deadline", { valid_until: undefined }, "valid_until_missing"],
    ["another recipient", { dest_digest: egressDestDigest({ ...MAIL, to: "bob@example.com" }) }, "dest_mismatch"],
    ["no destination", { dest_digest: undefined }, "dest_missing"],
    ["a stage it does not know", { stage: "later" }, "unknown_stage"],
    ["an unknown grant", { grant_id: "f".repeat(64) }, "unknown_grant"],
  ];
  for (const [what, over, reason] of refusals) {
    const no = await hold(over);
    assert.equal(no.error, reason, what);
    assert.match(no.check_id, /^chk_/, `${what}: the refusal is recorded`);
  }
  const sql = sqlGrant(b.sink, "s-hold-sql");
  assert.equal((await b.proxy({ op: "mail.check", ...sql.ask, stage: "hold", valid_until: 1 })).error, "not_a_mail_grant");

  const until = Number(g.grant.valid_until);
  assert.equal(checkMailGrant(b.sink, { ...g.ask, stage: "hold" }, { now: until + 1 }).reason, "grant_expired");

  assert.equal(consumePublishGrant(b.sink, g.pub.command_id, { status: "held" }).ok, true);
  assert.equal((await hold()).error, "grant_spent", "the hold spent the grant: no second hold");
  assert.equal((await b.proxy({ op: "mail.check", ...g.ask, stage: "send" })).ok, true, "the hold it made is still asked about at its send");

  const over = mailGrant(b.sink, "s-hold-over");
  for (const lease of [over.publisher, over.writer]) retireTurnCone(b.sink, lease.lease_id, [], { over: true });
  assert.equal((await b.proxy({ op: "mail.check", ...over.ask, stage: "hold" })).error, "lease_not_active", "a turn that is over makes no new hold");
  assert.equal((await b.proxy({ op: "mail.check", ...over.ask, stage: "send" })).ok, true, "though it does not stop one already confirmed");

  const stops = [
    ["the publish lease", (s) => retireLeaseCone(b.sink, s.publisher.lease_id), /^lease_not_active$/],
    ["the session above it", (s) => retireLeaseCone(b.sink, s.root), /^(lease|parent)_not_active$/],
    ["the writer", (s) => retireLeaseCone(b.sink, s.writer.lease_id), /^writer_lease_not_active$/],
  ];
  for (const [i, [what, stop, reason]] of stops.entries()) {
    const s = mailGrant(b.sink, `s-hold-stop-${i}`);
    stop(s);
    assert.match((await b.proxy({ op: "mail.check", ...s.ask, stage: "hold" })).error, reason, what);
  }
});

test("the mail hop's send is for the hold's own deadline; past it, confirm has already judged", async (t) => {
  const b = await brokerHere(t);
  const g = mailGrant(b.sink, "s-send-until");
  const send = (over) => b.proxy({ op: "mail.check", ...g.ask, ...over });
  assert.equal((await send({ stage: "send" })).ok, true);
  assert.equal(b.checked().at(-1).stage, "effect");
  assert.equal((await send({ valid_until: g.ask.valid_until + 60 })).error, "grant_mismatch");
  assert.equal((await send({ valid_until: undefined })).error, "valid_until_missing");
  const until = Number(g.grant.valid_until);
  assert.notEqual(checkMailGrant(b.sink, g.ask, { now: until + 1 }).reason, "grant_expired", "a hold confirmed in time is not stranded by the drain's wait");
});

test("an sql check refuses a grant past its valid_until", async (t) => {
  const b = await brokerHere(t);
  const g = sqlGrant(b.sink, "s-sql-expired");
  assert.equal(checkSqlGrant(b.sink, g.ask).ok, true);
  assert.equal(checkSqlGrant(b.sink, g.ask, { now: Number(g.grant.valid_until) + 1 }).reason, "grant_expired");
});

test("with the broker, a mail hold is made only for a live, unspent grant, and one confirmed before its lease was revoked is not sent", async (t) => {
  const b = await brokerHere(t);
  const a = await appliersHere(t, { socketPath: b.proxySocket, sql: SQL, mail: MAIL });
  const nothingHeld = (g) => Object.values(a.mailApplier.dirs).every((d) => !existsSync(join(d, g.ask.grant_id)));
  const holdAndSpend = async (g) => {
    const held = await a.hold(g);
    assert.equal(held.status, MAIL_STATES.held, held.reason);
    assert.equal(consumePublishGrant(b.sink, g.pub.command_id, { status: "held" }).ok, true);
    await a.confirm(g, held);
  };

  const live = mailGrant(b.sink, "s-int-live");
  await holdAndSpend(live);
  assert.equal((await a.mailApplier.drain())[0].status, MAIL_STATES.receipted, "nothing revoked: sent");

  const stopped = mailGrant(b.sink, "s-int-stopped");
  retireLeaseCone(b.sink, stopped.publisher.lease_id);
  const no = await a.hold(stopped);
  assert.deepEqual([no.reason, no.status, nothingHeld(stopped)], ["lease_not_active", null, true]);

  const spent = mailGrant(b.sink, "s-int-spent");
  assert.equal(consumePublishGrant(b.sink, spent.pub.command_id, { status: "held" }).ok, true);
  const twice = await a.hold(spent);
  assert.deepEqual([twice.reason, nothingHeld(spent)], ["grant_spent", true]);

  for (const [i, target] of ["publisher", "root", "writer"].entries()) {
    const g = mailGrant(b.sink, `s-int-revoked-${i}`);
    await holdAndSpend(g);
    retireLeaseCone(b.sink, target === "root" ? g.root : g[target].lease_id);
    const [out] = await a.mailApplier.drain();
    assert.equal(out.status, MAIL_STATES.canceled, target);
    assert.match(out.reason, /^(writer_)?(lease|parent)_not_active$/, target);
  }
  assert.equal(a.smtp.messages.length, 1, "only the live one reached the mail server");
  const rows = b.checked().filter((r) => r.kind === "mail").map((r) => [r.stage, r.ok]);
  assert.deepEqual(rows, [
    ["hold", true], ["effect", true],
    ["hold", false],
    ["hold", false],
    ["hold", true], ["effect", false],
    ["hold", true], ["effect", false],
    ["hold", true], ["effect", false],
  ]);
});

test("a request repeated for a mail already held gets that hold back, without asking the broker again", async (t) => {
  const b = await brokerHere(t);
  const a = await appliersHere(t, { socketPath: b.proxySocket, sql: SQL, mail: MAIL });
  const asked = () => b.checked().filter((r) => r.kind === "mail").length;
  const g = mailGrant(b.sink, "s-int-repeat");
  const held = await a.hold(g);
  assert.equal(held.status, MAIL_STATES.held, held.reason);
  assert.equal(consumePublishGrant(b.sink, g.pub.command_id, { status: "held" }).ok, true);
  for (const lease of [g.publisher, g.writer]) retireTurnCone(b.sink, lease.lease_id, [], { over: true });
  const before = asked();

  const again = await a.hold(g);
  assert.deepEqual([again.ok, again.status, again.digest], [true, MAIL_STATES.held, held.digest], "the answer that was lost, not a no");
  const other = await applyMail({
    dest: { slot: MAIL_SLOT }, subject: "halo", body: "another message", grant_id: g.ask.grant_id, valid_until: g.grant.valid_until,
    ticketSock: a.mailApplier.ticketSock,
  });
  assert.deepEqual([other.ok, other.reason], [false, "conflict"]);
  await a.confirm(g, held);
  assert.equal((await a.hold(g)).status, MAIL_STATES.confirmed, "the hold as it is now");
  assert.equal(asked(), before, "the broker was not asked again");
  assert.equal((await a.mailApplier.drain())[0].status, MAIL_STATES.receipted, "a person can still confirm and send it");
});

test("in production, an applier whose broker cannot be reached does nothing", async (t) => {
  const b = await brokerHere(t);
  const env = (socket) => ({ GAS_PROFILE: "production", GAS_BROKER_PROXY_SOCKET: socket, GAS_BROKER_UID: String(process.getuid()) });
  assert.throws(() => brokerCheckerFromEnv({ GAS_PROFILE: "production" }, { production: true }), /GAS_BROKER_PROXY_SOCKET unset/);
  const dead = join(CATALOG_DIR, "dead.sock");
  writeFileSync(dead, "");
  for (const [socket, reason] of [[join(CATALOG_DIR, "gone.sock"), "broker_no_socket"], [dead, "broker_unavailable"]]) {
    const db = orderDb(mkdtempSync(join(CATALOG_DIR, "db-")));
    const broker = brokerCheckerFromEnv(env(socket), { production: true });
    const a = await appliersHere(t, { sql: { ...SQL, dest_root: db.root }, mail: MAIL, broker });
    assert.equal((await a.update(sqlGrant(b.sink, `s-prod-sql-${reason}`))).reason, reason);
    const g = mailGrant(b.sink, `s-prod-mail-${reason}`);
    const held = await a.hold(g);
    assert.deepEqual([held.reason, held.status], [reason, null]);
    assert.ok(Object.values(a.mailApplier.dirs).every((d) => !existsSync(join(d, g.ask.grant_id))), reason);
    assert.deepEqual([db.body(), a.smtp.messages.length], ["old", 0], reason);
  }
});

test("a confirmed mail outlives a turn that is simply over, and nothing else that stops its leases", async (t) => {
  const b = await brokerHere(t);
  const over = (g) => {
    for (const lease of [g.publisher, g.writer]) retireTurnCone(b.sink, lease.lease_id, [], { over: true });
  };
  const ask = (g) => b.proxy({ op: "mail.check", ...g.ask });

  const g = mailGrant(b.sink, "s-over");
  over(g);
  assert.equal((await ask(g)).ok, true, "the person's next message is not a no");
  const row = b.checked().at(-1);
  assert.deepEqual([row.ok, row.turn_over], [true, [g.publisher.lease_id, g.writer.lease_id]], "the ledger says why");
  const expiry = Number(b.sink.leases().get(g.publisher.lease_id).expiry);
  assert.equal(checkMailGrant(b.sink, g.ask, { now: expiry - 1 }).ok, true);
  assert.equal(checkMailGrant(b.sink, g.ask, { now: expiry + 1 }).ok, false, "never past the lease's own deadline");

  const stops = {
    "the turn's lease was narrowed or replaced while it went on": (s) => retireTurnCone(b.sink, s.publisher.lease_id),
    "stopped before the turn was over": (s) => (retireLeaseCone(b.sink, s.publisher.lease_id), over(s)),
    "stopped after the turn was over": (s) => (over(s), retireLeaseCone(b.sink, s.publisher.lease_id)),
    "the writer stopped": (s) => (over(s), retireLeaseCone(b.sink, s.writer.lease_id)),
    "the session stopped": (s) => (over(s), retireLeaseCone(b.sink, s.root)),
  };
  let n = 0;
  for (const [what, stop] of Object.entries(stops)) {
    const s = mailGrant(b.sink, `s-stop-${n++}`);
    stop(s);
    const no = await ask(s);
    assert.equal(no.ok, false, what);
    assert.match(no.error, /^(writer_)?lease_not_active$/, what);
    assert.equal(b.checked().at(-1).turn_over, undefined, what);
  }

  // The turn's own lease received work another lease wrote, stopped since.
  const dep = mailGrant(b.sink, "s-stop-dependency");
  const fix = commitTurnChild(b.sink, { identity: dep.identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} }).lease;
  assert.equal(recordLeaseDependencies(b.sink, { lease_id: dep.publisher.lease_id, sources: [{ lease_id: fix.lease_id }] }).ok, true);
  over(dep);
  assert.equal((await ask(dep)).ok, true, "the work it received still stands");
  retireLeaseCone(b.sink, fix.lease_id);
  const stopped = await ask(dep);
  assert.deepEqual([stopped.ok, stopped.error], [false, "dependency_not_active"], "a stop of the work behind it is a no");
  const row2 = b.checked().at(-1);
  assert.deepEqual([row2.ok, row2.reason, row2.turn_over], [false, "dependency_not_active", undefined], "the ledger says why");

  // Only the hop a person confirms at has a wait the turn may end in.
  const sql = sqlGrant(b.sink, "s-over-sql");
  over(sql);
  assert.equal((await b.proxy({ op: "sql.check", ...sql.ask })).error, "lease_not_active");

  // A sweep stops only leases in force, so the catalog is asked here.
  const catalog = b.sink.authorityCatalog;
  const now = catalog.current();
  b.sink.authorityCatalog = { current: () => ({ ...now, digest: "changed", catalog: { ...now.catalog, rows: now.catalog.rows.filter((r) => r.label !== "ShipMail") } }) };
  assert.equal((await ask(g)).error, "lease_not_active", "the row was withdrawn since");
  b.sink.authorityCatalog = catalog;
});

test("a confirmed mail whose lease received work stopped since is canceled, and no one is mailed", async (t) => {
  const b = await brokerHere(t);
  const a = await appliersHere(t, { socketPath: b.proxySocket, sql: SQL, mail: MAIL });
  const g = mailGrant(b.sink, "s-mail-dependency");
  const fix = commitTurnChild(b.sink, { identity: g.identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} }).lease;
  assert.equal(recordLeaseDependencies(b.sink, { lease_id: g.publisher.lease_id, sources: [{ lease_id: fix.lease_id }] }).ok, true);
  const mail = await a.send(g, { confirmed: () => retireLeaseCone(b.sink, fix.lease_id) });
  assert.deepEqual([mail.reason, mail.status, a.smtp.messages.length], ["dependency_not_active", MAIL_STATES.canceled, 0], "a stop does not change");
});

test("a confirmed mail whose row is withdrawn after its turn was over is canceled, the publisher's row or the writer's, also once restored", async (t) => {
  const b = await brokerHere(t);
  const a = await appliersHere(t, { socketPath: b.proxySocket, sql: SQL, mail: MAIL });
  const loaded = loadCatalogFile(CATALOG);
  const why = { reason: "credential leak suspected", approver: "ops" };
  for (const [label, reason] of [["ShipMail", "row_withdrawn"], ["Build", "writer_row_withdrawn"]]) {
    const g = mailGrant(b.sink, `s-mail-${label}`);
    const mail = await a.send(g, {
      confirmed: () => {
        for (const lease of [g.publisher, g.writer]) retireTurnCone(b.sink, lease.lease_id, [], { over: true });
        assert.equal(checkMailGrant(b.sink, g.ask).ok, true, "a turn that is over stops nothing");
        assert.equal(withdrawRow(b.sink, { label, ...why }, { loaded }).ok, true);
      },
    });
    assert.deepEqual([mail.reason, mail.status, a.smtp.messages.length], [reason, MAIL_STATES.canceled, 0], label);
    assert.equal(b.checked().at(-1).withdrawal.label, label);
    assert.equal(restoreRow(b.sink, { label, ...why }).ok, true);
    assert.equal(checkMailGrant(b.sink, g.ask).reason, reason, "a restore does not bring the lease back");
  }
});

test("a push ticket checked again at the hop sees a lease revoked since it was issued", async (t) => {
  const b = await brokerHere(t);
  const s = publishSetup(b.sink, "s-push", "Ship", GITHUB);
  const minted = commitPublishGrant(b.sink, {
    command_id: s.pub.command_id,
    publish_lease_id: s.publisher.lease_id,
    writer_lease_id: s.writer.lease_id,
    repo: "amd/foo",
    remote: "origin",
    ref: "agent/fix",
    approval: "approved",
    manifest: [{ path: "out.txt", hash: `sha256:${"a".repeat(64)}` }],
    commit_sha: "b".repeat(40),
    precondition: "0".repeat(40),
  });
  assert.equal(minted.ok, true, minted.reason);
  const issue = await b.proxy({ op: "ticket.check", purpose: "push", command_id: s.pub.command_id });
  assert.equal(issue.ok, true, issue.error);
  retireLeaseCone(b.sink, s.publisher.lease_id);
  const hop = await b.proxy({ op: "ticket.check", stage: "effect", purpose: "push", command_id: s.pub.command_id });
  assert.equal(hop.error, "lease_not_active");
  const rows = b.checked().filter((r) => r.kind === "ticket");
  assert.deepEqual(
    rows.map((r) => [r.stage, r.ok, r.reason, r.lease_id, r.writer_lease_id]),
    [
      ["issue", true, null, s.publisher.lease_id, s.writer.lease_id],
      ["effect", false, "lease_not_active", s.publisher.lease_id, s.writer.lease_id],
    ],
  );
});

/** A ledger whose leases run out 10 s from the real now; `late` is 1 s after that. */
function expiringSink(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-effect-expiry-"));
  const real = Date.now() / 1000;
  let at = real - 3590;
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db"), ttlSec: 3600, clock: () => at });
  t.after(() => {
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { sink, late: real + 11, pass: () => (at = real + 11), state: (id) => sink.leases().get(id).state };
}

function pushGrant(sink, session) {
  const s = publishSetup(sink, session, "Ship", GITHUB);
  const minted = commitPublishGrant(sink, {
    command_id: s.pub.command_id,
    publish_lease_id: s.publisher.lease_id,
    writer_lease_id: s.writer.lease_id,
    repo: "amd/foo",
    remote: "origin",
    ref: "agent/fix",
    approval: "approved",
    manifest: [{ path: "out.txt", hash: `sha256:${"a".repeat(64)}` }],
    commit_sha: "b".repeat(40),
    precondition: "0".repeat(40),
  });
  assert.equal(minted.ok, true, minted.reason);
  return { ...s, ask: { purpose: "push", command_id: s.pub.command_id } };
}

test("a lease past its expiry is refused before each effect though its row still says ACTIVE, and is then marked EXPIRED", async (t) => {
  const cases = {
    push: [pushGrant, checkTicket],
    fetch: [pushGrant, (sink, ask, opts) => checkTicket(sink, { ...ask, purpose: "fetch" }, opts)],
    sql: [sqlGrant, checkSqlGrant],
    mail: [mailGrant, checkMailGrant],
  };
  for (const [name, [grant, check]] of Object.entries(cases)) {
    await t.test(name, (t) => {
      const b = expiringSink(t);
      const g = grant(b.sink, `s-exp-${name}`);
      assert.equal(check(b.sink, g.ask).ok, true, "live before the deadline");
      b.pass();
      const ids = [g.root, g.writer.lease_id, g.publisher.lease_id];
      assert.deepEqual(ids.map(b.state), ["ACTIVE", "ACTIVE", "ACTIVE"], "nothing marks them at the deadline");
      const no = check(b.sink, g.ask, { now: b.late });
      assert.deepEqual([no.ok, no.reason, no.lease_id], [false, "lease_expired", g.publisher.lease_id]);
      assert.deepEqual(ids.map(b.state), ["EXPIRED", "EXPIRED", "EXPIRED"], "the check marks what it found, and the leases under it");
      assert.equal(check(b.sink, g.ask, { now: b.late }).reason, "lease_expired", "asked again, the same reason");
    });
  }
});

test("an expired lease is refused even when it cannot be marked", (t) => {
  const b = expiringSink(t);
  const g = sqlGrant(b.sink, "s-exp-unmarked");
  b.pass();
  const store = b.sink.leases();
  store.evaluateExpiry = () => {
    throw new Error("database is locked");
  };
  assert.equal(checkSqlGrant(b.sink, g.ask, { now: b.late }).reason, "lease_expired");
  delete store.evaluateExpiry;
});

test("an answer the ledger did not take is a refusal, a yes included", async (t) => {
  const b = await brokerHere(t);
  const g = sqlGrant(b.sink, "s-unrecorded");
  assert.equal((await b.proxy({ op: "sql.check", ...g.ask })).ok, true);
  const realEmit = b.sink.emit.bind(b.sink);
  const realHealth = b.sink.health.bind(b.sink);
  let lost = 0;
  b.sink.health = () => ({ ...realHealth(), dropped: realHealth().dropped + lost });
  b.sink.emit = (event) => {
    if (event?.event !== "axis.ticket.checked") return realEmit(event);
    lost += 1;
    return event;
  };
  for (const op of ["sql.check", "mail.check", "ticket.check", "file.check"]) {
    const out = await b.proxy({ op, ...g.ask, purpose: "push", command_id: g.pub.command_id });
    assert.deepEqual([out.ok, out.error, out.check_id], [false, "decision_not_recorded", undefined], op);
  }
});
