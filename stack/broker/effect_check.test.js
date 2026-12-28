// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The appliers' last question before an effect. The broker reads the ledger
// at the time of asking, so a lease revoked after the ticket or the grant
// was issued is refused there, and it records each answer before it gives it.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { brokerChecker } from "./client.js";
import { requestOnce } from "./protocol.js";
import { startBroker } from "./server.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import {
  commitLineageStart,
  commitPublishExport,
  commitPublishGrant,
  commitRunAdmit,
  commitTurnChild,
  consumePublishGrant,
  freezePublishExport,
  retireLeaseCone,
} from "../gateway/tool_plane/broker.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { mailEffectId } from "../shared/mail_applier.js";
import { sqlEffectId } from "../shared/sql_applier.js";

const SQL_SLOT = "approve-order";
const MAIL_SLOT = "ops-notice";
const SQL = {
  audience: "sql",
  slot: SQL_SLOT,
  dest_root: "/tmp/gas-sql",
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
after(() => rmSync(CATALOG_DIR, { recursive: true, force: true }));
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
  return { root, writer, publisher, pub: run(publisher, 1) };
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
  return { ...s, grant: minted.grant, ask: { grant_id: minted.grant.grant_id, slot: SQL_SLOT, resource, from, effect_id } };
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
  return { ...s, grant: minted.grant, ask: { grant_id: minted.grant.grant_id, slot: MAIL_SLOT, effect_id } };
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
