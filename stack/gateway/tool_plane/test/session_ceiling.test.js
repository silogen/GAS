// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The rows a work may reach (shared/session_ceiling.js), held by the writer:
// recorded on the work-root at its start, kept on a resume, and a turn or a
// sibling whose row is outside them gets nothing of it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { CEILING_CODE, authorityStatus, commitCatalogChildren, commitLineageStart, commitTurnChild, sweepAuthority } from "../broker.js";
import { LEASE_STATE } from "../../../shared/lease_authority.js";
import { defaultCatalogPath, loadCatalogFile } from "../../../shared/catalog.js";
import { normalizeSession } from "../../../shared/session_ceiling.js";

const SHIPPED = loadCatalogFile(defaultCatalogPath());
const LABELS = SHIPPED.rows.map((r) => r.label);
const withSession = (session) => ({ ...SHIPPED, session: normalizeSession({ approval_carry_s: 900, ...session }, LABELS) });
// IT lets a work reach Investigation, Testing and Research; it starts with Investigation and Testing.
const NARROW = withSession({ ceiling: ["Investigation", "Research", "Testing"], default: ["Investigation", "Testing"], developer: "narrow" });

async function withSink(fn) {
  const dir = await mkdtemp(join(tmpdir(), "session-ceiling-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  try {
    await fn({ sink, dbPath });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const who = (session, extra = {}) => new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "alice", ...extra });

function start(sink, { catalog = NARROW, ceiling = null, env = { AXIS_NEW_WORK: "1" }, session = "s" } = {}) {
  const identity = who(session);
  return { identity, started: commitLineageStart(sink, { identity, env, ceiling, catalog }) };
}

test("a new work records its rows on the root: the catalog's default when its starter names none", async () => {
  await withSink(({ sink }) => {
    const { identity, started } = start(sink);
    assert.equal(started.ok, true);
    assert.deepEqual(sink.leases().get(identity.lineage.lease_id).ceiling, ["Investigation", "Testing"]);
    const narrowed = start(sink, { ceiling: ["Investigation"], session: "s2" });
    assert.equal(narrowed.started.ok, true);
    assert.deepEqual(sink.leases().get(narrowed.identity.lineage.lease_id).ceiling, ["Investigation"]);
    const none = start(sink, { ceiling: [], session: "s3" });
    assert.deepEqual(sink.leases().get(none.identity.lineage.lease_id).ceiling, []);
  });
});

test("a start that asks for more than its catalog lets it is refused, and mints no work", async () => {
  await withSink(({ sink, dbPath }) => {
    const refusals = [
      [NARROW, ["Investigation", "Research"], CEILING_CODE.outside],
      [NARROW, ["Remediation"], CEILING_CODE.outside],
      [withSession({ ceiling: ["Investigation", "Testing"], developer: "none" }), ["Investigation"], CEILING_CODE.not_chosen],
      [withSession({ ceiling: ["Investigation"], developer: "choose" }), ["Testing"], CEILING_CODE.outside],
      [null, ["Investigation"], CEILING_CODE.no_catalog],
    ];
    for (const [catalog, ceiling, code] of refusals) {
      const { started } = start(sink, { catalog, ceiling });
      assert.equal(started.ok, false, JSON.stringify(ceiling));
      assert.equal(started.code, code, JSON.stringify(ceiling));
    }
    const bad = start(sink, { env: { AXIS_NEW_WORK: "1", GAS_SESSION_CEILING: "Remediation" } });
    assert.equal(bad.started.code, CEILING_CODE.invalid, "a deployment's value outside the catalog's ceiling starts nothing");
    const db = new Database(dbPath, { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM leases").get().n, 0);
    db.close();
  });
});

test("developer: choose lets the starter reach past the default, up to the ceiling", async () => {
  await withSink(({ sink }) => {
    const choose = withSession({ ceiling: ["Investigation", "Research", "Testing"], default: ["Investigation"], developer: "choose" });
    const { identity, started } = start(sink, { catalog: choose, ceiling: ["Research", "Testing"] });
    assert.equal(started.ok, true);
    assert.deepEqual(sink.leases().get(identity.lineage.lease_id).ceiling, ["Research", "Testing"]);
  });
});

test("a resume keeps the work's rows: one that names others is refused", async () => {
  await withSink(({ sink }) => {
    const { identity } = start(sink, { ceiling: ["Investigation"] });
    const root = identity.lineage.lease_id;
    const resume = (ceiling) => {
      const again = who("s-again", { AXIS_LEASE_ID: root });
      return commitLineageStart(sink, { identity: again, env: { AXIS_LEASE_ID: root }, ceiling, catalog: NARROW });
    };
    assert.equal(resume(["Investigation", "Testing"]).code, CEILING_CODE.mismatch);
    assert.equal(resume([]).code, CEILING_CODE.mismatch);
    assert.equal(resume(["Investigation"]).ok, true);
    assert.equal(resume(null).ok, true, "naming nothing resumes with what the work started with");
  });
});

test("a turn whose row is outside the work's rows is ReadOnly and not held: no approval lifts it", async () => {
  await withSink(({ sink, dbPath }) => {
    const { identity } = start(sink, { ceiling: ["Investigation"] });
    const root = identity.lineage.lease_id;
    const testing = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", category: "Testing", approval: "allow", catalog: NARROW, env: {} });
    assert.equal(testing.minted, true);
    assert.equal(testing.outside_ceiling, "Testing");
    assert.equal(testing.lease.envelope, "ReadOnly");
    assert.deepEqual(testing.lease.egress, []);
    assert.deepEqual(testing.lease.axis, []);

    const remediation = commitTurnChild(sink, {
      identity, parent_lease_id: root, envelope: "WriteCapable", category: "Remediation", approval: "require_approval", catalog: NARROW, env: {},
    });
    assert.equal(remediation.outside_ceiling, "Remediation");
    assert.equal(remediation.held ?? false, false, "outside the rows is not a question for an approver");
    assert.equal(remediation.lease.envelope, "ReadOnly");

    const inside = commitTurnChild(sink, { identity, parent_lease_id: root, envelope: "ReadOnly", category: "Investigation", approval: "allow", catalog: NARROW, env: {} });
    assert.equal(inside.outside_ceiling, undefined);

    const db = new Database(dbPath, { readonly: true });
    const events = db.prepare("SELECT data FROM events WHERE event = 'axis.ceiling.outside' ORDER BY id").all().map((r) => JSON.parse(r.data));
    db.close();
    assert.deepEqual(events.map((e) => [e.label, e.rows, e.campaign_id]), [
      ["Testing", ["Investigation"], root],
      ["Remediation", ["Investigation"], root],
    ]);
  });
});

test("the ceiling in force now narrows a work that started wider: GAS_SESSION_CEILING after a restart", async () => {
  await withSink(({ sink }) => {
    const { identity } = start(sink);
    const env = { GAS_SESSION_CEILING: "Investigation,Research" };
    const r = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", category: "Testing", approval: "allow", catalog: NARROW, env });
    assert.equal(r.outside_ceiling, "Testing");
    const bad = commitTurnChild(sink, {
      identity, parent_lease_id: identity.lineage.campaign_id ?? null, envelope: "ReadOnly", category: "Investigation", approval: "allow", catalog: NARROW,
      env: { GAS_SESSION_CEILING: "Remediation" },
    });
    assert.equal(bad.outside_ceiling, "Investigation", "a policy the writer cannot read allows no row");
  });
});

test("a sibling whose row is outside the work's rows is not minted", async () => {
  await withSink(({ sink }) => {
    const { identity } = start(sink, { ceiling: ["Investigation"] });
    const root = identity.lineage.lease_id;
    const turn = commitTurnChild(sink, { identity, envelope: "ReadOnly", category: "Investigation", approval: "allow", catalog: NARROW, env: {} });
    const [investigation, testing] = commitCatalogChildren(sink, {
      parent_lease_id: root,
      turn_lease_id: turn.lease.lease_id,
      decisions: [
        { label: "Investigation", mint: true, envelope: "ReadOnly", egress: [], axis: [] },
        { label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: [] },
      ],
      catalog: NARROW,
      env: {},
    });
    assert.ok(investigation.lease_id);
    assert.equal(testing.lease_id ?? null, null);
    assert.equal(testing.reason, CEILING_CODE.outside);
  });
});

test("GAS_WORK_CEILING's rows are what a new work asks for when its start names none, and nothing to a resume", async () => {
  await withSink(({ sink }) => {
    const begin = (session, env, extra) => {
      const identity = who(session, env.AXIS_LEASE_ID ? { AXIS_LEASE_ID: env.AXIS_LEASE_ID } : {});
      return { identity, started: commitLineageStart(sink, { identity, env, catalog: NARROW, ...extra }) };
    };
    const fresh = { AXIS_NEW_WORK: "1" };
    const { identity } = begin("s", fresh, { work_ceiling: ["Investigation"] });
    const root = identity.lineage.lease_id;
    assert.deepEqual(sink.leases().get(root).ceiling, ["Investigation"]);
    const named = begin("s2", fresh, { ceiling: ["Testing"], work_ceiling: ["Investigation"] });
    assert.deepEqual(sink.leases().get(named.identity.lineage.lease_id).ceiling, ["Testing"], "the start's own rows come first");
    assert.equal(begin("s3", fresh, { work_ceiling: ["Remediation"] }).started.code, CEILING_CODE.outside);
    assert.equal(begin("s4", { AXIS_LEASE_ID: root }, { work_ceiling: ["Testing"] }).started.ok, true);
    assert.deepEqual(sink.leases().get(root).ceiling, ["Investigation"], "a resume keeps the work's rows");
  });
});

test("a lease minted before the work's rows were narrowed is revoked once they are: by GAS_SESSION_CEILING at a restart, or an edit of the session block", async () => {
  const cases = [
    ["GAS_SESSION_CEILING", NARROW, { GAS_SESSION_CEILING: "Investigation" }],
    ["the session block", withSession({ ceiling: ["Investigation"], developer: "narrow" }), {}],
  ];
  for (const [what, catalog, env] of cases) {
    await withSink(({ sink, dbPath }) => {
      const { identity } = start(sink);
      const root = identity.lineage.lease_id;
      const mint = (envelope, category) =>
        commitTurnChild(sink, { identity, parent_lease_id: root, envelope, category, approval: "allow", catalog: NARROW, env: {} }).lease.lease_id;
      const testing = mint("ExecuteLocal", "Testing");
      const investigation = mint("ReadOnly", "Investigation");
      // The writer as it runs after the change.
      sink.authorityCatalog = { current: () => ({ digest: `sha256:${what}`, catalog }) };
      assert.equal(authorityStatus(sink, { lease_id: investigation, env }).ok, true, what);
      const status = authorityStatus(sink, { lease_id: testing, env });
      assert.equal(status.ok, false, what);
      sweepAuthority(sink, env);
      assert.equal(sink.leases().get(testing).state, LEASE_STATE.DRAINING, what);
      assert.equal(sink.leases().get(investigation).state, LEASE_STATE.ACTIVE, what);
      const db = new Database(dbPath, { readonly: true });
      const changed = db.prepare("SELECT data FROM events WHERE event = 'axis.authority.changed'").all().map((r) => JSON.parse(r.data));
      db.close();
      assert.deepEqual(changed.map((e) => [e.lease_id, e.reason, e.changed]), [
        [testing, CEILING_CODE.outside, { field: "ceiling", granted: "Testing", current: ["Investigation"] }],
      ]);
    });
  }
});

test("without a catalog nothing is held to a ceiling, as before", async () => {
  await withSink(({ sink }) => {
    const identity = who("s");
    assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
    assert.equal(sink.leases().get(identity.lineage.lease_id).ceiling, null);
    const r = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", category: "Testing", approval: "allow", env: {} });
    assert.equal(r.outside_ceiling, undefined);
    assert.equal(r.lease.envelope, "ExecuteLocal");
  });
});
