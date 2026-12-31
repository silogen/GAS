// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// An operator's withdrawal of a catalog row (broker/row_withdrawal.js): one
// authority-log record, read by every check that walks a lease's chain, so
// every session's lease under the row is refused at its next admit, redeem,
// grant, push and release, without enumerating sessions; no lease is minted
// under the row until a restore or a newer catalog that changes it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { SessionIdentity } from "../identity.js";
import { BLOCK_REASON } from "../disposition.js";
import {
  authorityStatus,
  carryChildren,
  commitCatalogChildren,
  commitLineageStart,
  commitRunAdmit,
  commitTurnChild,
  currentAuthority,
  recordLeaseDependencies,
  retireTurnCone,
  stagingAuthority,
} from "../broker.js";
import { approvalRecordFromWire } from "../../../broker/approvals.js";
import { checkTicket, liveLease, redeemReceipt } from "../../../broker/checks.js";
import { listWithdrawals, restoreRow, supersedeWithdrawals, withdrawRow } from "../../../broker/row_withdrawal.js";
import { authorityCatalog, toolId } from "../../../shared/authority_epoch.js";
import { defaultCatalogPath, loadCatalogFile } from "../../../shared/catalog.js";
import { traceDag } from "../../../shared/trace_dag.js";

const QA = toolId("qa__ask", { description: "Ask QA", inputSchema: { type: "object" } });
const WHY = "credential leak suspected on this row";

function withWriter(fn) {
  const dir = mkdtempSync(join(tmpdir(), "row-withdrawal-"));
  const dbPath = join(dir, "audit.db");
  const catalog = join(dir, "catalog.json");
  copyFileSync(defaultCatalogPath(), catalog);
  const loaded = loadCatalogFile(catalog);
  const env = { AXIS_CATALOG: catalog };
  let sink = new SqliteEventSink({ dbPath });
  sink.authorityCatalog = authorityCatalog(loaded, { path: catalog });
  const restart = () => {
    sink.close();
    sink = new SqliteEventSink({ dbPath });
    sink.authorityCatalog = authorityCatalog(loadCatalogFile(catalog), { path: catalog });
    return sink;
  };
  try {
    return fn({ sink: () => sink, dbPath, loaded, env, restart });
  } finally {
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

// Each session on its own workspace, as two developers' would be.
const newIdentity = () => {
  const id = randomUUID();
  return new SessionIdentity({ AXIS_SESSION: `s-${id}`, AXIS_USER: "dev", AXIS_TENANT: "t1", AXIS_WORKSPACE: `/work/${id}` });
};

const decision = (row) => ({
  label: row.label,
  role_id: row.role_id,
  mint: true,
  reason: "selected",
  envelope: row.envelope,
  egress: row.egress ?? [],
  axis: row.axis ?? [],
  project: "local",
});

// A session's turn of `category`, with the catalog children `labels` under it.
function turn(sink, { loaded, env }, { category = "Testing", labels = ["Investigation", "Testing"] } = {}) {
  const identity = newIdentity();
  assert.equal(commitLineageStart(sink, { identity, env }).ok, true);
  const row = loaded.rows.find((r) => r.label === category);
  const minted = commitTurnChild(sink, { identity, envelope: row.envelope, egress: [], category, catalog: loaded, tools: [QA], env });
  assert.equal(minted.minted, true);
  const children = commitCatalogChildren(sink, {
    parent_lease_id: minted.lease.lease_id,
    decisions: loaded.rows.filter((r) => labels.includes(r.label)).map(decision),
    env,
  });
  const byLabel = Object.fromEntries(children.filter((c) => c.mint).map((c) => [c.label, c.lease_id]));
  const turnLease = minted.lease.lease_id;
  return { identity, turnLease, work: sink.leases().get(turnLease).campaign_id, children: byLabel };
}

const onLease = (identity, lease) => {
  const call = identity.forCall();
  call.bindLease(lease);
  return call;
};

const admit = (sink, s, seq, env) =>
  commitRunAdmit(sink, {
    identity: onLease(s.identity, sink.leases().get(s.turnLease)),
    seq,
    env,
    argvRedacted: ["bash", "-c", "true"],
    evidence: [],
    tools: [QA],
  });

const withdraw = (sink, loaded, over = {}) =>
  withdrawRow(sink, { label: "Testing", reason: WHY, approver: "ops", approver_uid: 1001, approver_source: "kernel", ...over }, { loaded });

function events(dbPath, name) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

const GRANT = {
  repo: "amd/foo",
  remote: "origin",
  ref: "main",
  approval: "approved",
  manifest: [{ path: "MARKER", hash: `sha256:${"c".repeat(64)}` }],
  commit_sha: "b".repeat(40),
  precondition: "0".repeat(40),
};

test("one withdrawal refuses every session's leases under the row, and nothing else", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w);
    const b = turn(sink, w);
    const other = turn(sink, w, { category: "Investigation", labels: ["Investigation"] });
    const states = () => {
      const db = new Database(w.dbPath, { readonly: true });
      try {
        return db.prepare("SELECT lease_id, state, lease_epoch FROM leases ORDER BY lease_id").all();
      } finally {
        db.close();
      }
    };
    const before = states();

    const out = withdraw(sink, w.loaded);
    assert.equal(out.ok, true, out.error);
    assert.match(out.withdrawal.withdrawal_id, /^wd-/);
    assert.deepEqual(states(), before, "no lease row changes: nothing is enumerated");

    for (const s of [a, b]) {
      for (const id of [s.turnLease, s.children.Testing, s.children.Investigation]) {
        const live = liveLease(sink, id);
        assert.equal(live.reason, "row_withdrawn", id);
        assert.equal(live.withdrawal.withdrawal_id, out.withdrawal.withdrawal_id);
        assert.equal(live.withdrawal.label, "Testing");
      }
      // An Investigation child is refused through its Testing turn.
      assert.equal(liveLease(sink, s.children.Investigation).withdrawal.withdrawn_lease_id, s.turnLease);
    }
    assert.equal(liveLease(sink, other.turnLease).ok, true);
    assert.equal(liveLease(sink, other.children.Investigation).ok, true);
    assert.equal(authorityStatus(sink, { lease_id: a.children.Testing, env: w.env }).reason, "row_withdrawn");
    assert.equal(authorityStatus(sink, { lease_id: other.turnLease, env: w.env }).ok, true);

    assert.deepEqual(events(w.dbPath, "axis.row.withdrawn").map((e) => [e.label, e.withdrawal_id, e.approver, e.approver_source, e.reason]), [
      ["Testing", out.withdrawal.withdrawal_id, "ops", "kernel", WHY],
    ]);
    assert.equal(sink.leases().integrityReport().ok, true);
  }));

test("the next admit of each session is blocked as row_withdrawn, not re-admitted as an authority change", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w);
    const b = turn(sink, w);
    const admitted = admit(sink, a, 0, w.env);
    assert.equal(admitted.admission.run, true);
    const { withdrawal } = withdraw(sink, w.loaded);
    // A receipt admitted before the withdrawal is not redeemed after it.
    const redeem = redeemReceipt(
      sink,
      { command_id: admitted.receipt.command_id, session: a.identity.session, lease_id: a.turnLease, policy_sha256: sink.leases().get(a.turnLease).policy_digest },
      { env: w.env },
    );
    assert.deepEqual([redeem.ok, redeem.reason, redeem.withdrawal?.withdrawal_id], [false, "row_withdrawn", withdrawal.withdrawal_id]);
    for (const [s, seq] of [[a, 1], [b, 0]]) {
      const r = admit(sink, s, seq, w.env);
      assert.equal(r.admission.run, false);
      assert.equal(r.admission.block_reason, BLOCK_REASON.row_withdrawn);
      assert.equal(r.receipt, null);
      assert.equal(r.admission.policyAdmission.withdrawal.withdrawal_id, withdrawal.withdrawal_id);
    }
    const refused = events(w.dbPath, "axis.row.refused").filter((e) => e.check === "admit");
    assert.equal(refused.length, 2);
    assert.ok(refused.every((e) => e.reason === "row_withdrawn" && e.withdrawal_id === withdrawal.withdrawal_id));
  }));

test("a withdrawal stops the running calls of the row's leases, also after their turn ended or a restore, and no others", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w);
    const over = turn(sink, w);
    const other = turn(sink, w, { category: "Investigation", labels: ["Investigation"] });
    retireTurnCone(sink, over.turnLease, []);
    const under = [a.turnLease, a.children.Testing, a.children.Investigation, over.turnLease, over.children.Testing];
    const all = [...under, other.turnLease, other.children.Investigation, a.work];
    const stopped = () => sink.leases().stoppedAmong(all);
    assert.deepEqual(stopped(), []);

    const { withdrawal } = withdraw(sink, w.loaded);
    assert.deepEqual(stopped(), under);

    const restored = restoreRow(sink, { label: "Testing", withdrawal_id: withdrawal.withdrawal_id, reason: WHY, approver: "ops", approver_uid: 1001, approver_source: "kernel" }, { loaded: w.loaded });
    assert.equal(restored.ok, true, restored.error);
    assert.deepEqual(stopped(), under, "a restore does not bring them back");
    const fresh = turn(sink, w);
    assert.deepEqual(sink.leases().stoppedAmong([fresh.turnLease, fresh.children.Testing]), []);
  }));

test("publish grants and pushes: the publisher's and the writer's rows are each checked", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w);
    const c = turn(sink, w, { category: "Investigation", labels: ["Investigation", "Testing"] });
    const grant = (command_id, publish_lease_id, writer_lease_id) =>
      sink.recordPublishGrant({ ...GRANT, command_id, publish_lease_id, writer_lease_id });
    assert.equal(grant("G-before", a.children.Testing, a.children.Investigation).ok, true);
    assert.equal(checkTicket(sink, { purpose: "push", command_id: "G-before" }).ok, true);

    const { withdrawal } = withdraw(sink, w.loaded);
    const push = checkTicket(sink, { purpose: "push", command_id: "G-before" });
    assert.equal(push.reason, "row_withdrawn");
    assert.equal(push.withdrawal.withdrawal_id, withdrawal.withdrawal_id);

    const replay = grant("G-before", a.children.Testing, a.children.Investigation);
    assert.deepEqual([replay.ok, replay.reason], [false, "row_withdrawn"], "a grant recorded before is not handed back");
    const publisher = grant("G-pub", a.children.Testing, a.children.Investigation);
    assert.deepEqual([publisher.ok, publisher.reason], [false, "row_withdrawn"]);
    const writer = grant("G-writer", c.children.Investigation, c.children.Testing);
    assert.deepEqual([writer.ok, writer.reason], [false, "writer_row_withdrawn"]);
    const refused = events(w.dbPath, "axis.publish_grant").filter((e) => e.admission?.decision === "refuse");
    assert.deepEqual(
      refused.map((e) => [e.command_id, e.admission.reason, e.admission.withdrawal.withdrawal_id]),
      [
        ["G-before", "row_withdrawn", withdrawal.withdrawal_id],
        ["G-pub", "row_withdrawn", withdrawal.withdrawal_id],
        ["G-writer", "writer_row_withdrawn", withdrawal.withdrawal_id],
      ],
    );
  }));

test("no lease is minted, carried or approved under a withdrawn row; a restore lets new ones be minted, never the old ones back", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w);
    const { withdrawal } = withdraw(sink, w.loaded);

    const identity = newIdentity();
    assert.equal(commitLineageStart(sink, { identity, env: w.env }).ok, true);
    const row = w.loaded.rows.find((r) => r.label === "Testing");
    const t = commitTurnChild(sink, { identity, envelope: row.envelope, egress: [], category: "Testing", catalog: w.loaded, tools: [QA], env: w.env });
    assert.equal(t.minted, false);
    assert.equal(t.withdrawal?.withdrawal_id, withdrawal.withdrawal_id);

    const inv = turn(sink, w, { category: "Investigation", labels: ["Investigation"] });
    const kids = commitCatalogChildren(sink, { parent_lease_id: inv.turnLease, decisions: [decision(row)], env: w.env });
    assert.equal(kids.filter((k) => k.mint).length, 0);
    assert.ok(events(w.dbPath, "axis.row.refused").some((e) => e.check === "mint"));

    const approval = (category) =>
      approvalRecordFromWire(
        sink,
        { approval_id: `ap-${category}`, session: "s", held_lease_id: inv.turnLease, envelope: "ExecuteLocal", approver: "ops", category, labels: [category] },
        { catalog: w.loaded },
      );
    assert.equal(approval("Testing").reason, "row_withdrawn");
    assert.equal(approval("Investigation").ok, true);
    assert.deepEqual(currentAuthority(sink, { label: "Testing" }).withdrawn, "Testing");
    assert.notEqual(currentAuthority(sink, { label: "Investigation" }).id, null);
    assert.deepEqual(carryChildren(sink, { from_lease_id: a.turnLease, to_lease_id: inv.turnLease, env: w.env }), {
      carried: [],
      dropped: [],
      reason: "row_withdrawn",
    });

    assert.equal(restoreRow(sink, { label: "Testing", withdrawal_id: "wd-other", reason: WHY, approver: "ops" }).error, "not_the_withdrawal");
    const restored = restoreRow(sink, { label: "Testing", withdrawal_id: withdrawal.withdrawal_id, reason: "rotated the credential", approver: "ops" });
    assert.equal(restored.ok, true, restored.error);
    assert.equal(restoreRow(sink, { label: "Testing", reason: "again and again", approver: "ops" }).error, "not_withdrawn");

    const fresh = turn(sink, w);
    assert.equal(liveLease(sink, fresh.children.Testing).ok, true);
    assert.equal(liveLease(sink, a.children.Testing).reason, "row_withdrawn", "restore does not revive the leases it ended");
    assert.deepEqual(events(w.dbPath, "axis.row.restored").map((e) => [e.withdrawal_id, e.by]), [[withdrawal.withdrawal_id, "approver"]]);
  }));

test("a release is refused for the asking turn and for a source that ended normally before the withdrawal: a withdrawal is a stop", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w, { labels: [] });
    const ended = turn(sink, w, { labels: [] });
    const ok = stagingAuthority(sink, { work: a.work, asking: a.turnLease, sources: [{ lease_id: a.turnLease, row: "Testing" }] });
    assert.equal(ok.ok, true, JSON.stringify(ok));
    retireTurnCone(sink, ended.turnLease);
    assert.equal(sink.leases().endedWithTurn(ended.turnLease), true);
    const recovered = stagingAuthority(sink, { work: ended.work, sources: [{ lease_id: ended.turnLease, row: "Testing" }] });
    assert.equal(recovered.ok, true, "before the withdrawal an ordinary turn end leaves its versions recoverable");

    const { withdrawal } = withdraw(sink, w.loaded);
    const asking = stagingAuthority(sink, { work: a.work, asking: a.turnLease, sources: [{ lease_id: a.turnLease, row: "Testing" }] });
    assert.deepEqual([asking.ok, asking.not_live, asking.withdrawal?.withdrawal_id], [false, "turn", withdrawal.withdrawal_id]);
    const source = stagingAuthority(sink, { work: ended.work, sources: [{ lease_id: ended.turnLease, row: "Testing" }] });
    assert.deepEqual([source.ok, source.not_live, source.withdrawal?.withdrawal_id], [false, "source", withdrawal.withdrawal_id]);
    assert.equal(events(w.dbPath, "axis.row.refused").filter((e) => e.check === "staging").length, 2);
  }));

test("a lease that received work from a withdrawn one is refused: while its source was live, once its turn had ended normally, two steps away, and after a restore", () =>
  withWriter((w) => {
    const sink = w.sink();
    // Each source and receiver is a turn of one work, as a session's turns are.
    const inWork = (source, category) => {
      const row = w.loaded.rows.find((r) => r.label === category);
      const m = commitTurnChild(sink, { identity: source.identity, envelope: row.envelope, egress: [], category, catalog: w.loaded, tools: [QA], env: w.env });
      assert.equal(m.minted, true);
      return m.lease;
    };
    const depend = (to, from) => recordLeaseDependencies(sink, { lease_id: to, sources: [{ lease_id: from, commits: [] }] });
    let seq = 0;
    const admitOn = (s, lease) => admit(sink, { identity: s.identity, turnLease: lease }, seq++, w.env);

    const live = turn(sink, w, { labels: [] });
    const fromLive = inWork(live, "Investigation").lease_id;
    const ended = turn(sink, w, { labels: [] });
    const fromEnded = inWork(ended, "Investigation").lease_id;
    const twoAway = inWork(ended, "Investigation").lease_id;
    const none = turn(sink, w, { category: "Investigation", labels: [] });
    assert.equal(depend(fromLive, live.turnLease).ok, true);
    assert.equal(depend(fromEnded, ended.turnLease).ok, true);
    assert.equal(depend(twoAway, fromEnded).ok, true);
    retireTurnCone(sink, ended.turnLease, [], { over: true });
    for (const [s, id] of [[live, fromLive], [ended, fromEnded], [ended, twoAway]]) {
      assert.equal(sink.leases().dependencyStanding(id).ok, true, "before the withdrawal the work stands");
      assert.equal(admitOn(s, id).admission.run, true);
    }

    const { withdrawal } = withdraw(sink, w.loaded);
    const check = (when) => {
      for (const [s, id, source] of [[live, fromLive, live.turnLease], [ended, fromEnded, ended.turnLease], [ended, twoAway, ended.turnLease]]) {
        const got = liveLease(sink, id);
        assert.deepEqual([got.ok, got.reason, got.dependency], [false, "dependency_not_active", source], when);
        const r = admitOn(s, id);
        assert.deepEqual([r.admission.run, r.admission.block_reason], [false, BLOCK_REASON.dependency_not_active], when);
      }
      assert.equal(liveLease(sink, none.turnLease).ok, true, "one that received nothing goes on");
    };
    check("withdrawn");
    assert.equal(depend(none.turnLease, live.turnLease).ok, false);
    assert.equal(restoreRow(sink, { label: "Testing", withdrawal_id: withdrawal.withdrawal_id, reason: "rotated the credential", approver: "ops" }).ok, true);
    check("restored since");
  }));

test("a withdrawn lease is still ACTIVE, and what runs beside its calls (an open service) is told it no longer stands", () =>
  withWriter((w) => {
    const sink = w.sink();
    const a = turn(sink, w);
    const stands = () => recordLeaseDependencies(sink, { lease_id: a.turnLease, sources: [] });
    assert.equal(stands().ok, true);
    withdraw(sink, w.loaded);
    assert.equal(sink.leases().get(a.turnLease).state, "ACTIVE");
    assert.deepEqual([stands().ok, stands().reason], [false, "row_withdrawn"]);
  }));

test("a row narrowed in the catalog file before its withdrawal: a newer signed catalog with the original row does not lift it", () =>
  withWriter((w) => {
    const sink = w.sink();
    const narrowed = { ...w.loaded, rows: w.loaded.rows.map((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly" } : r)) };
    const force = sink.authorityCatalog;
    sink.authorityCatalog = { current: () => ({ ...force.current(), catalog: narrowed }) };
    const put = withdrawRow(sink, { label: "Testing", withdrawal_id: "wd-n", reason: WHY, approver: "ops" }, { loaded: w.loaded, authority: { version: 1 } });
    assert.equal(put.ok, true);
    assert.notEqual(put.withdrawal.row_digest, put.withdrawal.signed_row_digest);
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: w.loaded, authority: { version: 2 } }), { lifted: [], kept: ["wd-n"] });
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: narrowed, authority: { version: 3 } }), { lifted: [], kept: ["wd-n"] });
    const other = { ...w.loaded, rows: w.loaded.rows.map((r) => (r.label === "Testing" ? { ...r, egress: [], envelope: "WriteCapable" } : r)) };
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: other, authority: { version: 4 } }), { lifted: ["wd-n"], kept: [] });
    sink.authorityCatalog = force;
  }));

test("a damaged authority log: the withdrawals cannot be listed, rather than none", () =>
  withWriter((w) => {
    withdraw(w.sink(), w.loaded, { withdrawal_id: "wd-d" });
    w.sink().close();
    const db = new Database(w.dbPath);
    for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'authority_log'").all()) db.exec(`DROP TRIGGER "${name}"`);
    db.prepare("UPDATE authority_log SET payload = replace(payload, 'wd-d', 'wd-x') WHERE payload LIKE '%wd-d%'").run();
    db.close();
    assert.deepEqual(listWithdrawals(w.restart()), { ok: false, error: "authority_log_unreadable" });
  }));

test("withdraw: a known row, a written reason and, in production, a kernel-named approver; a replay is one record", () =>
  withWriter((w) => {
    const sink = w.sink();
    assert.equal(withdraw(sink, w.loaded, { label: "Nope" }).error, "unknown_row");
    assert.equal(withdraw(sink, w.loaded, { reason: "short" }).error, "reason_required");
    assert.equal(withdraw(sink, w.loaded, { approver: "" }).error, "invalid_approver");
    assert.equal(withdraw(sink, w.loaded, { approver_role: "requester" }).error, "approver_role");
    assert.equal(
      withdrawRow(sink, { label: "Testing", reason: WHY, approver: "ops", approver_source: "claimed" }, { loaded: w.loaded, production: true }).error,
      "approver_not_kernel_named",
    );
    const first = withdraw(sink, w.loaded, { withdrawal_id: "wd-1" });
    assert.equal(first.ok, true);
    const again = withdraw(sink, w.loaded, { withdrawal_id: "wd-1" });
    assert.deepEqual([again.ok, again.replay], [true, true]);
    assert.equal(withdraw(sink, w.loaded, { withdrawal_id: "wd-2" }).error, "already_withdrawn");
    assert.equal(events(w.dbPath, "axis.row.withdrawn").length, 1);
    assert.deepEqual(listWithdrawals(sink).withdrawals.map((x) => x.withdrawal_id), ["wd-1"]);
  }));

test("a withdrawal is in the log, so it holds across a restart of the writer", () =>
  withWriter((w) => {
    const a = turn(w.sink(), w);
    assert.equal(withdraw(w.sink(), w.loaded, { withdrawal_id: "wd-r" }).ok, true);
    const sink = w.restart();
    assert.equal(sink.leases().integrityReport().ok, true);
    assert.equal(liveLease(sink, a.children.Testing).withdrawal.withdrawal_id, "wd-r");
    assert.equal(sink.leases().rowWithdrawal("Testing").withdrawal_id, "wd-r");
  }));

test("a newer catalog lifts a withdrawal only if it changes or removes the row", () =>
  withWriter((w) => {
    const sink = w.sink();
    const v1 = { version: 1, digest: `sha256:${"1".repeat(64)}` };
    const changed = { ...w.loaded, rows: w.loaded.rows.map((r) => (r.label === "Testing" ? { ...r, envelope: "ReadOnly" } : r)) };
    const removed = { ...w.loaded, rows: w.loaded.rows.filter((r) => r.label !== "Testing") };
    const put = (id) => withdrawRow(sink, { label: "Testing", withdrawal_id: id, reason: WHY, approver: "ops" }, { loaded: w.loaded, authority: v1 });

    assert.equal(put("wd-a").ok, true);
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: changed, authority: v1 }), { lifted: [], kept: [] }, "same version");
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: w.loaded, authority: { version: 2 } }), { lifted: [], kept: ["wd-a"] });
    assert.equal(sink.leases().rowWithdrawal("Testing")?.withdrawal_id, "wd-a");
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: changed, authority: { version: 2 } }), { lifted: ["wd-a"], kept: [] });
    assert.equal(sink.leases().rowWithdrawal("Testing"), null);

    assert.equal(put("wd-b").ok, true);
    assert.deepEqual(supersedeWithdrawals(sink, { catalog: removed, authority: { version: 3 } }), { lifted: ["wd-b"], kept: [] });
    assert.deepEqual(events(w.dbPath, "axis.row.restored").map((e) => [e.withdrawal_id, e.by]), [["wd-a", "catalog"], ["wd-b", "catalog"]]);
    assert.equal(events(w.dbPath, "axis.row.withdrawal_kept").length, 1);
    assert.equal(sink.leases().integrityReport().ok, true);
  }));

test("the trace DAG reads a ledger with withdrawals", () =>
  withWriter((w) => {
    const a = turn(w.sink(), w);
    withdraw(w.sink(), w.loaded);
    w.sink().close();
    const db = new Database(w.dbPath, { readonly: true });
    try {
      const dag = traceDag(db);
      const ids = JSON.stringify(dag);
      assert.ok(!ids.includes("row:Testing"), "the row record is not a lease node");
      assert.ok(ids.includes(a.turnLease));
    } finally {
      db.close();
      w.restart();
    }
  }));
