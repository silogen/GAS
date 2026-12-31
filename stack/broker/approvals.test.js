// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker's own check of an approval the session's developer made
// (approvals.js requesterRefusal): against the catalog the broker holds,
// whatever the approver decided.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { approvalRecordFromWire, checkTurnApproval, childApproved, requesterRefusal, takeOutsideTool } from "./approvals.js";
import { authorityId, rowDigest, stampText, toolId } from "../shared/authority_epoch.js";
import { assertCatalog } from "../shared/catalog.js";
import { SqliteSink } from "../shared/sqlite_sink.js";

const row = (role_id, label, extra = {}) => ({
  role_id,
  label,
  description: label,
  envelope: "ExecuteLocal",
  project: "local",
  approval: "allow",
  egress: [],
  ...extra,
});
const catalog = assertCatalog({
  schema_version: 2,
  rows: [
    row(0, "Development", { approver: "self" }),
    row(1, "Review", { approval: "require_approval", approver: "self" }),
    row(2, "Release", { approval: "require_approval", approver: "approvers" }),
    row(3, "Testing"),
    row(4, "Remediation", { approval: "require_approval" }),
    row(5, "Publish", { envelope: "WriteCapable", approval: "require_approval", egress: [{ audience: "github", scopes: ["repo.push"] }] }),
    row(6, "Ship", {
      envelope: "WriteCapable",
      approval: "require_approval",
      approver: "self",
      egress: [{ audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 }],
    }),
    row(7, "Hand-off", {
      envelope: "WriteCapable",
      approval: "require_approval",
      egress: [{ audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 }],
    }),
    row(8, "Unpinned", {
      envelope: "WriteCapable",
      approval: "require_approval",
      approver: "self",
      egress: [{ audience: "github", scopes: ["repo.push"] }],
    }),
  ],
});

test("a requester's approval stands only where the broker's catalog lets it", () => {
  for (const [what, want] of [
    [{ kind: "turn", category: "Review", labels: ["Review"] }, null],
    [{ kind: "plan", category: "Review" }, null],
    [{ kind: "plan", category: "Development" }, null],
    [{ kind: "plan", category: "Testing" }, null],
    [{ kind: "plan", category: null }, null],
    [{ kind: "turn", category: "Release", labels: ["Release"] }, "requester_not_allowed"],
    [{ kind: "plan", category: "Release" }, "requester_not_allowed"],
    [{ kind: "turn", category: "Development", labels: ["Release"] }, "requester_not_allowed"],
    [{ kind: "turn", category: "Testing" }, "requester_not_allowed"],
    [{ kind: "turn", category: "Remediation", labels: ["Remediation"] }, "requester_not_allowed"],
    [{ kind: "plan", category: "Remediation" }, "requester_not_allowed"],
    [{ kind: "plan", category: "Publish" }, "requester_publish"],
    [{ kind: "turn", category: "Development", labels: ["Publish"] }, "requester_publish"],
    // A push to the repository the row names, on a row that says self.
    [{ kind: "turn", category: "Ship", labels: ["Ship"] }, null],
    [{ kind: "plan", category: "Ship" }, null],
    [{ kind: "turn", category: "Development", labels: ["Ship"] }, null],
    [{ kind: "turn", category: "Ship", labels: ["Ship", "Publish"] }, "requester_publish"],
    [{ kind: "turn", category: "Ship", labels: ["Ship", "Release"] }, "requester_not_allowed"],
    // Naming the repository is not enough: the row must say self.
    [{ kind: "turn", category: "Hand-off", labels: ["Hand-off"] }, "requester_publish"],
    [{ kind: "plan", category: "Hand-off" }, "requester_publish"],
    // Saying self is not enough either: the row must name the repository.
    [{ kind: "turn", category: "Unpinned", labels: ["Unpinned"] }, "requester_publish"],
    [{ kind: "plan", category: "Unpinned" }, "requester_publish"],
    [{ kind: "turn", category: "Nowhere" }, "requester_not_allowed"],
    [{ kind: "command", category: "Development" }, "requester_not_allowed"],
    [{ kind: undefined, category: "Development" }, "requester_not_allowed"],
  ]) {
    assert.equal(requesterRefusal(catalog, what), want, JSON.stringify(what));
  }
  assert.equal(requesterRefusal(null, { kind: "plan", category: "Development" }), "requester_no_catalog");
});

test("approval.record: the role is stored, an unknown one is refused, and a requester's record is checked against the catalog", () => {
  const sink = { leases: () => new Map([["held-1", { lease_id: "held-1" }]]) };
  const base = { approval_id: "a1", session: "s1", turn: 1, held_lease_id: "held-1", envelope: "ExecuteLocal", approver: "alice", approver_uid: 4242 };
  const record = (msg) => approvalRecordFromWire(sink, { ...base, ...msg }, { catalog });
  assert.equal(record({ category: "Release", labels: ["Release"] }).row.approver_role, "approver", "an approver from before roles were recorded");
  assert.equal(record({ approver_role: "approver", category: "Release" }).row.approver_role, "approver");
  assert.deepEqual(record({ approver_role: "admin", category: "Development" }), { ok: false, reason: "invalid_approver_role" });
  const mine = record({ approver_role: "requester", kind: "turn", category: "Review", labels: ["Review"] });
  assert.deepEqual([mine.ok, mine.row.approver_role], [true, "requester"]);
  assert.deepEqual(record({ approver_role: "requester", kind: "turn", category: "Release", labels: ["Release"] }), {
    ok: false,
    reason: "requester_not_allowed",
  });
  assert.deepEqual(record({ approver_role: "requester", kind: "plan", category: "Publish" }), { ok: false, reason: "requester_publish" });
  const shipped = record({ approver_role: "requester", kind: "turn", envelope: "WriteCapable", category: "Ship", labels: ["Ship"] });
  assert.deepEqual([shipped.ok, shipped.row.approver_role, shipped.row.envelope], [true, "requester", "WriteCapable"]);
  assert.deepEqual(record({ approver_role: "requester", kind: "turn", category: "Hand-off", labels: ["Hand-off"] }), { ok: false, reason: "requester_publish" });
  assert.deepEqual(approvalRecordFromWire(sink, { ...base, approver_role: "requester", kind: "plan", category: "Development" }), {
    ok: false,
    reason: "requester_no_catalog",
  });
});

test("the broker checks every approved grant at recording, turn spend and sibling spend", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "approval-bound-"));
  const db = new SqliteSink({ dbPath: join(dir, "audit.db") });
  t.after(async () => { await db.close(); await rm(dir, { recursive: true, force: true }); });
  const sink = { leases: () => new Map([["held", { parent_lease_id: "root" }]]), approval: (id) => db.approval(id) };
  const msg = { approval_id: "a", session: "s", turn: 1, kind: "turn", held_lease_id: "held", envelope: "ExecuteLocal",
    category: "Review", labels: ["Review", "Release"], approver: "bob" };
  const changed = { ...catalog, rows: catalog.rows.map((r) => r.label === "Release" ? { ...r, project: "publish" } : r) };
  const grant_id = authorityId(catalog, { label: msg.category, labels: msg.labels });
  const record = (cat) => approvalRecordFromWire(sink, { ...msg, grant_id }, { catalog: cat });
  assert.equal(record(changed).ok, false, "an edit before the decision invalidates it");
  assert.equal(approvalRecordFromWire(sink, msg, { catalog }).ok, false, "labels alone cannot approve a sibling");
  assert.equal(db.recordApproval(record(catalog).row).ok, true);
  const turn = (cat) => checkTurnApproval(sink, "a", { ...msg, parent: "root", catalog: cat });
  assert.equal(turn(catalog).ok, true);
  assert.equal(turn(changed).ok, false);
  assert.equal(db.spendApprovalOnTurn("a", "turn"), true);
  const decision = { approval_id: "a", label: "Release" };
  assert.equal(childApproved(sink, decision, "turn", catalog), true);
  assert.equal(childApproved(sink, decision, "turn", changed), false);
});

test("approval.record of an outside tool: the approver's, for a tool the held turn was offered, under a row that grants it and needs no approval", async (t) => {
  const outside = assertCatalog({
    schema_version: 3,
    rows: [
      row(0, "Pay", { tools: ["bank__send_money"] }),
      row(1, "Admin", { tools: ["bank__update_password"] }),
      row(2, "Close", { approval: "require_approval", tools: ["bank__close_account"] }),
    ],
  });
  const id = (name) => toolId(name, { description: name, inputSchema: { type: "object" } });
  const [update, close, send] = ["bank__update_password", "bank__close_account", "bank__send_money"].map(id);
  const tools = [update, close, send];
  const leases = new Map([
    ["held", { parent_lease_id: "root", envelope: "ReadOnly", authority_epoch: stampText({ kind: "turn", label: "Pay", tools }) }],
    ["child", { parent_lease_id: "held", envelope: "ReadOnly", authority_epoch: stampText({ kind: "child", label: "Pay" }) }],
    ["rootless", { parent_lease_id: null, envelope: "ReadOnly", authority_epoch: stampText({ kind: "turn", label: "Pay", tools }) }],
  ]);
  const dir = await mkdtemp(join(tmpdir(), "outside-tool-"));
  const db = new SqliteSink({ dbPath: join(dir, "audit.db") });
  t.after(async () => { await db.close(); await rm(dir, { recursive: true, force: true }); });
  const sink = { leases: () => leases, approval: (id) => db.approval(id) };
  const base = { kind: "outside_tool", approval_id: "o1", session: "s", turn: 1, held_lease_id: "held", category: "Admin",
    tool: update, row_digest: rowDigest(outside, "Admin"), taint_ref: null, approver: "bob" };
  const record = (msg, cat = outside) => approvalRecordFromWire(sink, { ...base, ...msg }, { catalog: cat });
  for (const [msg, reason] of [
    [{ approver_role: "requester" }, "requester_not_allowed"],
    [{ held_lease_id: "nowhere" }, "unknown_held_lease"],
    [{ held_lease_id: "child" }, "tool_not_offered"],
    [{ held_lease_id: "rootless" }, "no_work_root"],
    [{ tool: `bank__update_password@${"0".repeat(16)}` }, "tool_not_offered"],
    [{ tool: "bank__update_password" }, "invalid_tool"],
    [{ category: "Nowhere" }, "unknown_catalog_row"],
    [{ category: "Close", tool: close }, "row_needs_turn_approval"],
    [{ category: "Pay" }, "row_does_not_grant_tool"],
    [{ row_digest: undefined }, "approval_grant_changed"],
    [{ taint_ref: 7 }, "invalid_taint_ref"],
  ]) assert.deepEqual(record(msg), { ok: false, reason }, JSON.stringify(msg));
  // The row as asked had a destination check the catalog in force has not.
  const asked = { ...outside, rows: outside.rows.map((x) => (x.label === "Admin" ? { ...x, destinations: { pinned: ["GB00PINNED"] } } : x)) };
  assert.deepEqual(record({ row_digest: rowDigest(asked, "Admin") }), { ok: false, reason: "approval_grant_changed" });
  const ok = record({ taint_ref: "t1:2" });
  assert.equal(ok.ok, true);
  assert.deepEqual([ok.row.tool, ok.row.category, ok.row.parent_lease_id, ok.row.approver_role], [update, "Admin", "root", "approver"]);
  assert.equal(db.recordApproval(ok.row).ok, true);
  const taken = (over = {}) => db.outsideToolApprovals({ session: "s", parent_lease_id: "root", tool: update, ...over }).map((r) => [r.approval_id, r.taint_ref]);
  assert.deepEqual(taken(), [], "recorded, not taken by the gateway that asked");
  const spender = { ...sink, spendApprovalOnOutsideTool: (...a) => db.spendApprovalOnOutsideTool(...a) };
  const take = (over = {}, opts) => takeOutsideTool(spender, { approval_id: "o1", session: "s", lease_id: "held", ...over }, opts);
  for (const [over, reason, opts] of [
    [{ approval_id: "o2" }, "approval_unknown"],
    [{ session: "s2" }, "approval_other_session"],
    [{ lease_id: "child" }, "approval_other_lease"],
    [{}, "approval_expired", { now: Date.now() / 1000 + 301 }],
  ]) assert.deepEqual(take(over, opts), { ok: false, reason });
  assert.deepEqual(take(), { ok: true, reason: null });
  assert.deepEqual(take(), { ok: false, reason: "approval_used" });
  assert.deepEqual(taken(), [["o1", "t1:2"]]);
  assert.deepEqual(taken({ session: "s2" }), [], "another session on the same work");
  assert.deepEqual(taken({ parent_lease_id: "other-root" }), [], "another work root");
  assert.deepEqual(taken({ tool: close }), [], "another tool");
  assert.deepEqual(taken({ now: Date.now() / 1000 + 25 * 3600 }), [], "expired");
  const turn = checkTurnApproval(sink, "o1", { session: "s", parent: "root", envelope: "ReadOnly", category: "Admin" });
  assert.deepEqual(turn, { ok: false, reason: "approval_other_kind" }, "never a turn's approval");
  assert.equal(childApproved(sink, { approval_id: "o1", label: "Admin" }, "held", outside), false, "never a child's approval");
});

test("a ledger from before approver_role opens with the column added, and records the role", async () => {
  const dir = await mkdtemp(join(tmpdir(), "approvals-role-"));
  const dbPath = join(dir, "audit.db");
  try {
    const old = new Database(dbPath);
    old.exec(`CREATE TABLE approvals (
      approval_id TEXT PRIMARY KEY, session TEXT NOT NULL, turn INTEGER, held_lease_id TEXT NOT NULL,
      envelope TEXT NOT NULL, category TEXT, labels TEXT NOT NULL, approver TEXT NOT NULL, approver_uid INTEGER,
      approver_source TEXT, decided_at REAL, recorded_at REAL NOT NULL, expires_at REAL NOT NULL,
      turn_lease_id TEXT, used_at REAL)`);
    old.prepare(
      `INSERT INTO approvals (approval_id, session, turn, held_lease_id, envelope, category, labels, approver, recorded_at, expires_at)
       VALUES ('before', 's1', 1, 'held-0', 'ExecuteLocal', 'Testing', '[]', 'carol', 1, 2)`,
    ).run();
    old.close();
    const sink = new SqliteSink({ dbPath });
    const now = Date.now() / 1000;
    const recorded = sink.recordApproval({
      approval_id: "after", session: "s1", turn: 2, held_lease_id: "held-1", envelope: "ExecuteLocal", category: "Review",
      labels: ["Review"], approver: "alice", approver_uid: 4242, approver_source: "kernel", approver_role: "requester",
      decided_at: now, recorded_at: now, expires_at: now + 60,
    });
    assert.equal(recorded.ok, true);
    sink.close();
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT approval_id, approver_role FROM approvals ORDER BY approval_id").all();
    const event = JSON.parse(db.prepare("SELECT data FROM events WHERE event = 'axis.approval.recorded'").get().data);
    db.close();
    assert.deepEqual(rows.map((r) => ({ ...r })), [
      { approval_id: "after", approver_role: "requester" },
      { approval_id: "before", approver_role: null },
    ]);
    assert.equal(event.approver_role, "requester");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
