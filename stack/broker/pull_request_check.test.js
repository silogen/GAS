// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A pull request approval as the broker holds it (approvals.js) and the
// credential proxy's question before it opens one (checks.js
// checkPullRequest): exactly what was approved, once, under a live lease
// whose row grants it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { approvalRecordFromWire, checkTurnApproval, requesterRefusal } from "./approvals.js";
import { checkPullRequest, checkTicket } from "./checks.js";
import { assertCatalog } from "../shared/catalog.js";
import { LEASE_STATE } from "../shared/lease_authority.js";
import { pullRequestDigest } from "../shared/pull_request.js";
import { SqliteSink } from "../shared/sqlite_sink.js";

const NAMED = { audience: "github", scopes: ["repo.push", "repo.pull_request"], repo: "octocat/hello", remote: "origin", ref: "main", refs: "agent/*", repository_id: 1 };
const row = (role_id, label, extra = {}) => ({
  role_id,
  label,
  description: label,
  envelope: "WriteCapable",
  authority_boundary: true,
  project: "local",
  approval: "require_approval",
  egress: [NAMED],
  ...extra,
});
const catalog = assertCatalog({
  schema_version: 2,
  rows: [
    row(0, "Ship", { approver: "self" }),
    row(1, "Hand-off"),
    row(2, "Unpinned", { approver: "self", egress: [{ audience: "github", scopes: ["repo.push", "repo.pull_request"], refs: "agent/*" }] }),
    row(3, "Development", { envelope: "ExecuteLocal", approval: "allow", approver: "self", egress: [] }),
  ],
});
const SHA = "0123456789abcdef0123456789abcdef01234567";
const PR = { repo: "octocat/hello", base: "main", head: "agent/fix-42", head_sha: SHA, title: "fix: it", body: "body" };
const DIGEST = pullRequestDigest(PR);
const WIRE_PR = { repo: PR.repo, base: PR.base, head: PR.head, head_sha: SHA, digest: DIGEST };

test("the developer's own pull request approval stands only on a self row that names its repository", () => {
  const ask = (category) => requesterRefusal(catalog, { kind: "pull_request", category });
  assert.equal(ask("Ship"), null);
  assert.equal(ask("Hand-off"), "requester_publish", "the row does not say self");
  assert.equal(ask("Unpinned"), "requester_publish", "the row names no repository");
  assert.equal(ask("Development"), "requester_publish", "the row does not push");
  assert.equal(ask(null), "requester_publish");
});

test("approval.record of a pull request keeps repo, base, head, head commit and digest, and refuses one without them", () => {
  const sink = { leases: () => new Map([["held-1", { lease_id: "held-1" }]]) };
  const base = { approval_id: "pr1", kind: "pull_request", session: "s1", turn: 1, held_lease_id: "held-1", envelope: "WriteCapable", category: "Ship", approver: "alice" };
  const record = (msg) => approvalRecordFromWire(sink, { ...base, ...msg }, { catalog });
  assert.deepEqual(record({ pull_request: { ...WIRE_PR, title: "never kept" } }).row.pull_request, WIRE_PR);
  for (const pr of [undefined, { ...WIRE_PR, digest: "sha256:abc" }, { ...WIRE_PR, head: "" }, { ...WIRE_PR, base: "main branch" }, { ...WIRE_PR, head_sha: undefined }, { ...WIRE_PR, head_sha: "HEAD" }]) {
    assert.deepEqual(record({ pull_request: pr }), { ok: false, reason: "invalid_pull_request" }, JSON.stringify(pr));
  }
  assert.deepEqual(record({ pull_request: WIRE_PR, category: null }), { ok: false, reason: "invalid_pull_request" });
  assert.equal(record({ pull_request: WIRE_PR, approver_role: "requester" }).ok, true);
  assert.deepEqual(record({ pull_request: WIRE_PR, approver_role: "requester", category: "Hand-off" }), { ok: false, reason: "requester_publish" });
  assert.equal(record({ pull_request: WIRE_PR, approver_role: "approver", category: "Hand-off" }).ok, true, "an approver may approve it there");
  assert.equal(record({ kind: "turn", pull_request: WIRE_PR }).row.pull_request, undefined, "a turn approval carries none");
});

async function withLedger(fn) {
  const dir = await mkdtemp(join(tmpdir(), "pr-approval-"));
  const dbPath = join(dir, "audit.db");
  const real = new SqliteSink({ dbPath });
  const leases = new Map([
    ["root", { lease_id: "root", parent_lease_id: null, state: LEASE_STATE.ACTIVE }],
    ["held-1", { lease_id: "held-1", parent_lease_id: "root", state: LEASE_STATE.ACTIVE, envelope: "WriteCapable", egress: [NAMED] }],
  ]);
  const sink = {
    leases: () => leases,
    approval: (id) => real.approval(id),
    spendApprovalOnPullRequest: (id, at) => real.spendApprovalOnPullRequest(id, at),
  };
  const now = Date.now() / 1000;
  const put = (approval_id, extra = {}) =>
    real.recordApproval({
      approval_id,
      session: "s1",
      turn: 1,
      held_lease_id: "held-1",
      envelope: "WriteCapable",
      category: "Ship",
      labels: [],
      approver: "alice",
      approver_uid: 4242,
      approver_source: "kernel",
      approver_role: "requester",
      decided_at: now,
      recorded_at: now,
      expires_at: now + 300,
      pull_request: WIRE_PR,
      ...extra,
    });
  try {
    await fn({ real, sink, leases, put, now, dbPath });
  } finally {
    real.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("the ledger keeps a pull request approval, spends it once, and never mints a turn on it", async () => {
  await withLedger(async ({ real, put, now, dbPath }) => {
    assert.equal(put("pr1").ok, true);
    assert.deepEqual(real.approval("pr1").pull_request, WIRE_PR);
    assert.equal(put("turn1", { pull_request: undefined }).ok, true);
    assert.equal(real.approval("turn1").pull_request, null);
    assert.equal(real.spendApprovalOnPullRequest("turn1", now), false, "a turn approval is not a pull request's");
    assert.equal(checkTurnApproval(real, "pr1", { session: "s1", parent: null, envelope: "WriteCapable", category: "Ship" }).reason, "approval_other_kind");
    assert.equal(real.spendApprovalOnPullRequest("pr1", now), true);
    assert.equal(real.spendApprovalOnPullRequest("pr1", now), false);
    const db = new Database(dbPath, { readonly: true });
    const events = db.prepare("SELECT data FROM events WHERE event IN ('axis.approval.recorded', 'axis.approval.used') ORDER BY rowid").all().map((r) => JSON.parse(r.data));
    db.close();
    assert.deepEqual(events[0].pull_request, WIRE_PR);
    assert.deepEqual(
      events.filter((e) => e.event === "axis.approval.used").map((e) => [e.approval_id, e.use, e.lease_id]),
      [["pr1", "pull_request", "held-1"]],
    );
  });
});

test("checkPullRequest: exactly what was approved, unexpired, once, under a live lease that grants it", async () => {
  await withLedger(async ({ sink, leases, put, now }) => {
    const ask = { approval_id: "pr1", ...WIRE_PR };
    put("pr1");
    assert.equal(checkPullRequest(sink, { ...ask, digest: pullRequestDigest({ ...PR, body: "other" }) }).reason, "not_what_was_approved");
    assert.equal(checkPullRequest(sink, { ...ask, head: "agent/other" }).reason, "not_what_was_approved");
    assert.equal(checkPullRequest(sink, { ...ask, head_sha: "fedcba9876543210fedcba9876543210fedcba98" }).reason, "not_what_was_approved", "another commit on the same branch");
    assert.equal(checkPullRequest(sink, { ...ask, head_sha: undefined }).reason, "not_what_was_approved");
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: "nope" }).reason, "unknown_pull_request_approval");
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: undefined }).reason, "invalid_scope");
    const ok = checkTicket(sink, { purpose: "pull_request", ...ask });
    assert.deepEqual(ok, {
      ok: true,
      reason: null,
      scope: { purpose: "pull_request", approval_id: "pr1", repo: "octocat/hello", repository_id: 1, base: "main", head: "agent/fix-42", head_sha: SHA, digest: DIGEST },
    });
    assert.equal(checkPullRequest(sink, ask).reason, "approval_used", "spent by the first yes");

    put("pr2");
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: "pr2" }, { now: now + 301 }).reason, "approval_expired");

    put("pr3");
    leases.set("root", { ...leases.get("root"), state: LEASE_STATE.REVOKED });
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: "pr3" }).reason, "parent_not_active");
    leases.set("root", { ...leases.get("root"), state: LEASE_STATE.ACTIVE });

    const held = leases.get("held-1");
    leases.set("held-1", { ...held, egress: [{ ...NAMED, scopes: ["repo.push"] }] });
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: "pr3" }).reason, "no_pull_request_scope");
    leases.set("held-1", { ...held, egress: [{ ...NAMED, ref: "release" }] });
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: "pr3" }).reason, "outside_the_grant");
    leases.set("held-1", held);
    assert.equal(checkPullRequest(sink, { ...ask, approval_id: "pr3" }).ok, true, "refusals spend nothing");

    const outside = { repo: PR.repo, base: "main", head: "feature/x", head_sha: SHA, digest: pullRequestDigest({ ...PR, head: "feature/x" }) };
    put("pr4", { pull_request: outside });
    assert.equal(checkPullRequest(sink, { approval_id: "pr4", ...outside }).reason, "outside_the_grant");
  });
});
