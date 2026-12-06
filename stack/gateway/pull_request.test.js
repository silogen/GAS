// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// open_pull_request (gateway/pull_request.js) and its approval
// (approver/server.js kind pull_request): each pull request is held, shown
// whole, approved by its digest, recorded with the broker, and only then
// handed to the credential proxy; the developer approves their own only
// where a push of theirs would be.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";

import { createPullRequestTool } from "./pull_request.js";
import { selfApprovable, startApprover } from "../approver/server.js";
import { readLines, requestOnce, send } from "../approver/protocol.js";
import { pullRequestDigest } from "../shared/pull_request.js";

const ITEM = { audience: "github", scopes: ["repo.push", "repo.pull_request"], repo: "octocat/hello", remote: "origin", ref: "main", refs: "agent/*", repository_id: 1 };
const CATALOG = { rows: [{ label: "Publish", egress: [ITEM] }] };
const GRANT = { lease_id: "L1", item: ITEM, envelope: "WriteCapable", egress: [ITEM], label: "Publish", approver_rule: "self" };
const SHA = "0123456789abcdef0123456789abcdef01234567";
const ASK = { head: "agent/fix-42", head_sha: SHA, title: "fix(x): one thing", body: "Fixes it." };
const PR = { repo: "octocat/hello", base: "main", ...ASK };

function tool({ grant = GRANT, decision = "approved", opened = { ok: true, number: 7, html_url: "https://github.com/octocat/hello/pull/7" }, grantAfter, pushed = null } = {}) {
  const asked = [];
  const opens = [];
  const rows = [];
  const approvals = [];
  const lookups = [];
  let calls = 0;
  const t = createPullRequestTool({
    catalog: CATALOG,
    approver: {
      request: async (a) => {
        asked.push(a);
        return { decision, approver: "alice", approver_role: "requester", decided_at: Date.now() / 1000 };
      },
    },
    grantOf: () => (calls++ === 0 || grantAfter === undefined ? grant : grantAfter),
    approvalContext: () => ({ session: "s1", turn: 3, requester: { uid: 4242, user: "alice", source: "kernel" }, taint: null }),
    emit: (record, phase = "result") => rows.push({ phase, ...record }),
    onApproval: (phase, a) => approvals.push({ ...a, phase }),
    lastPush: (where) => {
      lookups.push(where);
      return pushed;
    },
    open: async (ask) => {
      opens.push(ask);
      return opened;
    },
  });
  return { t, asked, opens, rows, approvals, lookups };
}

test("open_pull_request is offered only where a catalog row grants it", () => {
  assert.equal(tool().t.offered, true);
  assert.equal(createPullRequestTool({ catalog: { rows: [{ label: "Publish", egress: [{ ...ITEM, scopes: ["repo.push"] }] }] } }).offered, false);
  assert.equal(createPullRequestTool({}).offered, false);
});

test("an approved pull request is opened exactly as approved; the ledger and the approval events keep no title or body", async () => {
  const { t, asked, opens, rows, approvals } = tool();
  const out = await t.call(ASK, { toolUseId: "tu1" });
  assert.equal(out.isError, undefined);
  assert.match(out.content[0].text, /Opened pull request #7 on octocat\/hello, agent\/fix-42 into main: https:\/\/github.com\/octocat\/hello\/pull\/7/);
  const digest = pullRequestDigest(PR);
  assert.equal(asked.length, 1);
  const [a] = asked;
  assert.deepEqual(a.pull_request, { ...PR, digest });
  assert.deepEqual(
    [a.kind, a.held_lease_id, a.envelope, a.category, a.approver_rule, a.held_by, a.egress],
    ["pull_request", "L1", "WriteCapable", "Publish", "self", ["row"], [ITEM]],
  );
  assert.deepEqual(opens, [{ approval_id: a.approval_id, ...PR }]);
  assert.deepEqual(approvals.map((e) => [e.phase, e.kind]), [["pending", "pull_request"], ["decided", "pull_request"]]);
  assert.deepEqual(approvals[0].pull_request, { repo: PR.repo, base: PR.base, head: PR.head, head_sha: SHA, digest });
  assert.deepEqual(rows.map((r) => [r.phase, r.decision]), [["intent", "approved"], ["result", "opened"]]);
  assert.deepEqual([rows[1].number, rows[1].url, rows[1].digest, rows[1].tool_use_id, rows[1].approval.approver_role], [7, "https://github.com/octocat/hello/pull/7", digest, "tu1", "requester"]);
  const kept = JSON.stringify([rows, approvals]);
  assert.ok(!kept.includes(ASK.title) && !kept.includes(ASK.body), "digests and sizes only");
});

test("without head_sha, the commit is the one GAS last pushed to that branch in this session, and the approver sees it", async () => {
  const pushedSha = "a46196c0a46196c0a46196c0a46196c0a46196c0";
  const { t, asked, opens, lookups, rows } = tool({ pushed: pushedSha });
  const { head_sha: _omitted, ...withoutSha } = ASK;
  const out = await t.call(withoutSha);
  assert.equal(out.isError, undefined, out.content[0].text);
  assert.deepEqual(lookups, [{ repo: "octocat/hello", ref: "agent/fix-42" }]);
  assert.equal(asked[0].pull_request.head_sha, pushedSha);
  assert.equal(asked[0].pull_request.digest, pullRequestDigest({ ...PR, head_sha: pushedSha }));
  assert.equal(opens[0].head_sha, pushedSha);
  assert.deepEqual([rows.at(-1).head_sha, rows.at(-1).head_sha_from], [pushedSha, "last_push"]);

  const named = tool({ pushed: pushedSha });
  await named.t.call(ASK);
  assert.deepEqual(named.lookups, [], "a head_sha the call names is not looked up");
  assert.equal(named.asked[0].pull_request.head_sha, SHA);
});

test("refused before anyone is asked: no grant, not WriteCapable, outside the row's branches, a bad title", async () => {
  for (const [opts, ask, why] of [
    [{ grant: null }, ASK, /holds no catalog row that may open pull requests/],
    [{ grant: { ...GRANT, envelope: "ExecuteLocal" } }, ASK, /needs a WriteCapable lease/],
    [{ grant: { ...GRANT, item: { ...ITEM, scopes: ["repo.push"] } } }, ASK, /does not grant pull requests/],
    [{ grant: { ...GRANT, item: { ...ITEM, repository_id: undefined } } }, ASK, /does not name its repository yet/],
    [{}, { ...ASK, head: "main" }, /only from a branch under the row's refs/],
    [{}, { ...ASK, head: "feature/x" }, /only from a branch under the row's refs/],
    [{}, { ...ASK, base: "release" }, /only into the branch the row names/],
    [{}, { ...ASK, head_sha: undefined }, /has not pushed that branch in this session/],
    [{}, { ...ASK, head_sha: SHA.slice(0, 7) }, /head_sha, when given, must be the full commit id GAS pushed/],
    [{ pushed: SHA }, { ...ASK, head: "feature/x", head_sha: undefined }, /only from a branch under the row's refs/],
    [{}, { ...ASK, title: "a\nb" }, /title must be one line/],
  ]) {
    const { t, asked, opens, rows } = tool(opts);
    const out = await t.call(ask);
    assert.equal(out.isError, true);
    assert.match(out.content[0].text, why);
    assert.deepEqual([asked.length, opens.length], [0, 0]);
    assert.equal(rows.at(-1).decision, "refused");
  }
});

test("denied, or the lease changed while it waited: nothing is opened; a proxy failure is recorded", async () => {
  const denied = tool({ decision: "denied" });
  assert.match((await denied.t.call(ASK)).content[0].text, /did not approve/);
  assert.equal(denied.opens.length, 0);

  const moved = tool({ grantAfter: { ...GRANT, lease_id: "L2" } });
  assert.match((await moved.t.call(ASK)).content[0].text, /ended or changed while it waited/);
  assert.equal(moved.opens.length, 0);

  const failed = tool({ opened: { ok: false, reason: "github_refused", status: 422, detail: "422 A pull request already exists" } });
  const out = await failed.t.call(ASK);
  assert.equal(out.isError, true);
  assert.match(out.content[0].text, /github_refused, GitHub answered 422/);
  assert.deepEqual([failed.rows.at(-1).decision, failed.rows.at(-1).status], ["failed", 422]);

  const movedOn = tool({ opened: { ok: false, reason: "head_moved", detail: "agent/fix-42 is at fedcba987654" } });
  assert.match((await movedOn.t.call(ASK)).content[0].text, /not at the approved commit .*\(agent\/fix-42 is at fedcba987654\)/);
  const raced = tool({ opened: { ok: false, reason: "head_moved_after_open", detail: "#8 closed" } });
  assert.match((await raced.t.call(ASK)).content[0].text, /moved while GitHub opened it, so GAS closed it again \(#8 closed\)/);
  const unpermitted = tool({ opened: { ok: false, reason: "github_app_permission", detail: "the GitHub App installation must grant pull_requests: write, contents: read" } });
  assert.match((await unpermitted.t.call(ASK)).content[0].text, /missing a permission \(the GitHub App installation must grant pull_requests: write/);
});

test("selfApprovable: the developer's own pull request on a self row that names its repository, within WriteCapable, untainted", () => {
  const pr = { kind: "pull_request", envelope: "WriteCapable", approver_rule: "self", held_by: ["row"], egress: [ITEM], taint: null };
  assert.equal(selfApprovable(pr, "WriteCapable"), null);
  for (const [approval, limit, why] of [
    [pr, "ExecuteLocal", "beyond_limit"],
    [pr, "off", "self_approve_off"],
    [{ ...pr, approver_rule: "approvers" }, "WriteCapable", "not_a_plan"],
    [{ ...pr, approver_rule: null }, "WriteCapable", "not_a_plan"],
    [{ ...pr, egress: [{ audience: "github", scopes: ["repo.push", "repo.pull_request"], refs: "agent/*" }] }, "WriteCapable", "floor_publish"],
    [{ ...pr, held_by: ["confirm", "row"] }, "WriteCapable", "floor_hold"],
    [{ ...pr, taint: { cleared: false } }, "WriteCapable", "tainted"],
  ]) {
    assert.equal(selfApprovable(approval, limit), why, JSON.stringify({ approval, limit }));
  }
});

const ipc = (dir, name) => (process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`));

async function waitFor(pred, ms = 3000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

test("the approver: shown whole, approved by its digest, recorded with the broker with what it approved", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pr-approver-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin"), requester: ipc(dir, "req") };
  const logPath = join(dir, "decisions.jsonl");
  const peer = { uid: 4242 };
  const recorded = [];
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    requesterSocket: sockets.requester,
    selfApprove: "WriteCapable",
    gatewayUid: 900,
    logPath,
    readPeer: () => ({ uid: peer.uid }),
    lookupAccount: (uid) => ({ name: { 4242: "alice", 4343: "carol" }[uid] ?? null }),
    recordApproval: async (r) => {
      recorded.push(r);
      return { ok: true };
    },
  });
  const gateway = net.createConnection(sockets.gateway);
  await new Promise((r) => gateway.once("connect", r));
  const decisions = new Map();
  const errors = new Map();
  readLines(gateway, (m) => (m.type === "decision" ? decisions.set(m.approval_id, m) : m.type === "error" && errors.set(m.approval_id, m.error)));
  const digest = pullRequestDigest(PR);
  const submit = (approval_id, extra = {}) =>
    send(gateway, {
      op: "request",
      approval: {
        approval_id,
        kind: "pull_request",
        session: "s1",
        turn: 3,
        requester: { uid: 4242, user: "alice", source: "kernel" },
        held_lease_id: "L1",
        envelope: "WriteCapable",
        category: "Publish",
        labels: [],
        egress: [ITEM],
        approver_rule: "self",
        held_by: ["row"],
        pull_request: { ...PR, digest },
        ...extra,
      },
    });
  const dev = (msg) => {
    peer.uid = 4242;
    return requestOnce(sockets.requester, msg);
  };
  try {
    submit("bad", { pull_request: { ...PR, digest: pullRequestDigest({ ...PR, body: "other" }) } });
    await waitFor(() => errors.has("bad"));
    assert.match(errors.get("bad"), /needs its repo, base, head, head commit, title, body and their digest/);
    submit("nosha", { pull_request: { ...PR, head_sha: undefined, digest: pullRequestDigest({ ...PR, head_sha: undefined }) } });
    await waitFor(() => errors.has("nosha"));

    submit("pr1");
    await waitFor(() => approver.pending.has("pr1"));
    const [listed] = (await dev({ op: "list" })).pending;
    assert.deepEqual([listed.kind, listed.self_approvable, listed.pull_request.digest, listed.pull_request.title], ["pull_request", true, undefined, PR.title]);
    assert.match((await dev({ op: "approve", approval_id: "pr1" })).error, /digest of all it says/);
    const { approval } = await dev({ op: "show", approval_id: "pr1" });
    assert.deepEqual(approval.pull_request, { ...PR, digest });
    assert.deepEqual(await dev({ op: "approve", approval_id: "pr1", plan_digest: digest }), { type: "ok", approver: "alice" });
    await waitFor(() => decisions.has("pr1"));
    assert.deepEqual([decisions.get("pr1").decision, decisions.get("pr1").approver_role], ["approved", "requester"]);
    assert.equal(recorded.length, 1);
    assert.deepEqual(
      [recorded[0].kind, recorded[0].envelope, recorded[0].category, recorded[0].held_lease_id, recorded[0].approver_role, recorded[0].pull_request],
      ["pull_request", "WriteCapable", "Publish", "L1", "requester", { repo: PR.repo, base: PR.base, head: PR.head, head_sha: SHA, digest }],
    );
    const log = readFileSync(logPath, "utf8");
    assert.ok(!log.includes(PR.title) && !log.includes(PR.body), "the log keeps the digest, not the text");

    submit("pr2", { egress: [{ audience: "github", scopes: ["repo.push", "repo.pull_request"], refs: "agent/*" }] });
    await waitFor(() => approver.pending.has("pr2"));
    const unpinned = (await dev({ op: "list" })).pending.find((p) => p.approval_id === "pr2");
    assert.equal(unpinned.self_approvable, "floor_publish");
    assert.match((await dev({ op: "approve", approval_id: "pr2", plan_digest: digest })).error, /floor_publish/);
    peer.uid = 4343;
    assert.deepEqual(await requestOnce(sockets.admin, { op: "approve", approval_id: "pr2", plan_digest: digest }), { type: "ok", approver: "carol" });
    assert.equal(recorded.at(-1).approver_role, "approver");
  } finally {
    gateway.destroy();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
});
