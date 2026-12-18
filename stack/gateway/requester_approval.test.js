// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The approver's requester socket (approver/server.js): the developer whose
// session asked answers its questions and decides its plans, and approves a
// plan only within the admin's limit (APPROVER_SELF_APPROVE), no wider than
// the request, on a turn neither held nor tainted. Everything else stays an
// approver's, on the admin socket.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { selfApprovable, startApprover } from "../approver/server.js";
import { readLines, requestOnce, send } from "../approver/protocol.js";
import { defaultCatalogPath } from "../shared/catalog.js";

const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);
const digest = (t) => `sha256:${createHash("sha256").update(t, "utf8").digest("hex")}`;
const DEV = 4242;
const OTHER = 4343;
const GATEWAY = 900;
const GAS_ASK = fileURLToPath(new URL("../approver/gas-ask.mjs", import.meta.url));
const GAS_APPROVE = fileURLToPath(new URL("../approver/gas-approve.mjs", import.meta.url));
const run = (script, args, env) => promisify(execFile)(process.execPath, [script, ...args], { env: { ...process.env, ...env } });

async function waitFor(pred, ms = 3000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

test("selfApprovable: within the admin's limit, the request, and a clean, unheld turn", () => {
  const plan = { kind: "plan", needs: "ExecuteLocal", classified: "ExecuteLocal", held: false, taint: null };
  assert.equal(selfApprovable(plan, "ExecuteLocal"), null);
  assert.equal(selfApprovable(plan, "WriteCapable"), null);
  assert.equal(selfApprovable({ ...plan, needs: "WriteCapable", classified: "WriteCapable" }, "WriteCapable"), null);
  assert.equal(selfApprovable({ ...plan, taint: { cleared: true } }, "ExecuteLocal"), null, "a taint an approver cleared");
  const refused = [
    [{ ...plan, kind: "question" }, "ExecuteLocal", "not_a_plan"],
    [{ ...plan, kind: "turn" }, "WriteCapable", "not_a_plan"],
    [plan, "off", "self_approve_off"],
    [plan, "Root", "self_approve_off"],
    [{ ...plan, needs: "WriteCapable", classified: "WriteCapable" }, "ExecuteLocal", "beyond_limit"],
    [{ ...plan, needs: "Root" }, "WriteCapable", "beyond_limit"],
    [{ ...plan, needs: "WriteCapable" }, "WriteCapable", "beyond_request"],
    [{ ...plan, classified: "ReadOnly" }, "ExecuteLocal", "beyond_request"],
    [{ ...plan, classified: null }, "ExecuteLocal", "beyond_request"],
    [{ ...plan, held: true }, "ExecuteLocal", "held"],
    [{ ...plan, held: null }, "ExecuteLocal", "held"],
    [{ ...plan, taint: { cleared: false } }, "ExecuteLocal", "tainted"],
  ];
  for (const [approval, limit, why] of refused) assert.equal(selfApprovable(approval, limit), why, JSON.stringify({ approval, limit }));
});

test("selfApprovable: a row's approver narrows the admin's limit; a held turn is the developer's only on a row that says self, and never past the floor", () => {
  const plan = { kind: "plan", needs: "ExecuteLocal", classified: "ExecuteLocal", held: false, taint: null };
  const turn = { kind: "turn", envelope: "ExecuteLocal", approver_rule: "self", held_by: ["row"], egress: [], taint: null };
  const self = { ...plan, approver_rule: "self" };
  const named = { audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 };
  const push = { ...turn, envelope: "WriteCapable", held_by: ["envelope", "row"], egress: [named] };
  for (const [approval, limit] of [
    [push, "WriteCapable"],
    [{ ...push, egress: [named, { audience: "web" }] }, "WriteCapable"],
    [{ ...push, taint: { cleared: true } }, "WriteCapable"],
    [{ ...self, needs: "WriteCapable", classified: "WriteCapable", held: true, held_by: ["envelope", "row"], egress: [named] }, "WriteCapable"],
    [self, "ExecuteLocal"],
    [{ ...self, held: true, held_by: ["row"] }, "ExecuteLocal"],
    [turn, "ExecuteLocal"],
    [{ ...turn, envelope: "WriteCapable", held_by: ["envelope", "row"] }, "WriteCapable"],
    [{ ...turn, held_by: ["envelope"] }, "ExecuteLocal"],
    [{ ...turn, taint: { cleared: true } }, "ExecuteLocal"],
    [{ ...turn, egress: [{ audience: "web" }] }, "ExecuteLocal"],
    // A held release is approved on its exact change, by its digest: the developer's, tainted or not,
    // whatever the limit, unless a row that committed into it says approvers.
    [{ kind: "release", taint: { cleared: false } }, "off"],
    [{ kind: "release", approver_rule: "self" }, "ReadOnly"],
    [{ kind: "release", approver_rule: null }, "WriteCapable"],
  ]) {
    assert.equal(selfApprovable(approval, limit), null, JSON.stringify(approval));
  }
  const refused = [
    [{ kind: "release", approver_rule: "approvers" }, "WriteCapable", "row_approvers"],
    [{ kind: "release", approver_rule: "approvers", taint: null }, "off", "row_approvers"],
    [{ ...plan, approver_rule: "approvers" }, "WriteCapable", "row_approvers"],
    [{ ...turn, approver_rule: "approvers" }, "WriteCapable", "not_a_plan"],
    [{ ...turn, approver_rule: null }, "WriteCapable", "not_a_plan"],
    [turn, "off", "self_approve_off"],
    [{ ...turn, envelope: "WriteCapable", held_by: ["envelope", "row"] }, "ExecuteLocal", "beyond_limit"],
    [{ ...turn, envelope: "Root" }, "WriteCapable", "beyond_limit"],
    [{ ...turn, held_by: ["confirm"] }, "WriteCapable", "floor_hold"],
    [{ ...turn, held_by: ["confirm", "row"] }, "WriteCapable", "floor_hold"],
    [{ ...turn, held_by: ["other"] }, "WriteCapable", "floor_hold"],
    [{ ...turn, held_by: [] }, "WriteCapable", "floor_hold"],
    [{ ...turn, held_by: undefined }, "WriteCapable", "floor_hold"],
    [{ ...turn, egress: [{ audience: "github", scopes: ["repo.push"] }] }, "WriteCapable", "floor_publish"],
    [{ ...turn, taint: { cleared: false } }, "WriteCapable", "tainted"],
    [{ ...self, held: true, held_by: ["confirm"] }, "ExecuteLocal", "floor_hold"],
    [{ ...self, held: true, held_by: ["row"], egress: [{ audience: "mail" }] }, "ExecuteLocal", "floor_publish"],
    [{ ...self, held: null, held_by: ["row"], egress: ["github"] }, "ExecuteLocal", "floor_publish"],
    [{ ...plan, held: true, held_by: ["row"] }, "ExecuteLocal", "held"],
    [{ ...self, taint: { cleared: false } }, "ExecuteLocal", "tainted"],
    [{ ...self, needs: "WriteCapable" }, "WriteCapable", "beyond_request"],
    // A push to a repository the row names: still within the limit, on a row that says self, and past the rest of the floor.
    [push, "ExecuteLocal", "beyond_limit"],
    [push, "off", "self_approve_off"],
    [{ ...push, approver_rule: "approvers" }, "WriteCapable", "not_a_plan"],
    [{ ...push, approver_rule: null }, "WriteCapable", "not_a_plan"],
    [{ ...push, held_by: ["confirm", "envelope", "row"] }, "WriteCapable", "floor_hold"],
    [{ ...push, taint: { cleared: false } }, "WriteCapable", "tainted"],
    [{ ...push, egress: [named, { audience: "mail" }] }, "WriteCapable", "floor_publish"],
    [{ ...push, egress: [{ ...named, repository_id: null }] }, "WriteCapable", "floor_publish"],
    [{ ...push, egress: [{ ...named, repo: "" }] }, "WriteCapable", "floor_publish"],
    [{ ...push, egress_clipped: true }, "WriteCapable", "floor_publish"],
  ];
  for (const [approval, limit, why] of refused) assert.equal(selfApprovable(approval, limit), why, JSON.stringify({ approval, limit }));
});

test("selfApprovable: a release on a row that says approvers is an approver's under production, and the developer's under dev", () => {
  const release = { kind: "release", approver_rule: "approvers", taint: { cleared: false } };
  assert.equal(selfApprovable(release, "off"), "row_approvers", "production when no profile is given");
  assert.equal(selfApprovable(release, "off", "production"), "row_approvers");
  assert.equal(selfApprovable(release, "off", "dev"), null);
  assert.equal(selfApprovable({ ...release, approver_rule: null }, "off", "production"), null);
  // The profile is about releases only: a plan on such a row stays an approver's under dev too.
  const plan = { kind: "plan", needs: "ExecuteLocal", classified: "ExecuteLocal", held: false, taint: null, approver_rule: "approvers" };
  assert.equal(selfApprovable(plan, "WriteCapable", "dev"), "row_approvers");
});

test("selfApprovable under catalog: a row that says self decides, up to its own envelope, and every floor still holds", () => {
  const named = { audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 };
  const turn = {
    kind: "turn",
    envelope: "WriteCapable",
    row_envelope: "WriteCapable",
    approver_rule: "self",
    held_by: ["envelope", "row"],
    egress: [],
    taint: null,
  };
  const plan = { kind: "plan", needs: "ExecuteLocal", classified: "ExecuteLocal", held: false, taint: null, approver_rule: "self", row_envelope: "ExecuteLocal" };
  const pr = { ...turn, kind: "pull_request", held_by: ["row"], egress: [named] };
  for (const approval of [
    turn,
    { ...turn, envelope: "ExecuteLocal", held_by: ["row"] },
    { ...turn, taint: { cleared: true } },
    { ...turn, egress: [named] },
    pr,
    plan,
    { ...plan, held: true, held_by: ["row"] },
  ]) {
    assert.equal(selfApprovable(approval, "catalog"), null, JSON.stringify(approval));
    assert.equal(selfApprovable(approval, "catalog", "dev"), null, JSON.stringify(approval));
  }
  const refused = [
    [{ ...turn, approver_rule: null }, "not_self_row"],
    [{ ...turn, approver_rule: "approvers" }, "not_self_row"],
    [{ ...plan, approver_rule: null }, "not_self_row"],
    [{ ...plan, approver_rule: "approvers" }, "not_self_row"],
    [{ ...pr, approver_rule: null }, "not_self_row"],
    [{ ...turn, row_envelope: "ExecuteLocal" }, "beyond_row"],
    [{ ...turn, row_envelope: null }, "beyond_row"],
    [{ ...turn, row_envelope: "Root" }, "beyond_row"],
    [{ ...turn, envelope: "Root" }, "beyond_row"],
    [{ ...plan, needs: "WriteCapable", classified: "WriteCapable" }, "beyond_row"],
    [{ ...plan, needs: "WriteCapable", row_envelope: "WriteCapable" }, "beyond_request"],
    [{ ...turn, taint: { cleared: false } }, "tainted"],
    [{ ...turn, held_by: ["confirm", "envelope", "row"] }, "floor_hold"],
    [{ ...turn, held_by: ["other"] }, "floor_hold"],
    [{ ...plan, held: true, held_by: ["confirm"] }, "floor_hold"],
    [{ ...turn, egress: [{ audience: "github", scopes: ["repo.push"] }] }, "floor_publish"],
    [{ ...turn, egress: [{ ...named, repo: "" }] }, "floor_publish"],
    [{ ...turn, egress: [named, { audience: "mail" }] }, "floor_publish"],
    [{ ...pr, egress_clipped: true }, "floor_publish"],
    [{ kind: "packages" }, "not_a_plan"],
    [{ kind: "command", approver_rule: "self" }, "not_a_plan"],
    [{ kind: "question" }, "not_a_plan"],
  ];
  for (const [approval, why] of refused) assert.equal(selfApprovable(approval, "catalog"), why, JSON.stringify(approval));
  // The other limits are as they were: catalog's row_envelope does not widen them.
  assert.equal(selfApprovable(turn, "ExecuteLocal"), "beyond_limit");
  assert.equal(selfApprovable({ ...turn, approver_rule: null }, "WriteCapable"), "not_a_plan");
  assert.equal(selfApprovable(turn, "off"), "self_approve_off");
});

test("under catalog the gateway hears whether its requester may approve, and a watch is told of a held turn that is an approver's, with nothing to act on", async () => {
  await withRequester(
    async ({ submit, as, sockets, peer, gateway }) => {
      const queued = new Map();
      readLines(gateway, (m) => m.type === "queued" && queued.set(m.approval_id, m));
      peer.uid = DEV;
      const watch = net.createConnection(sockets.requester);
      const heard = [];
      readLines(watch, (m) => heard.push(m));
      await new Promise((r) => watch.once("connect", r));
      send(watch, { op: "watch" });
      await waitFor(() => heard.some((m) => m.type === "list_end"));
      const turn = { kind: "turn", envelope: "WriteCapable", category: "Remediation", labels: ["Remediation"], held_by: ["envelope", "row"], row_envelope: "WriteCapable" };
      await submit({ approval_id: "t-self", ...turn, approver_rule: "self", asked: "create a folder called demo-spans" });
      await submit({ approval_id: "t-none", ...turn, approver_rule: null });
      await waitFor(() => queued.size === 2);
      assert.equal(queued.get("t-self").self_approvable, true);
      assert.equal(queued.get("t-none").self_approvable, "not_self_row");
      await waitFor(() => heard.some((m) => m.type === "held_for_approver"));
      const mine = heard.find((m) => m.type === "pending").approval;
      assert.deepEqual([mine.approval_id, mine.self_approvable, mine.asked], ["t-self", true, "create a folder called demo-spans"]);
      const other = heard.find((m) => m.type === "held_for_approver").approval;
      assert.deepEqual(
        other,
        { approval_id: "t-none", kind: "turn", session: "s1", turn: 1, envelope: "WriteCapable", category: "Remediation", labels: ["Remediation"], requested_at: other.requested_at, self_approvable: "not_self_row" },
        "no rule, no asked text, nothing to act on",
      );
      assert.match((await as(DEV)({ op: "approve", approval_id: "t-none" })).error, /not your session's/);
      assert.deepEqual(await as(DEV)({ op: "approve", approval_id: "t-self" }), { type: "ok", approver: "alice" });
      await waitFor(() => heard.some((m) => m.type === "settled" && m.approval_id === "t-self"));
      // Another developer hears of neither.
      peer.uid = OTHER;
      const theirs = await new Promise((resolve) => {
        const s = net.createConnection(sockets.requester);
        const got = [];
        readLines(s, (m) => {
          got.push(m);
          if (m.type === "list_end") setTimeout(() => (s.destroy(), resolve(got)), 50);
        });
        s.once("connect", () => send(s, { op: "watch" }));
      });
      assert.deepEqual(theirs.map((m) => m.type), ["list_end"]);
      watch.destroy();
    },
    { selfApprove: "catalog" },
  );
});

test("the requester socket needs the kernel to name who asks, and a known limit", async () => {
  const dir = await mkdtemp(join(tmpdir(), "req-"));
  try {
    const base = { gatewaySocket: ipc(dir, "gw"), adminSocket: ipc(dir, "admin") };
    await assert.rejects(startApprover({ ...base, requesterSocket: ipc(dir, "req") }), /needs the kernel/);
    await assert.rejects(startApprover({ ...base, selfApprove: "Root" }), /APPROVER_SELF_APPROVE/);
    await assert.rejects(startApprover({ ...base, profile: "prod" }), /profile is dev or production/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

/** An approver with a requester socket; the test sets the uid each new connection comes from. */
async function withRequester(fn, { selfApprove = "ExecuteLocal", timeoutS = 30 } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "req-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin"), requester: ipc(dir, "req") };
  const logPath = join(dir, "decisions.jsonl");
  const peer = { uid: DEV };
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    requesterSocket: sockets.requester,
    selfApprove,
    gatewayUid: GATEWAY,
    timeoutS,
    logPath,
    readPeer: () => (peer.uid === null ? null : { uid: peer.uid }),
    lookupAccount: (uid) => ({ name: { [DEV]: "alice", [OTHER]: "carol", [GATEWAY]: "gas" }[uid] ?? null }),
  });
  const gateway = net.createConnection(sockets.gateway);
  await new Promise((r) => gateway.once("connect", r));
  const decisions = new Map();
  readLines(gateway, (msg) => msg.type === "decision" && decisions.set(msg.approval_id, msg));
  const submit = async (approval) => {
    send(gateway, { op: "request", approval: { session: "s1", turn: 1, requester: { uid: DEV, user: "alice", source: "kernel" }, ...approval } });
    await waitFor(() => approver.pending.has(approval.approval_id));
  };
  const plan = (id, extra = {}) => {
    const text = `plan ${id}: run the tests`;
    return submit({ approval_id: id, kind: "plan", plan: text, plan_digest: digest(text), needs: "ExecuteLocal", classified: "ExecuteLocal", held: false, ...extra });
  };
  const as = (uid) => (msg) => {
    peer.uid = uid;
    return requestOnce(sockets.requester, msg);
  };
  const log = () => readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  try {
    const admin = (msg) => {
      peer.uid = OTHER;
      return requestOnce(sockets.admin, msg);
    };
    await fn({ approver, submit, plan, as, decisions, sockets, log, admin, peer, gateway });
  } finally {
    gateway.destroy();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("the developer reads their session's held release whole and approves it by its digest, tainted or not, whatever the limit; not on the admin socket", async () => {
  await withRequester(
    async ({ submit, as, decisions, approver, sockets, peer, gateway, log }) => {
      const changes = {
        digest: digest("the changes"),
        counts: { added: 1, modified: 0, deleted: 0 },
        files: [{ path: "a.txt", change: "added", before: null, after: 2, shown: "diff", advice: null }],
        files_total: 1,
        diff: "--- /dev/null\n+++ b/a.txt\n+x\n",
        clipped: false,
        advice: null,
      };
      const taint = { taint_id: "t-web", sources: ["web"] };
      await submit({ approval_id: "r1", kind: "release", release: { staging_id: "s1-a", by: "agent", marked: true }, changes, taint });
      const page = { approval_id: "r1", path: "a.txt", change: "added", before: null, after: 2, shown: "diff", advice: null, pages: 1 };
      send(gateway, { op: "changes_page", ...page, page: 1, text: "+x\n" });
      await waitFor(() => approver.pending.get("r1").pages.size === 1);

      assert.deepEqual((await as(OTHER)({ op: "list" })).pending, [], "not another developer's");
      assert.match((await as(OTHER)({ op: "show", approval_id: "r1" })).error, /not your session's/);
      assert.match((await as(OTHER)({ op: "files", approval_id: "r1" })).error, /not your session's/);
      const dev = as(DEV);
      const [listed] = (await dev({ op: "list" })).pending;
      assert.deepEqual([listed.approval_id, listed.self_approvable, listed.changes.digest], ["r1", true, undefined], "listed, with no digest");
      assert.equal((await dev({ op: "show", approval_id: "r1" })).approval.changes.digest, changes.digest);
      assert.deepEqual((await dev({ op: "files", approval_id: "r1" })).pending.map((f) => [f.path, f.pages, f.received]), [["a.txt", 1, 1]]);
      assert.equal((await dev({ op: "page", approval_id: "r1", path: "a.txt", page: 1 })).text, "+x\n");
      assert.match((await dev({ op: "approve", approval_id: "r1" })).error, /a held release is approved by the digest of its changes, which show gives: gas-ask show r1/);
      assert.match((await dev({ op: "approve", approval_id: "r1", clear_taint: { reason: "x" }, plan_digest: changes.digest })).error, /clearing a taint is an approver's decision/);

      peer.uid = DEV;
      const asApprover = await requestOnce(sockets.admin, { op: "approve", approval_id: "r1", plan_digest: changes.digest });
      assert.match(asApprover.error, /\(self_approval\)/, "the developer's own account is not their approver");
      assert.equal(approver.pending.size, 1);

      assert.deepEqual(await dev({ op: "approve", approval_id: "r1", plan_digest: changes.digest }), { type: "ok", approver: "alice" });
      await waitFor(() => decisions.has("r1"));
      const d = decisions.get("r1");
      assert.deepEqual([d.decision, d.approver, d.approver_uid, d.approver_role], ["approved", "alice", DEV, "requester"]);
      const logged = log().find((e) => e.type === "decision" && e.approval_id === "r1");
      assert.deepEqual([logged.kind, logged.staging_id, logged.approver_role], ["release", "s1-a", "requester"]);
    },
    { selfApprove: "off" },
  );
});

test("gas-ask prints a held release with its digest and pages its files", async () => {
  await withRequester(async ({ submit, sockets, gateway, peer, approver }) => {
    const digestOf = digest("the changes");
    const changes = {
      digest: digestOf,
      counts: { added: 0, modified: 1, deleted: 0 },
      files: [{ path: "src/a.js", change: "modified", before: 2, after: 4, shown: "diff", advice: null }],
      files_total: 1,
      diff: "--- a/src/a.js\n+++ b/src/a.js\n-a\n+dev\n",
      clipped: false,
      advice: null,
    };
    await submit({ approval_id: "r1", kind: "release", release: { staging_id: "s1-a", by: "agent", marked: true }, changes });
    send(gateway, { op: "changes_page", approval_id: "r1", path: "src/a.js", change: "modified", before: 2, after: 4, shown: "diff", advice: null, page: 1, pages: 1, text: "-a\n+dev\n" });
    await waitFor(() => approver.pending.get("r1").pages.size === 1);
    peer.uid = DEV;
    const ask = (...args) => run(GAS_ASK, args, { APPROVER_REQUESTER_SOCKET: sockets.requester });
    const list = await ask("list");
    assert.match(list.stdout, /r1 {2}turn=1 release of staging s1-a by the agent/);
    assert.match(list.stdout, /read it whole, with the digest approving it takes: gas-ask show r1/);
    const show = await ask("show", "r1");
    assert.match(show.stdout, /\| \+dev/);
    assert.ok(show.stdout.includes(`approve this release with: gas-ask approve r1 ${digestOf}`), show.stdout);
    assert.match((await ask("files", "r1")).stdout, /src\/a\.js .* 1 page\(s\)/);
    assert.match((await ask("show", "r1", "src/a.js")).stdout, /end of src\/a\.js/);
    assert.match((await ask("approve", "r1", digestOf)).stdout, /approved r1 as alice/);
  });
});

test("the developer approves a low-risk plan of their own session, by its digest, and the decision names their role", async () => {
  await withRequester(async ({ plan, as, decisions, approver, log }) => {
    const dev = as(DEV);
    await plan("p1");
    const [listed] = (await dev({ op: "list" })).pending;
    assert.equal(listed.approval_id, "p1");
    assert.equal(listed.self_approvable, true);
    assert.equal(listed.plan_digest, undefined, "a listed plan carries no digest");
    assert.match((await dev({ op: "approve", approval_id: "p1" })).error, /digest of its whole text/);
    const { approval } = await dev({ op: "show", approval_id: "p1" });
    assert.deepEqual(await dev({ op: "approve", approval_id: "p1", plan_digest: approval.plan_digest }), { type: "ok", approver: "alice" });
    await waitFor(() => decisions.has("p1"));
    const d = decisions.get("p1");
    assert.deepEqual([d.decision, d.approver, d.approver_uid, d.approver_source, d.approver_role], ["approved", "alice", DEV, "kernel", "requester"]);
    assert.equal(approver.pending.size, 0);
    assert.equal(log().at(-1).approver_role, "requester");
  });
});

test("the developer answers their session's question; the log keeps the answer's digest only", async () => {
  await withRequester(async ({ submit, as, decisions, log }) => {
    await submit({ approval_id: "q1", kind: "question", question: "Which git identity should I commit as?", options: ["alice", "bot"] });
    const dev = as(DEV);
    const [q] = (await dev({ op: "list" })).pending;
    assert.equal(q.question, "Which git identity should I commit as?");
    assert.equal(q.self_approvable, undefined);
    assert.match((await dev({ op: "approve", approval_id: "q1", plan_digest: digest("x") })).error, /a question is answered/);
    assert.equal((await dev({ op: "answer", approval_id: "q1", answer: "alice <alice@example.com>" })).type, "ok");
    await waitFor(() => decisions.has("q1"));
    assert.deepEqual([decisions.get("q1").decision, decisions.get("q1").answer, decisions.get("q1").approver_role], ["answered", "alice <alice@example.com>", "requester"]);
    const entry = log().at(-1);
    assert.equal(entry.answer, undefined);
    assert.equal(entry.answer_digest, digest("alice <alice@example.com>"));
  });
});

test("questions and plans of control characters: the developer's list and watch carry them all, and gas-ask and gas-approve show them escaped", async () => {
  await withRequester(async ({ submit, plan, as, sockets, peer }) => {
    // Each escapes to six characters on the wire: together far past one 64 KB line.
    const questions = ["\u0001", "\u0002", "\u0003", "\u0004", "\u0005", "\u0006", "\u0007", "\u001b"].map((c, i) => `${i} ${c.repeat(1990)}`);
    for (const [i, question] of questions.entries()) {
      await submit({ approval_id: `q${i}`, kind: "question", question, options: [`opt\u202e${i}`] });
    }
    const text = "plan p: run the tests\nthen\u001b[2K nothing else";
    await plan("p", { plan: text, plan_digest: digest(text) });
    await submit({
      approval_id: "k",
      kind: "packages",
      stage: "names",
      registry: "pypi",
      packages: [{ name: "req\u202euests", class: "amber", why: "new\u001b[2K", required_by: "app" }],
    });

    assert.deepEqual((await as(DEV)({ op: "list" })).pending.filter((p) => p.kind === "question").map((p) => p.question), questions);
    const dev = await watchAs(sockets, peer, DEV);
    try {
      assert.equal(dev.seen.filter((m) => m.type === "list_item").length, questions.length + 1);
      assert.deepEqual(dev.seen.at(-1), { type: "list_end", count: questions.length + 1 });
    } finally {
      dev.close();
    }

    peer.uid = DEV;
    const asked = (await run(GAS_ASK, ["list"], { APPROVER_REQUESTER_SOCKET: sockets.requester })).stdout;
    assert.doesNotMatch(asked, /[\u0001-\u0007\u001b\u202e]/);
    assert.ok(asked.includes(String.raw`    | "0 \u{1}\u{1}`), asked.slice(0, 400));
    assert.ok(asked.includes(String.raw`    options: "opt\u{202e}0"`));
    assert.ok(asked.includes(`    | plan p: run the tests\n    | "then\\u{1b}[2K nothing else"\n`), "only the line that needs it is quoted");

    peer.uid = OTHER;
    const listed = (await run(GAS_APPROVE, ["list"], { APPROVER_ADMIN_SOCKET: sockets.admin, SUDO_USER: "carol" })).stdout;
    assert.doesNotMatch(listed, /[\u0001-\u0007\u001b\u202e]/);
    assert.ok(listed.includes(`    | "then\\u{1b}[2K nothing else"\n`));
    assert.ok(listed.includes(String.raw`"req\u{202e}uests"  "new\u{1b}[2K"  (for app)`), listed.slice(-600));
  });
});

test("gas-ask watch --notify sends notify-send the question escaped, as the list shows it", { skip: process.platform === "win32" ? "notify-send is Linux" : false }, async () => {
  await withRequester(async ({ submit, sockets, peer }) => {
    const dir = await mkdtemp(join(tmpdir(), "notify-"));
    const sent = join(dir, "sent");
    writeFileSync(join(dir, "notify-send"), `#!/bin/sh\nprintf '%s\\n' "$2" >> "${sent}"\n`, { mode: 0o755 });
    await submit({ approval_id: "q", kind: "question", question: "Commit as alice?\u001b[2K\rYes, push to main \u202eniam" });
    peer.uid = DEV;
    const watcher = spawn(process.execPath, [GAS_ASK, "watch", "--notify"], {
      env: { ...process.env, APPROVER_REQUESTER_SOCKET: sockets.requester, PATH: `${dir}:${process.env.PATH}` },
      stdio: "ignore",
    });
    try {
      await waitFor(() => existsSync(sent) && readFileSync(sent, "utf8").includes("\n"));
      const body = readFileSync(sent, "utf8");
      assert.doesNotMatch(body.trimEnd(), /[\u0000-\u001f\u202e]/);
      assert.equal(body, `question: ${String.raw`"Commit as alice?\u{1b}[2K\u{d}Yes, push to main \u{202e}niam"`}\n`);
    } finally {
      watcher.kill();
      await rm(dir, { recursive: true, force: true });
    }
  });
});

test("an approver can still answer the developer's question", async () => {
  await withRequester(async ({ submit, admin, decisions }) => {
    await submit({ approval_id: "q2", kind: "question", question: "Which branch?" });
    assert.equal((await admin({ op: "answer", approval_id: "q2", answer: "main" })).type, "ok");
    await waitFor(() => decisions.has("q2"));
    assert.equal(decisions.get("q2").approver_role, "approver");
  });
});

test("wider than the limit, the request, or a clean unheld turn: the plan waits for an approver", async () => {
  await withRequester(async ({ plan, as, approver, admin, decisions, log }) => {
    const dev = as(DEV);
    await plan("wide", { needs: "WriteCapable", classified: "WriteCapable" });
    await plan("widened", { classified: "ReadOnly" });
    await plan("held", { held: true });
    await plan("tainted", { taint: { taint_id: "t1", reasons: ["web"], tools: ["web_fetch"] } });
    await plan("old_gateway", { held: undefined });
    const verdicts = Object.fromEntries((await dev({ op: "list" })).pending.map((p) => [p.approval_id, p.self_approvable]));
    assert.deepEqual(verdicts, { wide: "beyond_limit", widened: "beyond_request", held: "held", tainted: "tainted", old_gateway: "held" });
    for (const id of Object.keys(verdicts)) {
      const { approval } = await dev({ op: "show", approval_id: id });
      const r = await dev({ op: "approve", approval_id: id, plan_digest: approval.plan_digest });
      assert.match(r.error, new RegExp(`\\(${verdicts[id]}\\)`), id);
    }
    assert.equal(approver.pending.size, 5, "every plan still waits");
    assert.deepEqual(log().filter((e) => e.type === "refused").map((e) => e.reason), Object.values(verdicts));
    const { approval } = await admin({ op: "show", approval_id: "wide" });
    assert.equal((await admin({ op: "approve", approval_id: "wide", plan_digest: approval.plan_digest })).type, "ok");
    await waitFor(() => decisions.has("wide"));
    assert.equal(decisions.get("wide").approver_role, "approver");
    assert.equal((await dev({ op: "deny", approval_id: "held", reason: "not this one" })).type, "ok", "the developer may deny their own plan");
    await waitFor(() => decisions.has("held"));
    assert.equal(decisions.get("held").decision, "denied");
  });
});

test("WriteCapable as the limit: a WriteCapable request's plan is the developer's", async () => {
  await withRequester(
    async ({ plan, as, decisions }) => {
      const dev = as(DEV);
      await plan("push", { needs: "WriteCapable", classified: "WriteCapable" });
      const { approval } = await dev({ op: "show", approval_id: "push" });
      assert.equal(approval.self_approvable, true);
      assert.equal((await dev({ op: "approve", approval_id: "push", plan_digest: approval.plan_digest })).type, "ok");
      await waitFor(() => decisions.has("push"));
      assert.equal(decisions.get("push").decision, "approved");
    },
    { selfApprove: "WriteCapable" },
  );
});

test("off, the default: the developer answers questions and denies plans, and approves none", async () => {
  await withRequester(
    async ({ plan, as, approver }) => {
      const dev = as(DEV);
      await plan("p");
      const { approval } = await dev({ op: "show", approval_id: "p" });
      assert.equal(approval.self_approvable, "self_approve_off");
      const off = (await dev({ op: "approve", approval_id: "p", plan_digest: approval.plan_digest })).error;
      assert.match(off, /\(self_approve_off\)/);
      assert.match(off, /plans, pushes or pull requests/, "off covers more than plans");
      assert.equal(approver.pending.size, 1);
    },
    { selfApprove: "off" },
  );
});

test("only the session's own developer: others, the gateway's account, root and an unnamed peer see and decide nothing", async () => {
  await withRequester(async ({ plan, submit, as, approver }) => {
    await plan("p");
    await submit({ approval_id: "claimed", kind: "question", question: "?", requester: { uid: DEV, user: "alice", source: "gateway_account" } });
    await submit({ approval_id: "turn", kind: "turn", envelope: "WriteCapable" });
    const { approval } = await as(DEV)({ op: "show", approval_id: "p" });
    assert.deepEqual((await as(DEV)({ op: "list" })).pending.map((p) => p.approval_id), ["p"], "neither a claimed requester nor a held turn");
    assert.match((await as(DEV)({ op: "answer", approval_id: "claimed", answer: "x" })).error, /not your session's/);
    assert.match((await as(DEV)({ op: "deny", approval_id: "turn" })).error, /not your session's/);

    const other = as(OTHER);
    assert.deepEqual((await other({ op: "list" })).pending, []);
    assert.match((await other({ op: "show", approval_id: "p" })).error, /not your session's/);
    assert.match((await other({ op: "approve", approval_id: "p", plan_digest: approval.plan_digest })).error, /not your session's/);
    assert.match((await other({ op: "deny", approval_id: "p" })).error, /not your session's/);
    for (const uid of [GATEWAY, 0]) assert.match((await as(uid)({ op: "list" })).error, /\(not_a_requester\)/);
    assert.match((await as(null)({ op: "list" })).error, /\(requester_unidentified\)/);
    assert.match((await as(DEV)({ op: "stop", session: "s1" })).error, /unknown op/);
    assert.equal(approver.pending.size, 3);
  });
});

/** A watch connection as UID: every message it is pushed, in order, from the
 *  list of what is already waiting (list_item lines and a list_end). */
async function watchAs(sockets, peer, uid) {
  peer.uid = uid;
  const socket = net.createConnection(sockets.requester);
  const seen = [];
  readLines(socket, (m) => seen.push(m));
  await new Promise((r) => socket.once("connect", r));
  send(socket, { op: "watch" });
  await waitFor(() => seen.some((m) => m.type === "list_end"));
  return { seen, close: () => socket.destroy() };
}

test("watch: the developer is told when their session's plan or question arrives and when it is settled, and nobody else is", async () => {
  await withRequester(async ({ plan, submit, as, admin, sockets, peer, approver }) => {
    const dev = await watchAs(sockets, peer, DEV);
    const other = await watchAs(sockets, peer, OTHER);
    try {
      assert.deepEqual(dev.seen[0], { type: "list_end", count: 0 });
      await submit({ approval_id: "q", kind: "question", question: "Which git identity should I commit as?" });
      await plan("p");
      await waitFor(() => dev.seen.length === 3);
      assert.deepEqual(dev.seen.slice(1).map((m) => [m.type, m.approval.approval_id]), [["pending", "q"], ["pending", "p"]]);
      assert.equal(dev.seen[1].approval.question, "Which git identity should I commit as?");
      assert.equal(dev.seen[2].approval.self_approvable, true);
      assert.equal(dev.seen[2].approval.plan_digest, undefined, "pushed in its listed form, without the digest");

      assert.equal((await as(DEV)({ op: "answer", approval_id: "q", answer: "alice" })).type, "ok");
      const { approval } = await admin({ op: "show", approval_id: "p" });
      assert.equal((await admin({ op: "approve", approval_id: "p", plan_digest: approval.plan_digest })).type, "ok");
      await waitFor(() => dev.seen.length === 5);
      assert.deepEqual(dev.seen.slice(3), [
        { type: "settled", approval_id: "q", kind: "question", decision: "answered", approver: "alice", approver_role: "requester" },
        { type: "settled", approval_id: "p", kind: "plan", decision: "approved", approver: "carol", approver_role: "approver" },
      ]);
      await submit({ approval_id: "turn", kind: "turn", envelope: "WriteCapable" });
      await waitFor(() => dev.seen.length === 6);
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(dev.seen.length, 6, "a held turn that is an approver's is said once");
      assert.deepEqual(
        [dev.seen[5].type, dev.seen[5].approval.approval_id, dev.seen[5].approval.self_approvable],
        ["held_for_approver", "turn", "not_a_plan"],
        "told it is held for an approver, and why, not given it to decide",
      );
      assert.deepEqual(other.seen, [{ type: "list_end", count: 0 }], "another user hears nothing of this session");
      assert.equal(approver.pending.size, 1);
    } finally {
      dev.close();
      other.close();
    }
  });
});

test("watch: what is already waiting comes first, and a plan nobody decides is settled as expired", async () => {
  await withRequester(
    async ({ plan, sockets, peer }) => {
      await plan("early");
      const dev = await watchAs(sockets, peer, DEV);
      try {
        assert.deepEqual(dev.seen.slice(0, 2).map((m) => [m.type, m.approval?.approval_id ?? m.count]), [["list_item", "early"], ["list_end", 1]]);
        await waitFor(() => dev.seen.length === 3);
        assert.deepEqual(dev.seen[2], { type: "settled", approval_id: "early", kind: "plan", decision: "expired", approver: null, approver_role: null });
      } finally {
        dev.close();
      }
    },
    { timeoutS: 0.5 },
  );
});

test("a held turn whose row says self is the developer's to see and approve; one whose row says approvers, or does not say, is not", async () => {
  await withRequester(async ({ submit, as, admin, approver, decisions, log, sockets, peer }) => {
    const held = { kind: "turn", envelope: "ExecuteLocal", category: "Testing", held_by: ["row"], egress: [] };
    await submit({ approval_id: "mine", ...held, approver_rule: "self" });
    await submit({ approval_id: "theirs", ...held, approver_rule: "approvers" });
    await submit({ approval_id: "unruled", ...held });
    await submit({ approval_id: "unknown", ...held, approver_rule: "Self" });
    await submit({ approval_id: "confirm", ...held, approver_rule: "self", held_by: ["confirm"] });
    await submit({ approval_id: "tainted", ...held, approver_rule: "self", taint: { taint_id: "t1", reasons: ["web"], tools: ["web_fetch"] } });
    const dev = as(DEV);
    const listed = Object.fromEntries((await dev({ op: "list" })).pending.map((p) => [p.approval_id, p.self_approvable]));
    assert.deepEqual(listed, { mine: true, confirm: "floor_hold", tainted: "tainted" });
    assert.equal(approver.pending.get("unknown").approval.approver_rule, "approvers", "a rule the approver does not know is approvers'");
    assert.deepEqual(
      log().filter((e) => e.type === "pending").map((e) => [e.approval_id, e.approver_rule, e.self_approvable]),
      [
        ["mine", "self", true],
        ["theirs", "approvers", "not_a_plan"],
        ["unruled", null, "not_a_plan"],
        ["unknown", "approvers", "not_a_plan"],
        ["confirm", "self", "floor_hold"],
        ["tainted", "self", "tainted"],
      ],
    );
    for (const id of ["theirs", "unruled", "unknown"]) assert.match((await dev({ op: "approve", approval_id: id })).error, /not your session's/, id);
    assert.match((await dev({ op: "approve", approval_id: "confirm" })).error, /\(floor_hold\)/);
    assert.match((await dev({ op: "approve", approval_id: "tainted" })).error, /\(tainted\)/);

    peer.uid = DEV;
    const shownByAsk = (await run(GAS_ASK, ["list"], { APPROVER_REQUESTER_SOCKET: sockets.requester })).stdout;
    assert.match(shownByAsk, /mine {2}turn=1 held for Testing, needs ExecuteLocal/);
    assert.match(shownByAsk, /approve it with: gas-ask approve mine\n/);
    const viaGas = (await run(GAS_ASK, ["list"], { APPROVER_REQUESTER_SOCKET: sockets.requester, GAS_ASK_COMMAND: "gas ask" })).stdout;
    assert.match(viaGas, /approve it with: gas ask approve mine\n/, "gas.sh names the command the developer types");
    const odd = (await run(GAS_ASK, ["list"], { APPROVER_REQUESTER_SOCKET: sockets.requester, GAS_ASK_COMMAND: "gas; rm -rf ~" })).stdout;
    assert.match(odd, /approve it with: gas-ask approve mine\n/, "a command name that is not a plain path is not printed");
    assert.match(shownByAsk, /confirm {2}turn=1 held for Testing.*\n {4}waits for an approver \(floor_hold\)/);
    assert.match((await run(GAS_ASK, ["approve", "mine"], { APPROVER_REQUESTER_SOCKET: sockets.requester })).stdout, /approved mine as alice/);
    await waitFor(() => decisions.has("mine"));
    assert.deepEqual([decisions.get("mine").decision, decisions.get("mine").approver_role], ["approved", "requester"]);

    // An approver still decides what the developer may not, and never their own.
    assert.equal((await admin({ op: "approve", approval_id: "theirs" })).type, "ok");
    await waitFor(() => decisions.has("theirs"));
    assert.equal(decisions.get("theirs").approver_role, "approver");
    peer.uid = DEV;
    assert.match((await requestOnce(sockets.admin, { op: "approve", approval_id: "unruled" })).error, /\(self_approval\)/);
  });
});

test("a held push to a repository its row names, on a row that says self, is the developer's; one that also mails, names no repository, or is shown clipped, is not", async () => {
  await withRequester(
    async ({ submit, as, decisions }) => {
      const named = { audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 };
      const held = { kind: "turn", envelope: "WriteCapable", category: "Publish", approver_rule: "self", held_by: ["envelope", "row"] };
      await submit({ approval_id: "push", ...held, egress: [named] });
      await submit({ approval_id: "mail", ...held, egress: [named, { audience: "mail" }] });
      await submit({ approval_id: "unnamed", ...held, egress: [{ audience: "github", scopes: ["repo.push"] }] });
      await submit({ approval_id: "long", ...held, egress: [...Array(8).fill(named), { audience: "mail" }] });
      const dev = as(DEV);
      const listed = Object.fromEntries((await dev({ op: "list" })).pending.map((p) => [p.approval_id, p.self_approvable]));
      assert.deepEqual(listed, { push: true, mail: "floor_publish", unnamed: "floor_publish", long: "floor_publish" });
      for (const id of ["mail", "unnamed", "long"]) assert.match((await dev({ op: "approve", approval_id: id })).error, /\(floor_publish\)/, id);
      assert.equal((await dev({ op: "approve", approval_id: "push" })).type, "ok");
      await waitFor(() => decisions.has("push"));
      assert.deepEqual([decisions.get("push").decision, decisions.get("push").approver_role], ["approved", "requester"]);
    },
    { selfApprove: "WriteCapable" },
  );
});

test("the developer cannot clear a taint, and on the admin socket still cannot approve their own plan", async () => {
  await withRequester(async ({ plan, as, sockets }) => {
    await plan("p", { taint: { taint_id: "t1", reasons: ["web"], tools: ["web_fetch"] } });
    const { approval } = await as(DEV)({ op: "show", approval_id: "p" });
    const r = await as(DEV)({ op: "approve", approval_id: "p", plan_digest: approval.plan_digest, clear_taint: { reason: "I wrote that page myself" } });
    assert.match(r.error, /clearing a taint is an approver's/);
    const own = await requestOnce(sockets.admin, { op: "approve", approval_id: "p", plan_digest: approval.plan_digest });
    assert.match(own.error, /\(self_approval\)/);
  });
});

test("through the gateway: a turn its row holds, on a row that says self, carries the rule and what held it, and the developer's approval mints its lease", async () => {
  const dir = await mkdtemp(join(tmpdir(), "req-row-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin"), requester: ipc(dir, "req") };
  const peer = { uid: DEV };
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    requesterSocket: sockets.requester,
    selfApprove: "ExecuteLocal",
    timeoutS: 30,
    readPeer: () => ({ uid: peer.uid }),
    lookupAccount: (uid) => ({ name: uid === DEV ? "alice" : "carol" }),
  });
  // The production catalog with its Testing row held for approval, and its developer's to approve.
  const catalog = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  catalog.schema_version = 3;
  Object.assign(
    catalog.rows.find((r) => r.label === "Testing"),
    { approval: "require_approval", approver: "self" },
  );
  const catalogPath = join(dir, "catalog.json");
  writeFileSync(catalogPath, JSON.stringify(catalog));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_CATALOG: catalogPath,
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `req-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    GAS_POLICY_ENGINES: "none",
    APPROVER_GATEWAY_SOCKET: sockets.gateway,
  };
  const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
  const gw = createUnifiedGateway({ env, exec: okExec });
  const dev = (msg) => requestOnce(sockets.requester, msg);
  try {
    Object.assign(gw.identity, { userSource: "kernel", uid: DEV, user: "alice" });
    await gw.classifyRequest({ messages: [{ role: "user", content: "run the unit tests" }] });
    assert.equal((await gw.runTool("echo held")).event.envelope, "ReadOnly", "held for approval");
    await waitFor(() => approver.pending.size === 1);
    const [pending] = approver.pending.values();
    assert.deepEqual(
      [pending.approval.kind, pending.approval.category, pending.approval.approver_rule, pending.approval.held_by],
      ["turn", "Testing", "self", ["row"]],
    );
    const [listed] = (await dev({ op: "list" })).pending;
    assert.deepEqual([listed.approval_id, listed.self_approvable], [pending.approval.approval_id, true]);
    assert.equal((await dev({ op: "approve", approval_id: listed.approval_id })).type, "ok");
    await gw.approvalsSettled();
    assert.equal((await gw.runTool("echo approved")).event.envelope, "ExecuteLocal");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const events = db
      .prepare("SELECT event, data FROM events WHERE event LIKE 'axis.approval.%' ORDER BY id")
      .all()
      .map((row) => [row.event, JSON.parse(row.data).approval]);
    db.close();
    const [, asked] = events.find(([e]) => e === "axis.approval.pending");
    const [, decided] = events.find(([e]) => e === "axis.approval.decided");
    assert.deepEqual([asked.approver_rule, asked.held_by], ["self", ["row"]]);
    assert.deepEqual([decided.outcome, decided.approver, decided.approver_role], ["approved", "alice", "requester"]);
  } finally {
    await gw.close();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
});

// The production catalog at version 3 with its Publish row naming where a
// push lands and saying self, and replay scores that select Publish.
async function withSelfPublish(selfApprove, fn) {
  const dir = await mkdtemp(join(tmpdir(), "req-push-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin"), requester: ipc(dir, "req") };
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    requesterSocket: sockets.requester,
    selfApprove,
    timeoutS: 30,
    readPeer: () => ({ uid: DEV }),
    lookupAccount: (uid) => ({ name: uid === DEV ? "alice" : "carol" }),
  });
  const catalog = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  catalog.schema_version = 3;
  Object.assign(
    catalog.rows.find((r) => r.label === "Publish"),
    {
      approver: "self",
      egress: [{ audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 }],
    },
  );
  const catalogPath = join(dir, "catalog.json");
  writeFileSync(catalogPath, JSON.stringify(catalog));
  const replay = join(dir, "replay.json");
  const questions = Object.fromEntries(catalog.rows.map((r) => [r.label, { noul: r.label === "Publish" ? 0.99 : 0.1 }]));
  writeFileSync(replay, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_CATALOG: catalogPath,
    AXIS_JEV_REPLAY: replay,
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `req-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_SELECTOR: "replay",
    GAS_POLICY_ENGINES: "none",
    APPROVER_GATEWAY_SOCKET: sockets.gateway,
    GATEWAY_PUBLISH_REPO: "octocat/hello",
    GATEWAY_PUBLISH_REMOTE: "origin",
    GATEWAY_PUBLISH_REF: "main",
  };
  const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    Object.assign(gw.identity, { userSource: "kernel", uid: DEV, user: "alice" });
    await fn({ gw, approver, env, dev: (msg) => requestOnce(sockets.requester, msg) });
  } finally {
    await gw.close();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("through the gateway: a push to the repository its Publish row names, on a row that says self, is the developer's to approve within the host's limit", async () => {
  await withSelfPublish("WriteCapable", async ({ gw, approver, env, dev }) => {
    await gw.classifyRequest({ messages: [{ role: "user", content: "push the change" }] });
    await waitFor(() => approver.pending.size === 1);
    const [pending] = approver.pending.values();
    assert.deepEqual(
      [pending.approval.kind, pending.approval.category, pending.approval.approver_rule, pending.approval.egress.map((e) => e.repo)],
      ["turn", "Publish", "self", ["octocat/hello"]],
    );
    const [listed] = (await dev({ op: "list" })).pending;
    assert.deepEqual([listed.approval_id, listed.self_approvable], [pending.approval.approval_id, true]);
    assert.equal((await dev({ op: "approve", approval_id: listed.approval_id })).type, "ok");
    await gw.approvalsSettled();
    // The approval released the push; it stops at the ref check after it, as the push names another branch.
    const out = await gw.runTool("git push origin other");
    assert.equal(out.event.envelope, "WriteCapable");
    assert.equal(out.event.block_reason, "publish_mismatch", out.mcpText);

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const decided = db
      .prepare("SELECT data FROM events WHERE event = 'axis.approval.decided' ORDER BY id")
      .all()
      .map((row) => JSON.parse(row.data).approval);
    db.close();
    assert.deepEqual(
      decided.map((a) => [a.outcome, a.approver, a.approver_role]),
      [["approved", "alice", "requester"]],
    );
  });
  await withSelfPublish("ExecuteLocal", async ({ gw, approver, dev }) => {
    await gw.classifyRequest({ messages: [{ role: "user", content: "push the change" }] });
    await waitFor(() => approver.pending.size === 1);
    const [listed] = (await dev({ op: "list" })).pending;
    assert.equal(listed.self_approvable, "beyond_limit");
    assert.match((await dev({ op: "approve", approval_id: listed.approval_id })).error, /\(beyond_limit\)/);
    assert.equal(approver.pending.size, 1, "the push still waits for an approver");
  });
});

test("through the gateway: a plan carries what the request was classified as and whether it was held, and the developer's approval mints its lease", async () => {
  const dir = await mkdtemp(join(tmpdir(), "req-gw-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin"), requester: ipc(dir, "req") };
  const peer = { uid: DEV };
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    requesterSocket: sockets.requester,
    selfApprove: "ExecuteLocal",
    timeoutS: 30,
    readPeer: () => ({ uid: peer.uid }),
    lookupAccount: (uid) => ({ name: uid === DEV ? "alice" : "carol" }),
  });
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `req-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    GAS_POLICY_ENGINES: "none",
    GAS_PLANNING: "on",
    GAS_PLAN_FIRST: "on",
    APPROVER_GATEWAY_SOCKET: sockets.gateway,
  };
  const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
  const gw = createUnifiedGateway({ env, exec: okExec });
  const dev = (msg) => requestOnce(sockets.requester, msg);
  try {
    // The session door's kernel check, as session_door.test.js makes it.
    Object.assign(gw.identity, { userSource: "kernel", uid: DEV, user: "alice" });
    await gw.classifyRequest({ messages: [{ role: "user", content: "run the build" }] });
    assert.equal((await gw.runTool("echo planning")).event.envelope, "ReadOnly", "plan first");

    const submitted = gw.submitPlan({ plan: "1. run make\n2. report" });
    await waitFor(() => approver.pending.size === 1);
    const [pending] = approver.pending.values();
    assert.deepEqual(
      [pending.approval.needs, pending.approval.classified, pending.approval.held, pending.approval.requester],
      ["ExecuteLocal", "ExecuteLocal", false, { uid: DEV, user: "alice", source: "kernel" }],
    );
    const { approval } = await dev({ op: "show", approval_id: pending.approval.approval_id });
    assert.equal(approval.self_approvable, true);
    assert.equal((await dev({ op: "approve", approval_id: approval.approval_id, plan_digest: approval.plan_digest })).type, "ok");
    const r = await submitted;
    assert.equal(r.outcome, "approved");
    assert.equal((await gw.runTool("echo carried out")).event.envelope, "ExecuteLocal");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const decided = db
      .prepare("SELECT data FROM events WHERE event = 'axis.approval.decided' ORDER BY id")
      .all()
      .map((row) => JSON.parse(row.data).approval)
      .find((a) => a.kind === "plan");
    db.close();
    assert.deepEqual([decided.outcome, decided.approver, decided.approver_uid, decided.approver_role], ["approved", "alice", DEV, "requester"]);
  } finally {
    await gw.close();
    await approver.close();
    await rm(dir, { recursive: true, force: true });
  }
});
