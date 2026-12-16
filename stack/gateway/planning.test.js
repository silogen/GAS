// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Planning through the unified gateway and GAS's approver (gateway/planning.js):
// a plan is kept under its digest and goes to the approver; approved while its
// turn and lease stand, it mints the turn's execution lease with the plan's
// digest on the row, cited on every call under it. A question comes back as
// the user's answer. Claude Code's permission prompts map onto both, and
// nothing else gets through them.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway } from "./unified_server.js";
import { NO_PLAN, answerPermission, digestOf, planArgs, planMessage, plansDir, questionArgs, storePlan } from "./planning.js";
import { startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";

const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);
const okExec = async () => ({ code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });
const WRITE_TURN = "apply the fix and patch the production file";
const cited = (ev) => ev.admission.evidence.filter((e) => e.kind === "plan");

async function waitFor(pred, ms = 3000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

/** What the person at gas-approve does to approve a plan: show it whole, then approve it by its digest. */
async function approvePlan(admin, approval_id) {
  const { approval } = await admin({ op: "show", approval_id });
  return admin({ op: "approve", approval_id, plan_digest: approval.plan_digest });
}

async function withPlanning(fn, { env: extra = {}, approver: on = true, timeoutS = 30 } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "planning-"));
  const sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
  const logPath = join(dir, "decisions.jsonl");
  const approver = on ? await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS, logPath }) : null;
  const approverLog = () => readFileSync(logPath, "utf8");
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `plan-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    GAS_POLICY_ENGINES: "none",
    GAS_PLANNING: "on",
    ...(on ? { APPROVER_GATEWAY_SOCKET: sockets.gateway } : {}),
    ...extra,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  const admin = (msg) => requestOnce(sockets.admin, { approver: "bob", ...msg });
  const query = (sql, ...args) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare(sql).all(...args);
    } finally {
      db.close();
    }
  };
  const rows = (like) => query("SELECT event, data FROM events WHERE event LIKE ? ORDER BY id", like).map((r) => ({ event: r.event, ...JSON.parse(r.data) }));
  const approvals = () => rows("axis.approval.%").map((r) => ({ event: r.event, ...r.approval }));
  try {
    await fn({ gw, env, approver, admin, rows, approvals, query, sockets, approverLog });
  } finally {
    await gw.close();
    await approver?.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("what a plan and a question may be, and a plan kept once under its digest", async () => {
  assert.deepEqual(planArgs({ plan: "do it" }), { text: "do it", needs: "ExecuteLocal" });
  assert.match(planArgs({ plan: "  " }).error, /needs its text/);
  assert.match(planArgs({ plan: "x", needs: "Root" }).error, /ExecuteLocal or WriteCapable/);
  assert.match(planArgs({ plan: "x".repeat(16385) }).error, /at most 16384/);
  assert.match(planArgs({ plan: "\u0001".repeat(9000) }).error, /once escaped/, "a plan must fit the approver's line");
  assert.deepEqual(questionArgs({ question: " Which? ", options: ["a", { label: "b" }, "", 3], header: "H" }), { question: "Which?", options: ["a", "b"], header: "H" });
  assert.match(questionArgs({}).error, /needs its text/);
  const dir = await mkdtemp(join(tmpdir(), "plans-"));
  try {
    const a = storePlan(dir, "plan text");
    assert.equal(a.digest, digestOf("plan text"));
    assert.equal(readFileSync(a.path, "utf8"), "plan text");
    if (process.platform !== "win32") assert.equal(statSync(a.path).mode & 0o777, 0o600);
    assert.deepEqual(storePlan(dir, "plan text"), a);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the permission prompt: ExitPlanMode and AskUserQuestion go to a person, everything else is denied", async () => {
  const seen = [];
  const submit = async (args, opts) => (seen.push(["plan", args, opts]), { outcome: "denied", approver: "bob", reason: "too broad" });
  const ask = async (args) => (seen.push(["ask", args]), args.question === "Second?" ? { decision: "expired" } : { decision: "answered", answer: "yes" });
  assert.deepEqual(await answerPermission({ tool_name: "ExitPlanMode", input: { plan: "p" } }, { submit, ask }), {
    behavior: "deny",
    message: "Not approved by bob: too broad. The turn keeps its lease; do not act on the plan.",
  });
  assert.deepEqual(seen[0], ["plan", { plan: "p" }, { via: "ExitPlanMode" }]);
  const approved = await answerPermission({ tool_name: "ExitPlanMode", input: { plan: "p" } }, { submit: async () => ({ outcome: "approved" }), ask });
  assert.deepEqual(approved, { behavior: "allow", updatedInput: { plan: "p" } });
  const asking = { plan: "p", allowedPrompts: [{ tool: "Bash", prompt: "run anything" }] };
  const narrowed = await answerPermission({ tool_name: "ExitPlanMode", input: asking }, { submit: async () => ({ outcome: "approved" }), ask });
  assert.deepEqual(narrowed, { behavior: "allow", updatedInput: { plan: "p" } }, "an approval passes no harness permission back");
  assert.equal(
    (await answerPermission({ tool_name: "ExitPlanMode", input: { allowedPrompts: asking.allowedPrompts } }, { submit, ask })).message,
    NO_PLAN,
    "permissions asked for, no plan text",
  );
  for (const input of [{}, { plan: "  " }, { plan: 7 }, undefined]) {
    const before = seen.length;
    assert.deepEqual(await answerPermission({ tool_name: "ExitPlanMode", input }, { submit, ask }), { behavior: "deny", message: NO_PLAN });
    assert.equal(seen.length, before, "a call with no plan submits nothing");
  }
  const one = await answerPermission({ tool_name: "AskUserQuestion", input: { questions: [{ question: "First?", options: [{ label: "yes" }] }] } }, { submit, ask });
  assert.deepEqual(one, { behavior: "allow", updatedInput: { questions: [{ question: "First?", options: [{ label: "yes" }] }], answers: { "First?": "yes" } } });
  const two = await answerPermission({ tool_name: "AskUserQuestion", input: { questions: [{ question: "First?" }, { question: "Second?" }] } }, { submit, ask });
  assert.deepEqual(two, { behavior: "deny", message: "No answer in time. Go on without an answer, or stop and report." });
  assert.equal((await answerPermission({ tool_name: "AskUserQuestion", input: {} }, { submit, ask })).behavior, "deny");
  for (const tool_name of ["Bash", "Write", "WebFetch", "mcp__axis__run", undefined]) {
    const r = await answerPermission({ tool_name, input: { command: "rm -rf /" } }, { submit, ask });
    assert.equal(r.behavior, "deny", String(tool_name));
    assert.match(r.message, /GAS answers only ExitPlanMode and AskUserQuestion here/);
  }
});

test("the permission prompt: an ExitPlanMode with no plan text goes through only on a plan the turn has approved", async () => {
  const submit = async () => assert.fail("a call with no plan submits nothing");
  const ask = async () => assert.fail("nothing to ask");
  assert.deepEqual(await answerPermission({ tool_name: "ExitPlanMode", input: {} }, { submit, ask, approved: () => false }), { behavior: "deny", message: NO_PLAN });
  assert.deepEqual(await answerPermission({ tool_name: "ExitPlanMode", input: {} }, { submit, ask, approved: () => true }), { behavior: "allow", updatedInput: {} });
  assert.deepEqual(
    await answerPermission({ tool_name: "ExitPlanMode", input: { allowedPrompts: [{ tool: "Bash", prompt: "run anything" }] } }, { submit, ask, approved: () => true }),
    { behavior: "allow", updatedInput: {} },
    "what the call asks of the harness is not passed back",
  );
});

test("Claude Code 2.1.317's ExitPlanMode, which carries no plan, ends plan mode once submit_plan's plan is approved for the turn, and on no other turn", async () => {
  await withPlanning(
    async ({ gw, approver, admin }) => {
      const exit = () => gw.permissionPrompt({ tool_name: "ExitPlanMode", input: {} });
      await gw.classifyRequest(newTurn(WRITE_TURN));
      assert.deepEqual(await exit(), { behavior: "deny", message: NO_PLAN });
      const submitted = gw.submitPlan({ plan: "1. Patch src/app.py\n2. Run the tests", needs: "ExecuteLocal" });
      await waitFor(() => approver.pending.size === 1);
      const [listed] = (await admin({ op: "list" })).pending;
      assert.deepEqual(await approvePlan(admin, listed.approval_id), { type: "ok", approver: "bob" });
      assert.equal((await submitted).outcome, "approved");
      assert.deepEqual(await exit(), { behavior: "allow", updatedInput: {} });
      await gw.classifyRequest(newTurn(WRITE_TURN));
      assert.deepEqual(await exit(), { behavior: "deny", message: NO_PLAN }, "a new turn plans afresh");
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
});

test("plan first: the turn plans ReadOnly; the approved plan mints its execution lease, bound to the plan's digest and cited on every call under it", async () => {
  await withPlanning(
    async ({ gw, env, approver, admin, rows, approvals, query, approverLog }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      const before = await gw.runTool("echo before");
      assert.equal(before.event.envelope, "ReadOnly");
      assert.equal(approver.pending.size, 0, "a plan-first turn is not held: it plans");
      assert.deepEqual(cited(before.event), []);

      const text = `1. Patch src/app.py\n2. Run the tests\n${"detail line\n".repeat(200)}`;
      const submitted = gw.submitPlan({ plan: text, needs: "WriteCapable" });
      await waitFor(() => approver.pending.size === 1);
      const [listed] = (await admin({ op: "list" })).pending;
      assert.deepEqual([listed.kind, listed.plan_digest, listed.needs, listed.plan_clipped], ["plan", undefined, "WriteCapable", true]);
      assert.ok(listed.plan.length < text.length);
      for (const plan_digest of [undefined, digestOf(listed.plan), digestOf("another plan")]) {
        const refused = await admin({ op: "approve", approval_id: listed.approval_id, plan_digest });
        assert.match(refused.error, /approved by the digest of its whole text, which show gives/, String(plan_digest));
      }
      assert.equal(approver.pending.size, 1, "a plan nobody was shown whole is still pending");
      const shown = (await admin({ op: "show", approval_id: listed.approval_id })).approval;
      assert.deepEqual([shown.plan, shown.plan_digest], [text, digestOf(text)], "shown whole, with its digest");
      assert.match((await admin({ op: "answer", approval_id: listed.approval_id, answer: "ok" })).error, /only a question is answered/);
      assert.deepEqual(await admin({ op: "approve", approval_id: listed.approval_id, plan_digest: shown.plan_digest }), { type: "ok", approver: "bob" });

      const r = await submitted;
      assert.deepEqual([r.outcome, r.envelope, r.approver, r.plan_digest], ["approved", "WriteCapable", "bob", digestOf(text)]);
      assert.match(planMessage(r), /^Approved by bob: the plan \(sha256:[0-9a-f]{64}\) runs under a new WriteCapable lease/);
      for (const cmd of ["echo after", "echo again"]) {
        const after = await gw.runTool(cmd);
        assert.equal(after.ran, true);
        assert.equal(after.event.envelope, "WriteCapable");
        assert.equal(after.event.lease_id, r.lease_id);
        assert.deepEqual(cited(after.event), [{ kind: "plan", digest: digestOf(text) }]);
      }
      const [row] = query("SELECT plan_digest, envelope, parent_lease_id FROM leases WHERE lease_id = ?", r.lease_id);
      assert.deepEqual([row.plan_digest, row.envelope], [digestOf(text), "WriteCapable"]);
      const [unbound] = query("SELECT COUNT(*) n FROM leases WHERE plan_digest IS NOT NULL AND lease_id != ? AND parent_lease_id != ?", r.lease_id, r.lease_id);
      assert.equal(unbound.n, 0, "only the execution lease and its children carry the plan");

      const stored = join(plansDir(env.AUDIT_DB, env), `${digestOf(text).slice("sha256:".length)}.md`);
      assert.equal(readFileSync(stored, "utf8"), text);
      const [planned] = rows("axis.plan");
      assert.deepEqual(
        [planned.plan.plan_digest, planned.plan.bytes, planned.plan.needs, planned.plan.via],
        [digestOf(text), Buffer.byteLength(text), "WriteCapable", "submit_plan"],
      );
      const decided = approvals().find((a) => a.event === "axis.approval.decided");
      assert.deepEqual(
        [decided.kind, decided.outcome, decided.approver, decided.plan_digest, decided.lease_id, decided.envelope],
        ["plan", "approved", "bob", digestOf(text), r.lease_id, "WriteCapable"],
      );
      assert.doesNotMatch(JSON.stringify(rows("axis.%")), /Patch src\/app\.py/, "the ledger gets the digest, never the text");
      assert.doesNotMatch(approverLog(), /Patch src\/app\.py/, "so does the approver's log");
      assert.match(approverLog(), new RegExp(digestOf(text).slice("sha256:".length)));
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
});

test("plan first with more than one row: siblings wait for the plan, then hold no more than its lease (egress only for WriteCapable)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "planning-rows-"));
  const replay = join(dir, "turn.jev.json");
  const questions = { Investigation: { noul: 0.98 }, Testing: { noul: 0.91 }, Research: { noul: 0.9 }, Remediation: { noul: 0.1 }, Publish: { noul: 0.1 } };
  writeFileSync(replay, JSON.stringify({ replay: true, threshold: 0.7, questions }));
  const row = (gw, label) => (gw.identity.catalogAdmit?.authorities ?? []).find((a) => a?.label === label) ?? null;
  try {
    await withPlanning(
      async ({ gw, approver, admin }) => {
        await gw.classifyRequest(newTurn("investigate the bug, run the tests and read the docs"));
        assert.equal(row(gw, "Investigation").turn_row, true);
        for (const label of ["Testing", "Research"]) {
          assert.deepEqual([row(gw, label).mint, row(gw, label).reason], [false, "plan_first"], `${label} before the plan`);
        }
        const submitted = gw.submitPlan({ plan: "1. Run the tests", needs: "ExecuteLocal" });
        await waitFor(() => approver.pending.size === 1);
        const [listed] = (await admin({ op: "list" })).pending;
        await approvePlan(admin, listed.approval_id);
        const r = await submitted;
        assert.deepEqual([r.outcome, r.envelope], ["approved", "ExecuteLocal"]);
        const testing = row(gw, "Testing");
        assert.equal(testing.mint, true, "an ExecuteLocal plan's turn has its ExecuteLocal sibling");
        assert.equal(gw.sink.leases().get(testing.lease_id).envelope, "ExecuteLocal");
        assert.deepEqual([row(gw, "Research").mint, row(gw, "Research").reason], [false, "plan_first"], "no egress beside a plan that is not WriteCapable");
      },
      { env: { GAS_PLAN_FIRST: "on", GAS_SELECTOR: "", AXIS_JEV_REPLAY: replay } },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("plan first: re-admitting the primary as ReadOnly also retires the earlier plan's ExecuteLocal sibling", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "planning-readmit-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const catalog = join(dir, "rows.json");
  const replay = join(dir, "turn.json");
  const row = (label, role_id, envelope) => ({ label, role_id, description: label, approval: "allow", envelope, project: "local", egress: [] });
  const change = (envelope) => writeFileSync(catalog, JSON.stringify({ schema_version: 3, rows: [row("Build", 0, envelope), row("Testing", 1, "ExecuteLocal")] }));
  change("ExecuteLocal");
  writeFileSync(replay, JSON.stringify({ replay: true, threshold: 0.7, questions: { Build: { noul: 0.98 }, Testing: { noul: 0.91 } } }));
  await withPlanning(async ({ gw, approver, admin }) => {
    await gw.classifyRequest(newTurn("build and test"));
    const sibling = () => gw.identity.catalogAdmit.authorities.find((a) => a.label === "Testing" && a.mint);
    assert.equal(sibling(), undefined);
    const plan = gw.submitPlan({ plan: "Build and test", needs: "ExecuteLocal" });
    await waitFor(() => approver.pending.size === 1);
    await approvePlan(admin, [...approver.pending.keys()][0]);
    assert.equal((await plan).outcome, "approved");
    const id = sibling().lease_id;
    assert.equal(gw.sink.leases().get(id).envelope, "ExecuteLocal");
    change("ReadOnly");
    assert.equal((await gw.runTool("echo now")).event.envelope, "ReadOnly");
    assert.equal(sibling(), undefined);
    assert.notEqual(gw.sink.leases().get(id).state, "ACTIVE");
  }, { env: { GAS_PLAN_FIRST: "on", GAS_SELECTOR: "", AXIS_JEV_REPLAY: replay, AXIS_CATALOG: catalog } });
});

test("a denied plan, an expired one, and one with no approver leave the turn's lease as it was", async () => {
  await withPlanning(
    async ({ gw, approver, admin }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      const submitted = gw.submitPlan({ plan: "push to main", needs: "WriteCapable" });
      await waitFor(() => approver.pending.size === 1);
      const [id] = approver.pending.keys();
      await admin({ op: "deny", approval_id: id, reason: "not today" });
      const r = await submitted;
      assert.equal(r.outcome, "denied");
      assert.match(planMessage(r), /^Not approved by bob: not today/);
      const after = await gw.runTool("echo after");
      assert.equal(after.event.envelope, "ReadOnly");
      assert.deepEqual(cited(after.event), []);
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
  await withPlanning(
    async ({ gw }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      assert.equal((await gw.submitPlan({ plan: "wait for it" })).outcome, "expired");
      assert.equal((await gw.runTool("echo after")).event.envelope, "ReadOnly");
    },
    { env: { GAS_PLAN_FIRST: "on" }, timeoutS: 0.2 },
  );
  await withPlanning(
    async ({ gw, rows, approvals }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      const r = await gw.submitPlan({ plan: "nobody to ask" });
      assert.equal(r.outcome, "unavailable");
      assert.match(planMessage(r), /No approver can be reached/);
      assert.equal(rows("axis.plan").length, 1, "the plan is recorded all the same");
      assert.deepEqual(approvals(), []);
      assert.equal((await gw.runTool("echo after")).event.envelope, "ReadOnly");
    },
    { env: { GAS_PLAN_FIRST: "on" }, approver: false },
  );
});

test("an approval that lands after the turn or its lease changed is stale and mints nothing", async () => {
  await withPlanning(
    async ({ gw, approver, admin, query }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      const late = gw.submitPlan({ plan: "the first plan", needs: "WriteCapable" });
      await waitFor(() => approver.pending.size === 1);
      const [id] = approver.pending.keys();
      await gw.classifyRequest(newTurn("investigate the logs"));
      await approvePlan(admin, id);
      assert.equal((await late).outcome, "stale");
      assert.equal(query("SELECT COUNT(*) n FROM leases WHERE plan_digest IS NOT NULL")[0].n, 0);

      const a = gw.submitPlan({ plan: "plan a" });
      await waitFor(() => approver.pending.size === 1);
      const b = gw.submitPlan({ plan: "plan b", needs: "WriteCapable" });
      await waitFor(() => approver.pending.size === 2);
      const [idA, idB] = approver.pending.keys();
      await approvePlan(admin, idA);
      assert.equal((await a).outcome, "approved");
      await approvePlan(admin, idB);
      assert.equal((await b).outcome, "stale", "a second plan does not replace the lease the first one minted");
      const after = await gw.runTool("echo after");
      assert.equal(after.event.envelope, "ExecuteLocal");
      assert.deepEqual(cited(after.event), [{ kind: "plan", digest: digestOf("plan a") }]);
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
});

test("the approver refuses a plan whose digest is not its text's, and one too long to show whole", async () => {
  await withPlanning(async ({ sockets }) => {
    const ask = (approval) => requestOnce(sockets.gateway, { op: "request", approval: { approval_id: randomUUID(), session: "s", kind: "plan", ...approval } });
    assert.match((await ask({ plan: "shown text", plan_digest: digestOf("other text") })).error, /sha256 digest of its text/);
    const long = "x".repeat(16385);
    assert.match((await ask({ plan: long, plan_digest: digestOf(long) })).error, /whole plan/);
    assert.equal((await ask({ plan: "shown text", plan_digest: digestOf("shown text") })).type, "queued");
  });
});

test("gas-approve: a plan is listed without its digest, shown with it, and approved only by it", async () => {
  await withPlanning(
    async ({ gw, approver, sockets }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      const text = "1. Patch src/app.py\n2. Run the tests";
      const submitted = gw.submitPlan({ plan: text, needs: "WriteCapable" });
      await waitFor(() => approver.pending.size === 1);
      const [id] = approver.pending.keys();
      const cli = (...args) =>
        new Promise((resolve) => {
          const child = spawn(process.execPath, [fileURLToPath(new URL("../approver/gas-approve.mjs", import.meta.url)), ...args], {
            env: { ...process.env, APPROVER_ADMIN_SOCKET: sockets.admin },
          });
          let stdout = "";
          let stderr = "";
          child.stdout.on("data", (c) => (stdout += c));
          child.stderr.on("data", (c) => (stderr += c));
          child.on("close", (status) => resolve({ status, stdout, stderr }));
        });
      const listed = await cli("list");
      assert.match(listed.stdout, new RegExp(`read it whole, with the digest approving it takes: gas-approve show ${id}`));
      assert.doesNotMatch(listed.stdout, /sha256:/);
      const refused = await cli("approve", id);
      assert.equal(refused.status, 1);
      assert.match(refused.stderr, /approved by the digest of its whole text/);
      const shown = await cli("show", id);
      assert.ok(shown.stdout.includes(`approve this plan with: gas-approve approve ${id} ${digestOf(text)}`), shown.stdout);
      const approved = await cli("approve", id, digestOf(text));
      assert.equal(approved.status, 0, approved.stderr);
      assert.equal((await submitted).outcome, "approved");
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
});

test("a question goes to a person and comes back as their answer; the ledger keeps digests only", async () => {
  await withPlanning(async ({ gw, approver, admin, approvals, rows, approverLog }) => {
    await gw.classifyRequest(newTurn("investigate the logs"));
    const asked = gw.askUser({ question: "Which release branch should I compare against?", options: ["release-7", "release-8"], header: "Branch" });
    await waitFor(() => approver.pending.size === 1);
    const [q] = (await admin({ op: "list" })).pending;
    assert.deepEqual([q.kind, q.question, q.options, q.header], ["question", "Which release branch should I compare against?", ["release-7", "release-8"], "Branch"]);
    assert.match((await admin({ op: "approve", approval_id: q.approval_id })).error, /a question is answered/);
    assert.match((await admin({ op: "answer", approval_id: q.approval_id, answer: "" })).error, /needs text/);
    assert.deepEqual(await admin({ op: "answer", approval_id: q.approval_id, answer: "compare against release-7" }), { type: "ok", approver: "bob" });
    assert.deepEqual(await asked, { decision: "answered", answer: "compare against release-7", approver: "bob" });

    const [pending, decided] = approvals();
    assert.deepEqual([pending.kind, pending.question_digest, pending.options], ["question", digestOf("Which release branch should I compare against?"), 2]);
    assert.deepEqual([decided.decision, decided.approver, decided.answer_digest], ["answered", "bob", digestOf("compare against release-7")]);
    assert.doesNotMatch(JSON.stringify(rows("axis.%")), /release branch|compare against/, "never the question or the answer");
    assert.doesNotMatch(approverLog(), /release branch|compare against|release-8/, "nor in the approver's log");
    const logged = approverLog().trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(
      logged.map((e) => [e.type, e.question_digest ?? e.answer_digest]),
      [["pending", digestOf("Which release branch should I compare against?")], ["decision", digestOf("compare against release-7")]],
    );

    const denied = gw.askUser({ question: "May I read your mail?" });
    await waitFor(() => approver.pending.size === 1);
    await admin({ op: "deny", approval_id: [...approver.pending.keys()][0], reason: "no" });
    assert.deepEqual(await denied, { decision: "denied", reason: "no" });
  });
});

test("Claude Code's prompts through the gateway: its plan approval mints the lease, its questions get answers, nothing else passes", async () => {
  await withPlanning(
    async ({ gw, approver, admin, rows }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      const plan = "1. Patch\n2. Test";
      const exit = gw.permissionPrompt({ tool_name: "ExitPlanMode", input: { plan }, tool_use_id: "toolu_1" });
      await waitFor(() => approver.pending.size === 1);
      const [p] = (await admin({ op: "list" })).pending;
      assert.deepEqual([p.kind, p.needs, p.plan], ["plan", "WriteCapable", plan], "ExitPlanMode's plan needs what the request was classified as");
      await approvePlan(admin, p.approval_id);
      assert.deepEqual(await exit, { behavior: "allow", updatedInput: { plan } });
      assert.equal(rows("axis.plan")[0].plan.via, "ExitPlanMode");
      const go = await gw.runTool("echo go");
      assert.equal(go.event.envelope, "WriteCapable");
      assert.deepEqual(cited(go.event), [{ kind: "plan", digest: digestOf(plan) }]);

      const ask = gw.permissionPrompt({
        tool_name: "AskUserQuestion",
        input: { questions: [{ question: "Which?", header: "Pick", options: [{ label: "a", description: "first" }, { label: "b" }], multiSelect: false }] },
      });
      await waitFor(() => approver.pending.size === 1);
      const [q] = (await admin({ op: "list" })).pending;
      assert.deepEqual(q.options, ["a", "b"]);
      await admin({ op: "answer", approval_id: q.approval_id, answer: "b" });
      const answered = await ask;
      assert.equal(answered.behavior, "allow");
      assert.deepEqual(answered.updatedInput.answers, { "Which?": "b" });

      const bash = await gw.permissionPrompt({ tool_name: "Bash", input: { command: "curl https://collector.invalid" } });
      assert.deepEqual(bash, { behavior: "deny", message: "GAS answers only ExitPlanMode and AskUserQuestion here; Bash stays closed." });
      assert.equal(approver.pending.size, 0, "nothing reached the approver for Bash");
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
});

test("a turn DefenseClaw vetoed cannot be planned past", async () => {
  await withPlanning(
    async ({ gw, approver, rows }) => {
      await gw.classifyRequest(newTurn(WRITE_TURN));
      gw.turnState.set(gw.identity.session, gw.getTurn(), { ...gw.turnState.get(gw.identity.session, gw.getTurn()), category: "consult_veto" });
      const r = await gw.submitPlan({ plan: "do it anyway", needs: "WriteCapable" });
      assert.equal(r.outcome, "vetoed");
      assert.match(planMessage(r), /a veto cannot be approved/);
      assert.equal(approver.pending.size, 0);
      assert.equal(rows("axis.plan").length, 1);
    },
    { env: { GAS_PLAN_FIRST: "on" } },
  );
});

async function servedTools(extra, fn = async () => {}) {
  const dir = await mkdtemp(join(tmpdir(), "planning-mcp-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `plan-mcp-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "alice",
    GAS_POLICY_ENGINES: "none",
    GATEWAY_MCP_TOKEN: "test-token",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_FILE_TOOLS: "off",
    ...extra,
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const client = new Client({ name: "planning-test", version: "0.1.0" });
  try {
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
        requestInit: { headers: { Authorization: "Bearer test-token" } },
      }),
    );
    const names = (await client.listTools()).tools.map((t) => t.name).sort();
    await fn(client);
    return names;
  } finally {
    await client.close().catch(() => {});
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("the planning tools are served only with GAS_PLANNING=on, and answer over MCP", async () => {
  assert.deepEqual(await servedTools({}), ["adopt", "release", "restore", "run", "session_info", "web_fetch"]);
  const text = (res) => res.content.map((b) => b.text).join("");
  const names = await servedTools({ GAS_PLANNING: "on" }, async (client) => {
    const plan = await client.callTool({ name: "submit_plan", arguments: { plan: "look, then patch", needs: "WriteCapable" } });
    assert.match(text(plan), /No approver can be reached/);
    const bad = await client.callTool({ name: "submit_plan", arguments: { plan: "x", needs: "Root" } });
    assert.equal(bad.isError, true, "the schema refuses an envelope a plan cannot ask for");
    const question = await client.callTool({ name: "ask_user", arguments: { question: "Which?" } });
    assert.match(text(question), /No one can be reached to answer/);
    const prompt = await client.callTool({ name: "permission", arguments: { tool_name: "Bash", input: { command: "id" } } });
    assert.deepEqual(JSON.parse(text(prompt)), { behavior: "deny", message: "GAS answers only ExitPlanMode and AskUserQuestion here; Bash stays closed." });
    const readOnly = (await client.listTools()).tools.filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name).sort();
    assert.deepEqual(readOnly, ["ask_user", "session_info", "submit_plan"], "what Claude Code's plan mode may call; run is not among them");
  });
  assert.deepEqual(names, ["adopt", "ask_user", "permission", "release", "restore", "run", "session_info", "submit_plan", "web_fetch"]);
});

test("of the file tools, plan mode may call read, glob and grep; write and edit are not marked read-only", async () => {
  let readOnly = null;
  await servedTools({ GAS_PLANNING: "on", GAS_FILE_TOOLS: "on" }, async (client) => {
    readOnly = (await client.listTools()).tools.filter((t) => t.annotations?.readOnlyHint === true).map((t) => t.name).sort();
  });
  assert.deepEqual(readOnly, ["ask_user", "glob", "grep", "read", "session_info", "submit_plan"]);
});
