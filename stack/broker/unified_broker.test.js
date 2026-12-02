// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway with GAS_BROKER_SOCKET: the turn child, the catalog
// children and every run are the broker's writes; the gateway never opens a
// ledger, and each admitted exec carries its receipt.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { brokerApprovalRecorderFromEnv } from "./client.js";
import { startBrokerProcess } from "./test_support.js";
import { startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";
import { createUnifiedGateway } from "../gateway/unified_server.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import {
  commitLineageStart,
  commitPublishExport,
  commitRunAdmit,
  commitTurnChild,
  freezePublishExport,
  retireLeaseCone,
  retireTurnCone,
} from "../gateway/tool_plane/broker.js";
import { commitTurnCatalogAdmit } from "../gateway/tool_plane/catalog_session.js";
import { verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { __setLayaLoaderForTests } from "../shared/laya_selector.js";

const ok = { code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 };

test("the unified gateway admits through the broker process and never opens the ledger", async (t) => {
  const broker = await startBrokerProcess(t);
  const dir = await mkdtemp(join(tmpdir(), "unified-broker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const replay = join(dir, "inv.json");
  await writeFile(
    replay,
    JSON.stringify({
      replay: true,
      threshold: 0.7,
      questions: {
        Investigation: { noul: 0.98 },
        Testing: { noul: 0.1 },
        Remediation: { noul: 0.1 },
        Research: { noul: 0.1 },
      },
    }),
  );
  const env = {
    GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: join(dir, "gateway", "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-broker",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    AXIS_JEV_REPLAY: replay,
  };
  const contexts = [];
  const gw = createUnifiedGateway({
    env,
    exec: async (_command, ctx) => {
      contexts.push(ctx);
      return ok;
    },
  });
  t.after(() => gw.close());

  const turn = await gw.classifyRequest({ messages: [{ role: "user", content: "look at the logs" }] });
  assert.equal(turn.envelope, "ReadOnly");
  const child = gw.identity.lineage.lease_id;
  assert.notEqual(child, gw.identity.lineage.campaign_id);
  const run = await gw.runTool("grep bug src");
  assert.equal(run.ran, true);
  assert.equal(run.event.lease_id, child);
  assert.equal(run.event.policy_digest, verifyEnvelopePolicyDigest("ReadOnly", env).actual);
  assert.equal(run.receipt.lease_id, child);
  assert.equal(contexts.length, 1);
  assert.equal(contexts[0].receipt.command_id, run.receipt.command_id);
  assert.equal(gw.sink.ok(), true);
  assert.equal(existsSync(env.AUDIT_DB), false);

  const db = broker.db();
  const root = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").all();
  assert.equal(root.length, 1);
  assert.equal(root[0].lease_id, gw.identity.lineage.campaign_id);
  const kids = db.prepare("SELECT lease_id, envelope FROM leases WHERE parent_lease_id = ?").all(root[0].lease_id);
  assert.deepEqual(kids.map((k) => [k.lease_id, k.envelope]), [[child, "ReadOnly"]]);
  const events = db.prepare("SELECT event FROM events ORDER BY id").all().map((r) => r.event);
  for (const name of ["axis.session_start", "llm.turn_classified", "axis.toolcall.intent", "axis.toolcall"]) {
    assert.ok(events.includes(name), `${name} in ${events.join(",")}`);
  }
  const handle = db.prepare("SELECT lease_id, session FROM handles WHERE command_id = ?").get(run.receipt.command_id);
  assert.deepEqual(handle, { lease_id: child, session: "gw-broker" });
  db.close();
});

test("a subagent's gateway mints its turns under its own lease: never wider, and revoked with its parent turn", async (t) => {
  const broker = await startBrokerProcess(t);
  const dir = await mkdtemp(join(tmpdir(), "unified-broker-sub-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const replay = join(dir, "testing.json");
  await writeFile(
    replay,
    JSON.stringify({
      replay: true,
      threshold: 0.7,
      questions: {
        Investigation: { noul: 0.1 },
        Testing: { noul: 0.95 },
        Remediation: { noul: 0.1 },
        Research: { noul: 0.1 },
      },
    }),
  );
  const sink = broker.ledger();
  const parent = new SessionIdentity({ AXIS_SESSION: "gw-parent", AXIS_USER: "alice" });
  assert.equal(commitLineageStart(sink, { identity: parent, env: {} }).ok, true);
  const root = parent.lineage.lease_id;
  const turn = commitTurnChild(sink, { identity: parent, envelope: "ReadOnly", approval: "allow", env: {} }).lease.lease_id;
  const subagent = commitTurnChild(sink, { identity: parent, envelope: "ReadOnly", parent_lease_id: turn, env: {} }).lease.lease_id;

  const env = {
    GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: join(dir, "gateway", "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw-subagent",
    AXIS_USER: "alice",
    AXIS_LEASE_ID: subagent,
    AXIS_PARENT_LEASE_ID: turn,
    AXIS_CAMPAIGN_ID: root,
    AXIS_ENVELOPE: "ReadOnly",
    LEMON_CLASSIFY: "on",
    AXIS_JEV_REPLAY: replay,
  };
  const gw = createUnifiedGateway({ env, exec: async () => ok });
  t.after(() => gw.close());

  const asked = await gw.classifyRequest({ messages: [{ role: "user", content: "run the tests" }] });
  assert.equal(asked.envelope, "ExecuteLocal");
  const own = gw.identity.lineage.lease_id;
  const run = await gw.runTool("npm test");
  assert.equal(run.ran, true);
  assert.equal(run.event.lease_id, own);
  assert.equal(run.event.policy_digest, verifyEnvelopePolicyDigest("ReadOnly", env).actual);
  const db = broker.db();
  const row = db.prepare("SELECT parent_lease_id, envelope FROM leases WHERE lease_id = ?").get(own);
  db.close();
  assert.deepEqual({ ...row }, { parent_lease_id: subagent, envelope: "ReadOnly" });

  assert.ok(retireLeaseCone(sink, turn).includes(own));
  const after = await gw.runTool("npm test");
  assert.equal(after.ran, false);
  assert.equal(after.event.admission.reason, "lease_revoked");
});

async function waitFor(pred, ms = 3000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

test("through a broker with an approver socket, an approved turn and its approved catalog child mint only when the approver recorded the approval there", async (t) => {
  for (const records of [true, false]) {
    const broker = await startBrokerProcess(t, {}, { approver: true });
    const dir = await mkdtemp(join(tmpdir(), "unified-broker-approval-"));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`));
    const sockets = { gateway: ipc("approver-gw"), admin: ipc("approver-admin") };
    const approver = await startApprover({
      gatewaySocket: sockets.gateway,
      adminSocket: sockets.admin,
      timeoutS: 30,
      recordApproval: records ? brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: broker.env.BROKER_APPROVER_SOCKET }) : null,
    });
    t.after(() => approver.close());
    const gw = createUnifiedGateway({
      env: {
        GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
        AUDIT_DB: join(dir, "gateway", "audit.db"),
        GAS_POLICY_ENGINES: "none",
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, "state"),
        AXIS_SESSION: `gw-approval-${records}`,
        AXIS_USER: "alice",
        LEMON_CLASSIFY: "on",
        LEMON_CLASSIFY_MODE: "keyword",
        APPROVER_GATEWAY_SOCKET: sockets.gateway,
      },
      exec: async () => ok,
    });
    t.after(() => gw.close());

    await gw.classifyRequest({ messages: [{ role: "user", content: "apply the fix and patch the production file" }] });
    assert.equal((await gw.runTool("echo before")).event.envelope, "ReadOnly");
    await waitFor(() => approver.pending.size === 1);
    const [held] = (await requestOnce(sockets.admin, { op: "list" })).pending;
    assert.deepEqual(held.labels, ["Remediation"]);
    assert.equal(held.held_lease_id, gw.identity.turnLeaseId);
    assert.deepEqual(await requestOnce(sockets.admin, { op: "approve", approval_id: held.approval_id, approver: "bob" }), { type: "ok", approver: "bob" });
    await waitFor(() => approver.pending.size === 0);
    await gw.approvalsSettled();

    const after = await gw.runTool("echo after");
    const remediation = (gw.identity.catalogAdmit?.authorities || []).find((a) => a.label === "Remediation" && a.mint && a.lease_id);
    if (records) {
      assert.equal(after.event.envelope, "WriteCapable");
      assert.ok(remediation, "the approved label's catalog child is minted");
    } else {
      assert.equal(after.event.envelope, "ReadOnly", "the gateway's word that bob approved is not the broker's record");
      assert.equal(remediation, undefined);
    }
  }
});

test("through a broker with an approver socket, a pick the cross-check did not confirm is held, and approved mints its row", async (t) => {
  const broker = await startBrokerProcess(t, {}, { approver: true });
  const dir = await mkdtemp(join(tmpdir(), "unified-broker-crosscheck-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const selector = createServer((req, res) => {
    req.resume();
    req.on("end", () => res.end(JSON.stringify({ choices: [{ message: { content: JSON.stringify({ labels: ["Testing"] }) } }] })));
  });
  await new Promise((r) => selector.listen(0, "127.0.0.1", r));
  t.after(() => new Promise((r) => selector.close(r)));
  __setLayaLoaderForTests(async () => ({
    systemOne: (state, questions) => ({
      answers: Object.fromEntries(Object.keys(questions).map((id) => [id, { noul: id === "Investigation" ? 0.9 : 0.1 }])),
    }),
  }));
  t.after(() => __setLayaLoaderForTests(null));
  const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`));
  const sockets = { gateway: ipc("approver-gw"), admin: ipc("approver-admin") };
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    timeoutS: 30,
    recordApproval: brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: broker.env.BROKER_APPROVER_SOCKET }),
  });
  t.after(() => approver.close());
  const gw = createUnifiedGateway({
    env: {
      GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
      AUDIT_DB: join(dir, "gateway", "audit.db"),
      GAS_POLICY_ENGINES: "none",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-crosscheck",
      AXIS_USER: "alice",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "llm",
      AXIS_SELECTOR_URL: `http://127.0.0.1:${selector.address().port}`,
      APPROVER_GATEWAY_SOCKET: sockets.gateway,
    },
    exec: async () => ok,
  });
  t.after(() => gw.close());

  await gw.classifyRequest({ messages: [{ role: "user", content: "run the parser tests" }] });
  assert.equal((await gw.runTool("echo before")).event.envelope, "ReadOnly");
  await waitFor(() => approver.pending.size === 1);
  const [held] = (await requestOnce(sockets.admin, { op: "list" })).pending;
  assert.deepEqual([held.envelope, held.labels], ["ExecuteLocal", ["Testing"]]);
  assert.deepEqual(await requestOnce(sockets.admin, { op: "approve", approval_id: held.approval_id, approver: "bob" }), { type: "ok", approver: "bob" });
  await waitFor(() => approver.pending.size === 0);
  await gw.approvalsSettled();
  assert.equal((await gw.runTool("echo after")).event.envelope, "ExecuteLocal");
});

test("through a broker with an approver socket, a plan-first turn on a row that needs approval is not held for the approver as a turn, and an approved plan mints its execution lease only when the approver recorded the approval there, also one that needs less than its turn's row", async (t) => {
  for (const [records, needs] of [
    [true, "WriteCapable"],
    [false, "WriteCapable"],
    [true, "ExecuteLocal"],
  ]) {
    const broker = await startBrokerProcess(t, {}, { approver: true });
    const dir = await mkdtemp(join(tmpdir(), "unified-broker-plan-"));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`));
    const sockets = { gateway: ipc("approver-gw"), admin: ipc("approver-admin") };
    const approver = await startApprover({
      gatewaySocket: sockets.gateway,
      adminSocket: sockets.admin,
      timeoutS: 30,
      recordApproval: records ? brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: broker.env.BROKER_APPROVER_SOCKET }) : null,
    });
    t.after(() => approver.close());
    const gw = createUnifiedGateway({
      env: {
        GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
        AUDIT_DB: join(dir, "gateway", "audit.db"),
        GAS_POLICY_ENGINES: "none",
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, "state"),
        AXIS_SESSION: `gw-plan-${records}-${needs}`,
        AXIS_USER: "alice",
        LEMON_CLASSIFY: "on",
        LEMON_CLASSIFY_MODE: "keyword",
        GAS_PLANNING: "on",
        GAS_PLAN_FIRST: "on",
        APPROVER_GATEWAY_SOCKET: sockets.gateway,
      },
      exec: async () => ok,
    });
    t.after(() => gw.close());

    await gw.classifyRequest({ messages: [{ role: "user", content: "apply the fix and patch the production file" }] });
    assert.equal((await gw.runTool("echo before")).event.envelope, "ReadOnly");
    await gw.approvalsSettled();
    assert.equal(approver.pending.size, 0, "a plan-first turn is not held for the approver: only an approved plan widens it");
    assert.equal(gw.identity.held ?? null, null);
    const held_lease_id = gw.identity.turnLeaseId;
    const submitted = gw.submitPlan({ plan: "1. Patch src/app.py\n2. Run the tests", needs });
    await waitFor(() => [...approver.pending.values()].some((p) => p.approval.kind === "plan"));
    const listed = (await requestOnce(sockets.admin, { op: "list" })).pending.find((p) => p.kind === "plan");
    assert.deepEqual([listed.kind, listed.needs, listed.category, listed.held_lease_id], ["plan", needs, "Remediation", held_lease_id]);
    const { approval } = await requestOnce(sockets.admin, { op: "show", approval_id: listed.approval_id });
    assert.deepEqual(
      await requestOnce(sockets.admin, { op: "approve", approval_id: listed.approval_id, plan_digest: approval.plan_digest, approver: "bob" }),
      { type: "ok", approver: "bob" },
    );
    const r = await submitted;

    const after = await gw.runTool("echo after");
    const db = broker.db();
    const recorded = db.prepare("SELECT envelope, category, held_lease_id, turn_lease_id FROM approvals WHERE approval_id = ?").get(listed.approval_id);
    db.close();
    if (records) {
      assert.deepEqual([r.outcome, r.envelope], ["approved", needs]);
      assert.equal(after.event.envelope, needs);
      assert.equal(after.event.lease_id, r.lease_id);
      assert.deepEqual({ ...recorded }, { envelope: needs, category: "Remediation", held_lease_id, turn_lease_id: r.lease_id });
    } else {
      assert.equal(r.outcome, "mint_failed", "the gateway's word that bob approved the plan is not the broker's record");
      assert.equal(after.event.envelope, "ReadOnly");
      assert.equal(recorded, undefined);
    }
  }
});

test("through a broker with an approver socket, the developer's own approval of a low-risk plan is recorded there like an approver's, and a held turn's plan is not theirs", async (t) => {
  const DEV = 4242;
  for (const [ask, refused] of [
    ["run the unit tests", null],
    ["apply the fix and patch the production file", "held"],
  ]) {
    const broker = await startBrokerProcess(t, {}, { approver: true });
    const dir = await mkdtemp(join(tmpdir(), "unified-broker-selfplan-"));
    t.after(() => rm(dir, { recursive: true, force: true }));
    const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`));
    const sockets = { gateway: ipc("approver-gw"), admin: ipc("approver-admin"), requester: ipc("approver-req") };
    const approver = await startApprover({
      gatewaySocket: sockets.gateway,
      adminSocket: sockets.admin,
      requesterSocket: sockets.requester,
      selfApprove: "ExecuteLocal",
      gatewayUid: DEV + 1,
      readPeer: () => ({ uid: DEV }),
      lookupAccount: (uid) => ({ name: uid === DEV ? "alice" : null }),
      timeoutS: 30,
      recordApproval: brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: broker.env.BROKER_APPROVER_SOCKET }),
    });
    t.after(() => approver.close());
    const session = `gw-selfplan-${refused}`;
    const gw = createUnifiedGateway({
      env: {
        GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET,
        AUDIT_DB: join(dir, "gateway", "audit.db"),
        GAS_POLICY_ENGINES: "none",
        AXIS_WORKSPACE: dir,
        AXIS_STATE_ROOT: join(dir, "state"),
        AXIS_SESSION: session,
        AXIS_USER: "alice",
        LEMON_CLASSIFY: "on",
        LEMON_CLASSIFY_MODE: "keyword",
        GAS_PLANNING: "on",
        GAS_PLAN_FIRST: "on",
        APPROVER_GATEWAY_SOCKET: sockets.gateway,
      },
      kernelUser: { uid: DEV, user: "alice", session },
      exec: async () => ok,
    });
    t.after(() => gw.close());

    await gw.classifyRequest({ messages: [{ role: "user", content: ask }] });
    assert.equal((await gw.runTool("echo before")).event.envelope, "ReadOnly");
    const submitted = gw.submitPlan({ plan: "1. Run the tests\n2. Report", needs: "ExecuteLocal" });
    await waitFor(() => [...approver.pending.values()].some((p) => p.approval.kind === "plan"));
    const [listed] = (await requestOnce(sockets.requester, { op: "list" })).pending;
    const { approval } = await requestOnce(sockets.requester, { op: "show", approval_id: listed.approval_id });
    const answer = await requestOnce(sockets.requester, { op: "approve", approval_id: listed.approval_id, plan_digest: approval.plan_digest });
    const db = broker.db();
    const recorded = db.prepare("SELECT approver, approver_uid, approver_role, envelope FROM approvals WHERE approval_id = ?").get(listed.approval_id);
    db.close();
    if (refused) {
      assert.equal(listed.self_approvable, refused);
      assert.match(answer.error, new RegExp(`\\(${refused}\\)`));
      assert.equal(recorded, undefined);
      assert.ok(approver.pending.has(listed.approval_id), "the plan waits for an approver");
      continue;
    }
    assert.deepEqual(answer, { type: "ok", approver: "alice" });
    const r = await submitted;
    const after = await gw.runTool("echo after");
    assert.deepEqual([r.outcome, r.envelope, after.event.envelope], ["approved", "ExecuteLocal", "ExecuteLocal"]);
    assert.deepEqual({ ...recorded }, { approver: "alice", approver_uid: DEV, approver_role: "requester", envelope: "ExecuteLocal" });
  }
});

test("through the broker, a turn that froze an export keeps its own lease when it ends; its catalog child does not", async (t) => {
  const broker = await startBrokerProcess(t);
  const sink = broker.ledger();
  const identity = new SessionIdentity({ AXIS_SESSION: "gw-export", AXIS_USER: "alice" });
  assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  const turn = commitTurnChild(sink, { identity, envelope: "ExecuteLocal", category: "Testing", approval: "allow", env: {} }).lease.lease_id;
  const [child] = commitTurnCatalogAdmit({
    sink, identity, parent_lease_id: turn, maxEnvelope: "ExecuteLocal", env: {},
    decisions: [{ label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [] }],
  }).authorities;
  const onTurn = new SessionIdentity({
    AXIS_SESSION: "gw-export",
    AXIS_USER: "alice",
    AXIS_LEASE_ID: turn,
    AXIS_CAMPAIGN_ID: identity.lineage.campaign_id,
  });
  assert.equal(commitLineageStart(sink, { identity: onTurn, env: {} }).ok, true);
  const run = commitRunAdmit(sink, { identity: onTurn, seq: 0, env: {}, argvRedacted: ["bash", "-c", "export notes.txt"], evidence: [] });
  assert.equal(run.receipt.lease_id, turn);
  const command_id = run.receipt.command_id;
  assert.equal(commitPublishExport(sink, { command_id, lease_id: turn, paths: [{ path: "notes.txt" }] }).ok, true);
  assert.equal(freezePublishExport(sink, command_id, [{ path: "notes.txt", hash: "sha256:" + "a".repeat(64) }]).ok, true);
  const { revoked, kept } = retireTurnCone(sink, turn, [turn, child.lease_id]);
  assert.deepEqual(kept, [turn]);
  assert.deepEqual(revoked, [child.lease_id]);
  const db = broker.db();
  const state = (id) => db.prepare("SELECT state FROM leases WHERE lease_id = ?").get(id).state;
  assert.equal(state(turn), "ACTIVE");
  assert.notEqual(state(child.lease_id), "ACTIVE");
  db.close();
});
