// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The programs beside the gateway that use the ledger, with GAS_BROKER_SOCKET:
// a subagent's lease, an operator's revoke, the session_start evidence of an
// aborted start and the sampler service's rows are the broker's writes, the
// conversation planner reads leases from it, and the gateway's AUDIT_DB is
// never opened.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { startBrokerProcess as startBroker } from "./test_support.js";
import { startDeviceDaemon } from "../gateway/device_daemon.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { commitLineageStart, commitRunAdmit, commitTurnChild, retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { commitTurnCatalogAdmit } from "../gateway/tool_plane/catalog_session.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { mintTurnChild } from "../gateway/tool_plane/turn_lease.js";
import { defaultCatalogPath, loadCatalogFile } from "../shared/catalog.js";
import { ENVELOPE } from "../shared/envelope_policy.js";
import { bindHarnessConversation, conversationsDir, harnessConfigDir } from "../shared/work_conversation.js";

const SCRIPTS = fileURLToPath(new URL("../scripts/", import.meta.url));
const PATH = `${dirname(process.execPath)}${delimiter}${process.env.PATH ?? ""}`;
const HOST = { cpu_times: { idle: 1, total: 2 }, mem_used_bytes: 10, mem_total_bytes: 100, uptime_s: 5 };
const CONVERSATION = "0f8fad5b-d9cb-469f-a165-70867728950e";
const CATALOG = loadCatalogFile(defaultCatalogPath());

function identityFor(session, env = {}) {
  return new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "dev", AXIS_TENANT: "t1", ...env });
}

function admit(sink, identity, seq) {
  return commitRunAdmit(sink, { identity, seq, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [] });
}

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-scripts-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Runs a command to completion with only PATH and `env`. Never rejects. */
function run(cmd, args, env) {
  return new Promise((resolve) => {
    execFile(cmd, args, { env: { PATH, ...env }, timeout: 30_000 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === "number" ? err.code : 1) : 0, stdout, stderr });
    });
  });
}

const script = (name, args, env) => run(process.execPath, [join(SCRIPTS, name), ...args], env);

/** spawn_subagent_session.sh; the sub-session prints the lease, campaign and envelope it was handed. */
function spawnSubagent(env) {
  const handed =
    "const e = process.env; process.stdout.write(JSON.stringify({ lease: e.AXIS_LEASE_ID, campaign: e.AXIS_CAMPAIGN_ID, envelope: e.AXIS_ENVELOPE }))";
  return run("bash", [join(SCRIPTS, "spawn_subagent_session.sh"), "--", process.execPath, "-e", handed], env);
}

// The broker grants a turn its category's row: the row each envelope is minted from.
const ROW_FOR = { [ENVELOPE.ReadOnly]: "Investigation", [ENVELOPE.ExecuteLocal]: "Testing" };

/** A work-root and a turn under it at `envelope`, through the broker. */
function workWithTurn(sink, envelope) {
  const identity = identityFor("s-parent");
  commitLineageStart(sink, { identity, env: {} });
  const turn = commitTurnChild(sink, { identity, envelope, approval: "allow", egress: [], env: {}, category: ROW_FOR[envelope] });
  assert.equal(turn.lease.envelope, envelope);
  return { root: identity.lineage.lease_id, turn: turn.lease.lease_id };
}

test("a subagent spawned with GAS_BROKER_SOCKET gets its lease from the broker, and its run is admitted", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const { turn } = workWithTurn(sink, ENVELOPE.ExecuteLocal);

  const auditDb = join(dir, "audit.db");
  const spawned = await spawnSubagent({
    GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: auditDb,
    AXIS_PARENT_LEASE_ID: turn,
    AXIS_ENVELOPE: "ExecuteLocal",
  });
  assert.equal(spawned.code, 0, spawned.stderr);
  const { lease, campaign, envelope } = JSON.parse(spawned.stdout);
  const child = sink.leases().get(lease);
  assert.equal(child.parent_lease_id, turn);
  assert.equal(child.envelope, ENVELOPE.ExecuteLocal);
  assert.equal(envelope, ENVELOPE.ExecuteLocal);
  assert.equal(existsSync(auditDb), false);

  // The sub-session presents the child: the broker finds it and admits the run.
  const sub = identityFor("s-subagent", { AXIS_LEASE_ID: lease, AXIS_CAMPAIGN_ID: campaign });
  const started = commitLineageStart(sink, { identity: sub, env: {} });
  assert.equal(started.ok, true);
  assert.equal(started.minted, false);
  const admitted = admit(sink, sub, 0);
  assert.equal(admitted.admission.run, true);
  assert.equal(admitted.receipt.lease_id, lease);
});

test("a removed setting refuses the connector and refuses a subagent launch before minting", { skip: process.platform === "win32" && "runs the launcher under bash" }, async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const { turn } = workWithTurn(sink, ENVELOPE.ExecuteLocal);
  const auditDb = join(dir, "audit.db");
  const env = {
    GAS_LAYOUT: "user",
    GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: auditDb,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_WORKSPACE: dir,
    AXIS_PARENT_LEASE_ID: turn,
    AXIS_ENVELOPE: "ExecuteLocal",
    LEMON_CLASSIFY: "on",
  };
  const connector = join(SCRIPTS, "../gateway/tool_plane/server.js");
  const direct = await run(process.execPath, [connector], env);
  assert.equal(direct.code, 2, direct.stderr);
  assert.match(direct.stderr, /LEMON_CLASSIFY was removed/);

  const spawned = await run("bash", [join(SCRIPTS, "spawn_subagent_session.sh"), "--", process.execPath, connector], env);
  assert.equal(spawned.code, 2, spawned.stderr);
  assert.match(spawned.stderr, /LEMON_CLASSIFY was removed/);
  const db = b.db();
  try {
    assert.deepEqual(db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ?").all(turn), []);
  } finally { db.close(); }
  assert.equal(existsSync(auditDb), false, "refusal leaves no local ledger either");
});

test("a sourced launcher propagates a refusal and preserves its caller's identity", { skip: process.platform === "win32" && "runs the launcher under bash" }, async (t) => {
  const dir = tempDir(t);
  const result = await run("bash", ["-c", `
    unset AXIS_SUBAGENT_TASK
    AXIS_SUBAGENT_TASK=Inspect
    if source "$1"; then status=0; else status=$?; fi
    printf '%s\\n' "$status" "$AXIS_LEASE_ID" "$AXIS_SESSION" "$AXIS_ENVELOPE" "$GATEWAY_MCP_TOKEN"
  `, "bash", join(SCRIPTS, "spawn_subagent_session.sh")], {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_PARENT_LEASE_ID: "L-parent",
    AXIS_LEASE_ID: "L-parent",
    AXIS_SESSION: "s-parent",
    AXIS_ENVELOPE: "ExecuteLocal",
    GATEWAY_MCP_TOKEN: "parent-test-token",
    GAS_BROKER_SOCKET: join(dir, "no-broker.sock"),
  });
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stderr, /AXIS_SUBAGENT_TASK was removed/);
  assert.equal(result.stdout, "2\nL-parent\ns-parent\nExecuteLocal\nparent-test-token\n");
});

test("a sourced launcher refuses before minting if it cannot replace the parent's token", { skip: process.platform === "win32" && "runs the launcher under bash" }, async (t) => {
  const dir = tempDir(t);
  const result = await run("bash", ["-c", `
    readonly GATEWAY_MCP_TOKEN
    node() {
      if [ "$1" = -e ]; then command node "$@"; else echo "unexpected mint" >&2; return 2; fi
    }
    if source "$1"; then exit 99; fi
    printf '%s\\n' "$AXIS_LEASE_ID" "$GATEWAY_MCP_TOKEN"
  `, "bash", join(SCRIPTS, "spawn_subagent_session.sh")], {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_PARENT_LEASE_ID: "L-parent",
    AXIS_LEASE_ID: "L-parent",
    AXIS_ENVELOPE: "ExecuteLocal",
    GATEWAY_MCP_TOKEN: "parent-test-token",
  });
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stderr, /GATEWAY_MCP_TOKEN: readonly/);
  assert.doesNotMatch(result.stderr, /unexpected mint/);
  assert.equal(result.stdout, "L-parent\nparent-test-token\n");
});

test("a subagent that asks for more than its turn has gets the turn's envelope, and is told so", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const { turn } = workWithTurn(sink, ENVELOPE.ReadOnly);

  const spawned = await spawnSubagent({
    GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_PARENT_LEASE_ID: turn,
    AXIS_ENVELOPE: "ExecuteLocal",
  });
  assert.equal(spawned.code, 0, spawned.stderr);
  const { lease, envelope } = JSON.parse(spawned.stdout);
  assert.equal(sink.leases().get(lease).envelope, ENVELOPE.ReadOnly);
  assert.equal(envelope, ENVELOPE.ReadOnly);
  assert.ok(
    spawned.stderr.includes(`${lease} is ReadOnly, not ExecuteLocal (no wider than its parent ${turn})`),
    spawned.stderr,
  );
  assert.match(spawned.stderr, /\[subagent\] .* envelope=ReadOnly/);
});

test("a subagent handed its task's catalog row gets the row's AXIS capabilities only where its parent holds them, and is told when it does not", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const identity = identityFor("s-parent");
  commitLineageStart(sink, { identity, env: {} });
  const testing = { identity, envelope: ENVELOPE.ExecuteLocal, approval: "allow", egress: [], env: {}, catalog: CATALOG, category: "Testing" };
  const withRocm = commitTurnChild(sink, testing).lease;
  // ExecuteLocal without rocm: a subagent of the Testing turn that names no category.
  const without = commitTurnChild(sink, {
    identity: { lineage: { campaign_id: identity.lineage.campaign_id, lease_id: withRocm.lease_id } },
    envelope: ENVELOPE.ExecuteLocal,
    approval: "allow",
    egress: [],
    env: {},
    parent_lease_id: withRocm.lease_id,
    subagent: true,
  }).lease;
  assert.deepEqual([withRocm.axis, without.envelope, without.axis], [["rocm"], ENVELOPE.ExecuteLocal, []]);

  const spawnAs = (parent) =>
    spawnSubagent({
      GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET,
      AUDIT_DB: join(dir, "audit.db"),
      AXIS_PARENT_LEASE_ID: parent,
      AXIS_ENVELOPE: "ExecuteLocal",
      AXIS_CATEGORY: "Testing",
    });
  const granted = await spawnAs(withRocm.lease_id);
  assert.equal(granted.code, 0, granted.stderr);
  assert.deepEqual(sink.leases().get(JSON.parse(granted.stdout).lease).axis, ["rocm"]);
  assert.doesNotMatch(granted.stderr, /has no/);

  const refused = await spawnAs(without.lease_id);
  assert.equal(refused.code, 0, refused.stderr);
  const { lease } = JSON.parse(refused.stdout);
  assert.deepEqual(sink.leases().get(lease).axis, []);
  assert.ok(
    refused.stderr.includes(`${lease} has no AXIS capability rocm (its parent ${without.lease_id} does not hold it)`),
    refused.stderr,
  );
});

test("through the broker, a subagent's catalog children hold no more than its lease, its spawn claims no campaign, and revoking its parent's turn reaches all of its work", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const { turn } = workWithTurn(sink, ENVELOPE.ExecuteLocal);

  const spawned = await spawnSubagent({
    GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_PARENT_LEASE_ID: turn,
    AXIS_ENVELOPE: "ExecuteLocal",
  });
  assert.equal(spawned.code, 0, spawned.stderr);
  const { lease, campaign } = JSON.parse(spawned.stdout);
  assert.equal(campaign, undefined, "the spawn claims no campaign: the broker derives it from the lease");

  const sub = identityFor("s-subagent", { AXIS_LEASE_ID: lease });
  assert.equal(commitLineageStart(sink, { identity: sub, env: {} }).ok, true);
  const own = mintTurnChild({
    sink, identity: sub, turn: 1, env: {}, approver: "ops", catalog: CATALOG,
    envelopeSource: () => ({ envelope: "WriteCapable", category: "Remediation", approval: "allow", egress: [] }),
  });
  assert.equal(own.lease.parent_lease_id, lease);
  assert.equal(own.envelope, ENVELOPE.ExecuteLocal);

  const [testing] = commitTurnCatalogAdmit({
    sink, identity: sub, parent_lease_id: own.lease.lease_id, maxEnvelope: own.envelope, env: {},
    decisions: [{ label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: ["rocm"] }],
  }).authorities;
  assert.deepEqual(sink.leases().get(testing.lease_id).axis, [], "no rocm: the subagent's lease does not hold it");

  assert.equal(admit(sink, sub, 0).admission.run, true);
  const revoked = retireLeaseCone(sink, turn);
  assert.ok(revoked.includes(own.lease.lease_id) && revoked.includes(testing.lease_id), JSON.stringify(revoked));
  const next = admit(sink, sub, 1);
  assert.equal(next.admission.run, false);
  assert.equal(next.leaseRevoked, true);

  const db = b.db();
  const mismatches = db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.campaign_mismatch'").get().n;
  db.close();
  assert.equal(mismatches, 0);
});

test("revoke_lease.mjs with GAS_BROKER_SOCKET revokes in the broker, not in an old ledger left at AUDIT_DB", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const identity = identityFor("s-revoke");
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const turn = commitTurnChild(sink, { identity, envelope: ENVELOPE.ReadOnly, egress: [], env: {} }).lease.lease_id;
  // A migrated install: a copy of the ledger is still at the gateway's AUDIT_DB.
  const auditDb = join(dir, "audit.db");
  const ledger = b.db();
  await ledger.backup(auditDb);
  ledger.close();

  const out = await script("revoke_lease.mjs", [auditDb, root], { GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET });
  assert.equal(out.code, 0, out.stderr);
  assert.match(out.stdout, /\[revoke\] OK \S+ -> DRAINING leases_revoked=2 ledger=broker:/);
  assert.equal(sink.leases().get(root).state, "DRAINING");
  assert.equal(sink.leases().get(turn).state, "DRAINING");
  const next = admit(sink, identity, 0);
  assert.equal(next.admission.run, false);
  assert.equal(next.leaseRevoked, true);

  const old = new Database(auditDb, { readonly: true });
  assert.deepEqual(old.prepare("SELECT DISTINCT state FROM leases").all(), [{ state: "ACTIVE" }]);
  old.close();
});

test("without a broker, revoke_lease.mjs revokes the lease and its descendants in the file it names", async (t) => {
  const dir = tempDir(t);
  const auditDb = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath: auditDb });
  const identity = identityFor("s-local");
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const turn = commitTurnChild(sink, { identity, envelope: ENVELOPE.ReadOnly, egress: [], env: {} }).lease.lease_id;
  await sink.close();

  const out = await script("revoke_lease.mjs", [auditDb, root], {});
  assert.equal(out.code, 0, out.stderr);
  const db = new Database(auditDb, { readonly: true });
  const state = (id) => db.prepare("SELECT state FROM leases WHERE lease_id = ?").get(id).state;
  assert.equal(state(root), "DRAINING");
  assert.equal(state(turn), "DRAINING");
  db.close();

  const missing = await script("revoke_lease.mjs", [auditDb, "L-not-there"], {});
  assert.equal(missing.code, 1);
  assert.match(missing.stderr, /FATAL: revoke\(L-not-there\) failed state=none/);
});

test("the session_start evidence of an aborted start goes to the broker's ledger", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const env = {
    GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET,
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_SESSION: "s-abort",
    EXPECTED_POLICY_DIGEST: `sha256:${"0".repeat(64)}`,
  };
  const digest = await script("emit_policy_digest_session_start.mjs", ["mismatch"], env);
  assert.equal(digest.code, 0, digest.stderr);
  const gating = await script("emit_gating_session_start.mjs", ["failed"], env);
  assert.equal(gating.code, 0, gating.stderr);
  assert.equal(existsSync(env.AUDIT_DB), false);

  const db = b.db();
  const rows = db.prepare("SELECT event, session, data FROM events WHERE event != 'axis.policy.changed' ORDER BY id").all();
  db.close();
  assert.deepEqual(
    rows.map((r) => [r.event, r.session]),
    [
      ["axis.session_start", "s-abort"],
      ["axis.session_start", "s-abort"],
    ],
  );
  const [policy, gate] = rows.map((r) => JSON.parse(r.data));
  assert.equal(policy.attestation.policy_digest_match, false);
  assert.equal(policy.attestation.policy_digest_reason, "mismatch");
  assert.equal(gate.attestation.chokepoint, "failed");
  assert.equal(gate.gating_attested, false);
});

test("the sampler service with GAS_BROKER_SOCKET records its rows in the broker's ledger", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const auditDb = join(dir, "audit.db");
  const d = startDeviceDaemon({
    env: { GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET, AUDIT_DB: auditDb, AXIS_DEVICE_ID: "node-7", RUNTIME_HEALTH: "off" },
    sample: () => null,
    host: () => HOST,
    log: () => {},
  });
  try {
    assert.equal(d.sampler.running, true);
    assert.equal(d.sink.ok(), true);
    await d.sampler.settled();
  } finally {
    await d.close();
  }
  assert.equal(existsSync(auditDb), false);
  const db = b.db();
  const rows = db.prepare("SELECT source, device_id, lease_id, mem_used_bytes FROM device_samples").all();
  db.close();
  assert.deepEqual(rows, [{ source: "service", device_id: "node-7", lease_id: null, mem_used_bytes: 10 }]);
});

test("work_conversation.mjs with GAS_BROKER_SOCKET resumes only work the broker holds ACTIVE, whatever an old ledger at AUDIT_DB says", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const live = identityFor("s-live");
  commitLineageStart(sink, { identity: live, env: {} });
  const revoked = identityFor("s-revoked");
  commitLineageStart(sink, { identity: revoked, env: { AXIS_NEW_WORK: "1" } });
  const [liveWork, revokedWork] = [live.lineage.lease_id, revoked.lineage.lease_id];
  const auditDb = join(dir, "audit.db");
  const ledger = b.db();
  await ledger.backup(auditDb);
  ledger.close();
  assert.deepEqual(retireLeaseCone(sink, revokedWork), [revokedWork]);

  for (const root of [liveWork, revokedWork]) {
    bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: CONVERSATION }, auditDb, rootLeaseId: root });
  }
  const projects = join(harnessConfigDir(conversationsDir(auditDb, {}), CONVERSATION), "projects", "-work");
  mkdirSync(projects, { recursive: true });
  writeFileSync(join(projects, `${CONVERSATION}.jsonl`), "{}\n");

  const plan = async (env) => {
    const out = await script("work_conversation.mjs", ["plan"], { AUDIT_DB: auditDb, ...env });
    assert.equal(out.code, 0, out.stderr);
    const lines = out.stdout.trim().split("\n");
    return Object.fromEntries(lines.map((line) => line.replace(/^export /, "").match(/^(\w+)='(.*)'$/).slice(1)));
  };
  const broker = { GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET };
  const resumed = await plan({ ...broker, AXIS_LEASE_ID: liveWork });
  assert.deepEqual([resumed.GAS_CONVERSATION_MODE, resumed.GAS_HARNESS_CONVERSATION_ID], ["resume", CONVERSATION]);
  const fresh = await plan({ ...broker, AXIS_LEASE_ID: revokedWork });
  assert.deepEqual([fresh.GAS_CONVERSATION_MODE, fresh.GAS_CONVERSATION_REASON], ["fresh", "work_not_active"]);
  // The copy at AUDIT_DB still holds it ACTIVE.
  assert.equal((await plan({ AXIS_LEASE_ID: revokedWork })).GAS_CONVERSATION_MODE, "resume");
});

test("with GAS_BROKER_SOCKET set and the broker down, nothing opens AUDIT_DB: the writers fail and the planner plans as with no ledger", async (t) => {
  const dir = tempDir(t);
  const env = {
    GAS_BROKER_SOCKET: join(dir, "gateway.sock"),
    GAS_BROKER_TIMEOUT_MS: "500",
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_PARENT_LEASE_ID: "L-parent",
    AXIS_ENVELOPE: "ReadOnly",
  };
  const outs = await Promise.all([
    run("bash", [join(SCRIPTS, "spawn_subagent_session.sh"), "--", "true"], env),
    script("revoke_lease.mjs", [env.AUDIT_DB, "L-parent"], env),
    script("emit_policy_digest_session_start.mjs", ["mismatch"], env),
    script("emit_gating_session_start.mjs", ["failed"], env),
  ]);
  for (const out of outs) {
    assert.notEqual(out.code, 0, out.stdout);
    assert.match(out.stderr, /broker not reachable/);
  }
  const planned = await script("work_conversation.mjs", ["plan"], { ...env, AXIS_LEASE_ID: "L-parent" });
  assert.equal(planned.code, 0, planned.stderr);
  assert.match(planned.stderr, /broker not reachable/);
  assert.match(planned.stdout, /GAS_CONVERSATION_REASON='no_conversation'/);

  const d = startDeviceDaemon({ env: { ...env, RUNTIME_HEALTH: "off" }, sample: () => null, host: () => HOST, log: () => {} });
  assert.equal(d.sink.ok(), false);
  await d.close();
  assert.equal(existsSync(env.AUDIT_DB), false);
});
