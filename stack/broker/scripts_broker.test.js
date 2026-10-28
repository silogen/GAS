// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The scripts that write the ledger, with GAS_BROKER_SOCKET: a subagent's
// lease, an operator's revoke and the session_start evidence of an aborted
// start are the broker's writes, and the gateway's AUDIT_DB is never opened.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { startBrokerProcess as startBroker } from "./test_support.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { commitLineageStart, commitRunAdmit, commitTurnChild } from "../gateway/tool_plane/broker.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { ENVELOPE } from "../shared/envelope_policy.js";

const SCRIPTS = fileURLToPath(new URL("../scripts/", import.meta.url));
const PATH = `${dirname(process.execPath)}${delimiter}${process.env.PATH ?? ""}`;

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

test("a subagent spawned with GAS_BROKER_SOCKET gets its lease from the broker, and its run is admitted", async (t) => {
  const b = await startBroker(t);
  const dir = tempDir(t);
  const sink = b.ledger();
  const parent = identityFor("s-parent");
  commitLineageStart(sink, { identity: parent, env: {} });
  const turn = commitTurnChild(sink, { identity: parent, envelope: ENVELOPE.ReadOnly, egress: [], env: {} }).lease.lease_id;

  const auditDb = join(dir, "audit.db");
  const spawned = await run(
    "bash",
    [
      join(SCRIPTS, "spawn_subagent_session.sh"),
      "--",
      process.execPath,
      "-e",
      "process.stdout.write(JSON.stringify({ lease: process.env.AXIS_LEASE_ID, campaign: process.env.AXIS_CAMPAIGN_ID }))",
    ],
    { GAS_BROKER_SOCKET: b.env.BROKER_GATEWAY_SOCKET, AUDIT_DB: auditDb, AXIS_PARENT_LEASE_ID: turn, AXIS_ENVELOPE: "ExecuteLocal" },
  );
  assert.equal(spawned.code, 0, spawned.stderr);
  const { lease, campaign } = JSON.parse(spawned.stdout);
  const child = sink.leases().get(lease);
  assert.equal(child.parent_lease_id, turn);
  assert.equal(child.envelope, ENVELOPE.ExecuteLocal);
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
  const rows = db.prepare("SELECT event, session, data FROM events ORDER BY id").all();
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

test("with GAS_BROKER_SOCKET set and the broker down, each script fails and AUDIT_DB is never opened", async (t) => {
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
  assert.equal(existsSync(env.AUDIT_DB), false);
});
