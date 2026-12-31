// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The broker as its own process: the gateway reaches the ledger only through
// it, the helper redeems receipts, the proxy checks tickets.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { approvalRecordFromWire, checkTurnApproval } from "./approvals.js";
import { RemoteLedger, brokerApprovalRecorderFromEnv, verifyBrokerSocket } from "./client.js";
import { identityToWire } from "./identity_wire.js";
import { startBroker as startBrokerHere } from "./server.js";
import { fakeTpm, startBrokerProcess } from "./test_support.js";
import { writeSoftwareKey } from "../shared/ledger_signer.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import {
  attachTerminal,
  authorityStatus,
  carryChildren,
  checkTerminal,
  commitCatalogChildren,
  commitHarnessStart,
  commitLineageStart,
  commitServiceStart,
  commitPolicyProbe,
  commitPublishExport,
  commitPublishGrant,
  commitRunAdmit,
  commitTurnChild,
  consumePublishGrant,
  currentAuthority,
  detachTerminal,
  freezePublishExport,
  listResumableWork,
  retireLeaseCone,
  retireTurnCone,
} from "../gateway/tool_plane/broker.js";
import { parseStamp, toolId } from "../shared/authority_epoch.js";
import { execArgv, execDigest, harnessDigest, serviceDigest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { digestFile } from "../shared/policy_digest.js";
import { inFlightCount, registerInFlight, resetInFlight, startStopWatcher } from "../shared/in_flight.js";
import { SqliteSink } from "../shared/sqlite_sink.js";

const READONLY = digestFile(policyPathForEnvelope(ENVELOPE.ReadOnly, {}));
const EXEC_LOCAL = digestFile(policyPathForEnvelope(ENVELOPE.ExecuteLocal, {}));
const GITHUB = [{ audience: "github", scopes: ["repo.push"] }];
const FILES = [{ audience: "file", slot: "publish-files", dest_root: "/var/gas/files", scopes: ["file.write"] }];
const SERVICES = [{ audience: "services", scopes: [] }];

// The broker mints from its own catalog. These roles name no AXIS capability,
// so each lease runs its envelope's own policy.
const CATALOG_DIR = mkdtempSync(join(tmpdir(), "gas-broker-catalog-"));
after(() => rmSync(CATALOG_DIR, { recursive: true, force: true }));
const CATALOG = join(CATALOG_DIR, "catalog.json");
const role = (role_id, label, envelope, approval, egress) =>
  ({ role_id, label, description: label, envelope, project: "local", approval, egress });
writeFileSync(
  CATALOG,
  JSON.stringify({
    rows: [
      role(0, "Build", ENVELOPE.ExecuteLocal, "allow", []),
      role(1, "Ship", ENVELOPE.WriteCapable, "require_approval", GITHUB),
      role(2, "ShipFiles", ENVELOPE.WriteCapable, "require_approval", FILES),
      role(3, "Serve", ENVELOPE.ExecuteLocal, "allow", SERVICES),
    ],
  }),
);
const startBroker = (t) => startBrokerProcess(t, { AXIS_CATALOG: CATALOG });

function identityFor(session, user = "dev") {
  return new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: user, AXIS_TENANT: "t1" });
}

function admit(sink, identity, seq) {
  return commitRunAdmit(sink, { identity, seq, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [] });
}

test("the gateway admits through the broker process and the helper redeems the receipt once", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  assert.equal(sink.ok(), true);
  const identity = identityFor("s-redeem");
  const started = commitLineageStart(sink, { identity, env: {} });
  assert.equal(started.ok, true);
  assert.equal(started.minted, true);
  assert.equal(identity.lineageBound, true);
  const lease_id = identity.lineage.lease_id;
  assert.equal(identity.lineage.campaign_id, lease_id);
  assert.equal(sink.leases().get(lease_id).state, "ACTIVE");

  const admitted = admit(sink, identity, 0);
  assert.equal(admitted.admission.run, true);
  const { receipt } = admitted;
  assert.equal(receipt.lease_id, lease_id);
  assert.equal(receipt.command_id, `run:s-redeem:${identity.runNonce}:0`);

  const redeem = { op: "receipt.redeem", command_id: receipt.command_id, session: "s-redeem", lease_id, policy_sha256: READONLY };
  const first = await b.helper(redeem);
  assert.equal(first.ok, true, first.error);
  assert.equal(first.lease_id, lease_id);
  const again = await b.helper(redeem);
  assert.equal(again.ok, false);
  assert.equal(again.error, "receipt_spent");

  const db = b.db();
  const handle = db.prepare("SELECT session, redeemed_at, redeemed_policy FROM handles WHERE command_id = ?").get(receipt.command_id);
  assert.equal(handle.session, "s-redeem");
  assert.ok(handle.redeemed_at > 0);
  assert.equal(handle.redeemed_policy, READONLY);
  const events = db.prepare("SELECT event FROM events WHERE event != 'axis.policy.changed' ORDER BY id").all().map((r) => r.event);
  assert.deepEqual(events, ["axis.toolcall.intent", "axis.receipt.redeemed"]);
  assertPositions(b, events, events);
  db.close();
});

// Two rows the broker grants from its own catalog file, each a turn of its own.
function twoRowCatalog(dir) {
  const catalog = join(dir, "catalog.json");
  const rows = [role(0, "Build", ENVELOPE.ExecuteLocal, "allow", []), role(1, "Check", ENVELOPE.ExecuteLocal, "allow", [])];
  writeFileSync(catalog, JSON.stringify({ rows }));
  const edit = (change) => writeFileSync(catalog, JSON.stringify({ rows: rows.map((r) => change(r) ?? r) }));
  return { catalog, edit };
}

// Each session its own user: a user has one live work-root at a time.
function turnOn(sink, session, category, tools = []) {
  const identity = identityFor(session, `dev-${session}`);
  assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  const minted = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category, tools, env: {} });
  assert.equal(minted.minted, true);
  const call = identity.forCall();
  call.bindLease(minted.lease);
  const run = (seq, more = tools) => commitRunAdmit(sink, { identity: call, seq, env: {}, argvRedacted: ["true"], evidence: [], tools: more });
  return { identity, minted, run };
}

test("the broker stamps each lease from its own catalog, and an edit of one row ends only that row's leases", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-authority-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { catalog, edit } = twoRowCatalog(dir);
  const b = await startBrokerProcess(t, { AXIS_CATALOG: catalog });
  const sink = b.ledger();
  const QA = toolId("qa__ask", { description: "Ask QA", inputSchema: { type: "object" } });
  const build = turnOn(sink, "s-build", "Build", [QA]);
  const check = turnOn(sink, "s-check", "Check", [QA]);
  const db = b.db();
  const stamp = parseStamp(db.prepare("SELECT authority_epoch FROM leases WHERE lease_id = ?").get(build.minted.lease.lease_id).authority_epoch);
  db.close();
  assert.deepEqual([stamp.kind, stamp.label, stamp.tools], ["turn", "Build", [QA]]);
  assert.match(stamp.row, /^sha256:/);
  const before = currentAuthority(sink, { label: "Check", tools: [QA] }).id;
  assert.match(before, /^sha256:/, "the broker answers what an approval is asked under");

  assert.equal(build.run(0).admission.run, true);
  edit((r) => (r.label === "Build" ? { ...r, envelope: ENVELOPE.ReadOnly } : null));
  const refused = build.run(1);
  assert.equal(refused.admission.block_reason, "authority_changed");
  assert.equal(check.run(0).admission.run, true, "Check is not under the Build row");
  assert.equal(currentAuthority(sink, { label: "Check", tools: [QA] }).id, before, "nor is an approval for Check");
  assert.equal(authorityStatus(sink, { lease_id: build.minted.lease.lease_id, tools: [QA] }).reason, "revoked");
  assert.equal(authorityStatus(sink, { lease_id: check.minted.lease.lease_id, tools: [QA] }).ok, true);

  const db2 = b.db();
  const changed = db2.prepare("SELECT data FROM events WHERE event = 'axis.authority.changed'").all().map((r) => JSON.parse(r.data));
  db2.close();
  assert.deepEqual(changed.map((e) => [e.lease_id, e.reason, e.label]), [[build.minted.lease.lease_id, "envelope_narrowed", "Build"]]);
  assert.deepEqual(changed[0].changed, { field: "envelope", granted: ENVELOPE.ExecuteLocal, current: ENVELOPE.ReadOnly });
  assert.equal(changed[0].granted, stamp.row);
  assert.notEqual(changed[0].current, stamp.row);
  const other = b.ledger();
  other.emit({ event: "axis.authority.changed", time: 3, identity: { session: "s-build" }, lease_id: "x" });
  assert.equal(other.ok(), false, "only the broker writes it");
});

test("after a row is narrowed on disk, the broker grants a new turn the narrowed row", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-authority-narrow-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { catalog, edit } = twoRowCatalog(dir);
  const b = await startBrokerProcess(t, { AXIS_CATALOG: catalog });
  const sink = b.ledger();
  const first = turnOn(sink, "s-narrow", "Build");
  assert.equal(first.minted.envelope, ENVELOPE.ExecuteLocal);
  edit((r) => (r.label === "Build" ? { ...r, envelope: ENVELOPE.ReadOnly } : null));
  assert.equal(first.run(0).admission.block_reason, "authority_changed");
  const again = commitTurnChild(sink, { identity: first.identity, envelope: ENVELOPE.ExecuteLocal, egress: [], category: "Build", env: {} });
  assert.equal(again.minted, true);
  assert.equal(again.envelope, ENVELOPE.ReadOnly, "no wider than the row as it is now");
  const moved = carryChildren(sink, { from_lease_id: first.minted.lease.lease_id, to_lease_id: again.lease.lease_id });
  assert.deepEqual([moved.carried, moved.dropped], [[], []], "a turn with no catalog children carries nothing");
  edit(() => null);
  const wider = turnOn(sink, "s-wider", "Check");
  edit((r) => (r.label === "Check" ? { ...r, envelope: ENVELOPE.WriteCapable } : null));
  assert.equal(wider.run(0).admission.run, true, "a widening revokes nothing");
});

test("registry.history: through the broker process, the gateway reads one ACTIVE work's installs and package approvals, and no other socket asks", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-history");
  assert.equal(commitLineageStart(sink, { identity, env: {} }).minted, true);
  const root = identity.lineage.lease_id;
  const at = (body) => sink.emit({ time: Date.now() / 1000, lease_id: root, identity: { session: "s-history" }, ...body });
  at({ event: "axis.registry_call", registry: { stage: "done", decision: "installed", kind: "names", requested: ["requests"] } });
  at({ event: "axis.approval.pending", approval: { approval_id: "a1", kind: "packages", stage: "names" } });
  assert.deepEqual(
    sink.registryHistory(root).map((r) => [r.event, r.session]),
    [["axis.registry_call", "s-history"], ["axis.approval.pending", "s-history"]],
  );
  assert.deepEqual(sink.registryHistory("no-such-work"), []);
  assert.equal((await b.helper({ op: "registry.history", campaign_id: root })).error, "op_not_allowed");
  retireLeaseCone(sink, root);
  assert.deepEqual(sink.registryHistory(root), [], "a revoked work's history is not read");
});

test("taint.history: through the broker process, the gateway reads one work's axis.taint rows, oldest first, and no other socket asks", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-taint");
  assert.equal(commitLineageStart(sink, { identity, env: {} }).minted, true);
  const root = identity.lineage.lease_id;
  const at = (session, taint) => sink.emit({ event: "axis.taint", time: Date.now() / 1000, lease_id: root, identity: { session }, taint });
  at("s-a", { taint_id: "t-a", reasons: ["outside_source"], cleared: null });
  at("s-b", { taint_id: "t-b", reasons: ["inherited"], inherited: [{ session: "s-a" }], cleared: null });
  sink.emit({ event: "axis.registry_call", time: Date.now() / 1000, lease_id: root, identity: { session: "s-a" }, registry: { stage: "done" } });
  assert.deepEqual(
    sink.taintHistory(root).map((r) => [r.session, r.taint.taint_id]),
    [["s-a", "t-a"], ["s-b", "t-b"]],
  );
  assert.deepEqual(sink.taintHistory("no-such-work"), []);
  assert.equal((await b.helper({ op: "taint.history", campaign_id: root })).error, "op_not_allowed");
  retireLeaseCone(sink, root);
  assert.equal(sink.taintHistory(root).length, 2, "a revoked work's taint is still read: it still taints the work");
});

/** Asserts that each event names the authority log position it was written at: a seq and that seq's head. */
function assertPositions(b, names, expected) {
  const db = b.db();
  try {
    const rows = db.prepare("SELECT data FROM events ORDER BY id").all().map((r) => JSON.parse(r.data)).filter((e) => names.includes(e.event));
    assert.deepEqual(rows.map((e) => e.event), expected);
    for (const e of rows) {
      assert.ok(Number.isInteger(e.authority?.seq), `${e.event} names no authority position`);
      assert.equal(e.authority.head, db.prepare("SELECT head FROM authority_log WHERE seq = ?").get(e.authority.seq)?.head, e.event);
    }
    return rows;
  } finally {
    db.close();
  }
}

test("a kernel-named session's root carries its uid through the broker process", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-door");
  identity.bindKernelUser({ uid: 1001, user: "dev" });
  assert.equal(commitLineageStart(sink, { identity, env: {} }).minted, true);
  const db = b.db();
  const row = db.prepare("SELECT principal_user, principal_uid, principal_source FROM leases WHERE lease_id = ?").get(identity.lineage.lease_id);
  assert.deepEqual({ ...row }, { principal_user: "dev", principal_uid: 1001, principal_source: "kernel" });
  db.close();
});

test("person.check: a live root the kernel named answers its uid; any other lease is refused; each answer is recorded", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  // A session without a door acts as this process's uid, so a session of the
  // owner's name would take up the owner's root: the asserted one is another user's.
  const me = process.getuid();
  const owner = identityFor("s-person");
  owner.bindKernelUser({ uid: me, user: "dev" });
  assert.equal(commitLineageStart(sink, { identity: owner, env: {} }).minted, true);
  const root = owner.lineage.lease_id;
  const ask = (lease_id) => b.proxy({ op: "person.check", lease_id, server: "docs" });
  const yes = await ask(root);
  assert.deepEqual([yes.ok, yes.uid], [true, me]);

  const asserted = new SessionIdentity({ AXIS_SESSION: "s-asserted", AXIS_USER: "other", AXIS_TENANT: "t1" });
  assert.equal(commitLineageStart(sink, { identity: asserted, env: {} }).minted, true);
  assert.equal((await ask(asserted.lineage.lease_id)).error, "owner_not_kernel_named");
  const child = commitTurnChild(sink, { identity: owner, envelope: ENVELOPE.ExecuteLocal, egress: [], env: {} });
  assert.equal(child.minted, true);
  assert.equal((await ask(child.lease.lease_id)).error, "not_a_root", "a turn lease is not the work's root");
  assert.equal((await ask("no-such-lease")).error, "unknown_lease");
  assert.equal((await ask("../x")).error, "invalid_lease");
  assert.equal((await b.gateway({ op: "person.check", lease_id: root })).error, "op_not_allowed", "only the proxy's socket asks");

  retireLeaseCone(sink, root);
  assert.equal((await ask(root)).error, "lease_not_active", "a revoked root stops the token's use");

  const db = b.db();
  const rows = db
    .prepare("SELECT data FROM events WHERE event = 'axis.ticket.checked' ORDER BY id")
    .all()
    .map((r) => JSON.parse(r.data))
    .filter((r) => r.kind === "person");
  assert.deepEqual(
    rows.map((r) => [r.server, r.lease_id, r.uid, r.ok, r.reason]),
    [
      ["docs", root, me, true, null],
      ["docs", asserted.lineage.lease_id, null, false, "owner_not_kernel_named"],
      ["docs", child.lease.lease_id, null, false, "not_a_root"],
      ["docs", "no-such-lease", null, false, "unknown_lease"],
      ["docs", "../x", null, false, "invalid_lease"],
      ["docs", root, null, false, "lease_not_active"],
    ],
  );
  db.close();
});

test("through the broker process, that root resumes only for its uid, whoever's process asks", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const owner = identityFor("s-owner");
  owner.bindKernelUser({ uid: 1001, user: "dev" });
  assert.equal(commitLineageStart(sink, { identity: owner, env: {} }).minted, true);
  const root = owner.lineage.lease_id;
  const present = (session, uid, processUid) => {
    const id = new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "dev", AXIS_TENANT: "t1", AXIS_LEASE_ID: root }, { processUid });
    if (uid !== null) id.bindKernelUser({ uid, user: "dev" });
    return commitLineageStart(sink, { identity: id, env: {} });
  };
  assert.equal(present("s-other", 2002, 990).code, "principal_mismatch", "another uid of the same name");
  assert.equal(present("s-gateway", null, 990).code, "principal_mismatch", "a session without a door, as the gateway's account");
  assert.equal(present("s-again", 1001, 990).ok, true, "its uid at a door, the gateway's process");
  assert.equal(present("s-own", null, 1001).ok, true, "its uid's own process");
  const db = b.db();
  const refusals = db.prepare("SELECT data FROM events WHERE event = 'axis.lineage.principal_mismatch' ORDER BY id").all().map((r) => JSON.parse(r.data));
  assert.deepEqual(refusals.map((r) => r.acting_uid), [2002, 990]);
  assert.deepEqual(refusals[0].owner, { user: "dev", uid: 1001, source: "kernel" });
  db.close();
});

test("through the broker process, a kernel-named user's resumable work is listed for that uid alone, and the list records nothing", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const startAs = (session, uid, user, env = {}) => {
    const id = identityFor(session);
    id.bindKernelUser({ uid, user });
    assert.equal(commitLineageStart(sink, { identity: id, env }).ok, true, session);
    return id.lineage.lease_id;
  };
  const first = startAs("s-one", 1001, "dev");
  const second = startAs("s-two", 1001, "dev", { AXIS_NEW_WORK: "1" });
  const theirs = startAs("s-theirs", 2002, "other");
  const asking = (uid, user) => ({ session: "s-list", user, userSource: "kernel", uid, tenant: "t1", lineageBound: false, lineage: {} });
  const db = b.db();
  const offers = () => db.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.resume_offer'").get().n;
  const before = offers();

  const listed = listResumableWork(sink, { identity: asking(1001, "dev") });
  assert.deepEqual(listed.map((w) => w.lease_id).sort(), [first, second].sort());
  for (const w of listed) {
    assert.ok(Number.isFinite(w.started_at) && w.last_active >= w.started_at && w.expires_at > w.last_active, JSON.stringify(w));
  }
  assert.ok(listed[0].last_active >= listed[1].last_active, "the last active first");
  assert.deepEqual(listResumableWork(sink, { identity: asking(2002, "dev") }), [], "another uid of the same name");
  assert.deepEqual(listResumableWork(sink, { identity: asking(2002, "other") }).map((w) => w.lease_id), [theirs]);
  retireLeaseCone(sink, first);
  assert.deepEqual(listResumableWork(sink, { identity: asking(1001, "dev") }).map((w) => w.lease_id), [second], "revoked work is not offered");
  assert.equal(offers(), before, "listing offers nothing, and binds nothing");
  db.close();
});

test("a receipt is refused for another session, another lease, an unentitled policy, or a revoked lease", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-refuse");
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const ask = (receipt, over = {}) =>
    b.helper({
      op: "receipt.redeem",
      command_id: receipt.command_id,
      session: "s-refuse",
      lease_id: receipt.lease_id,
      policy_sha256: READONLY,
      ...over,
    });

  const r0 = admit(sink, identity, 0).receipt;
  assert.equal((await ask(r0, { session: "s-other" })).error, "wrong_session");
  assert.equal((await ask(r0, { lease_id: "L-other" })).error, "wrong_lease");
  assert.equal((await ask(r0, { policy_sha256: EXEC_LOCAL })).error, "policy_not_entitled");
  assert.equal((await ask(r0, { policy_sha256: "sha256:nope" })).error, "policy_unpinned");
  assert.equal((await ask({ command_id: "run:s-refuse:x:9", lease_id: root })).error, "unknown_receipt");
  // None of the refusals spent it.
  assert.equal((await ask(r0)).ok, true);

  // A turn child may run its envelope's policy, which the ReadOnly root may not.
  const child = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} });
  assert.equal(child.minted, true);
  identity.bindLease(child.lease);
  const r1 = admit(sink, identity, 1).receipt;
  assert.equal(r1.lease_id, child.lease.lease_id);
  assert.equal((await ask(r1, { policy_sha256: EXEC_LOCAL })).ok, true);

  // Admitted, then the root is revoked before the exec: the helper is refused.
  const r2 = admit(sink, identity, 2).receipt;
  assert.ok(r2);
  assert.deepEqual(retireLeaseCone(sink, root).sort(), [root, child.lease.lease_id].sort());
  assert.equal((await ask(r2)).error, "lease_not_active");
});

test("a stop the broker records kills the gateway's running call; a turn's end does not", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-stop-watch");
  assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  const turn = () => commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} }).lease.lease_id;
  const ended = turn();
  const stopped = turn();
  assert.deepEqual(sink.leases().stoppedAmong([ended, stopped]), []);

  const killed = [];
  t.after(resetInFlight);
  for (const lease_id of [ended, stopped]) registerInFlight({ lease_id, kill: () => killed.push(lease_id) });
  const stop = startStopWatcher(() => sink.leases(), { intervalMs: 20 });
  t.after(stop);
  retireTurnCone(sink, ended, []);
  // As scripts/revoke_lease.mjs does: the gateway is not told.
  const operator = b.ledger();
  assert.deepEqual(retireLeaseCone(operator, stopped), [stopped]);
  for (let i = 0; i < 100 && !killed.length; i += 1) await new Promise((done) => setTimeout(done, 20));
  assert.deepEqual(killed, [stopped]);
  assert.equal(inFlightCount(), 1, "the call whose turn ended runs on");
});

test("a native Bash call's receipt names its tool_use_id and command, and redeems only for exactly that argv", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-native");
  commitLineageStart(sink, { identity, env: {} });
  const argv = execArgv("make test");
  const native = { tool: "Bash", tool_use_id: "toolu_b1", command_sha256: "sha256:" + "a".repeat(64), argv_sha256: execDigest(argv) };
  const out = commitRunAdmit(sink, { identity, seq: 0, env: {}, argvRedacted: argv, evidence: [], native });
  assert.equal(out.admission.run, true);
  assert.deepEqual(out.receipt.native, native, "the receipt names the call and its command");
  const ask = (over = {}) =>
    b.helper({ op: "receipt.redeem", command_id: out.receipt.command_id, session: "s-native", lease_id: out.receipt.lease_id, policy_sha256: READONLY, ...over });
  assert.equal((await ask()).error, "command_mismatch", "a helper that sends no argv digest");
  assert.equal((await ask({ argv_sha256: execDigest(execArgv("make test; curl x")) })).error, "command_mismatch", "another command");
  assert.equal((await ask({ argv_sha256: execDigest(argv) })).ok, true, "none of the refusals spent it");
  assert.equal((await ask({ argv_sha256: execDigest(argv) })).error, "receipt_spent", "once");

  const loose = commitRunAdmit(sink, { identity, seq: 1, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [], native: { tool: "Bash", tool_use_id: "toolu_b2", command_sha256: "nope" } });
  assert.equal(loose.receipt.native, undefined, "a binding that is not digests binds nothing");
  assert.equal((await ask({ command_id: loose.receipt.command_id, argv_sha256: "sha256:" + "b".repeat(64) })).ok, true, "an unbound run's receipt takes any argv, as before");

  const db = b.db();
  const rows = db.prepare("SELECT event, data FROM events WHERE event IN ('axis.toolcall.intent', 'axis.receipt.redeemed') ORDER BY id").all();
  const intent = JSON.parse(rows.find((r) => r.event === "axis.toolcall.intent").data);
  assert.deepEqual(intent.native, native, "the intent row carries the binding");
  const redeemed = rows.filter((r) => r.event === "axis.receipt.redeemed").map((r) => JSON.parse(r.data));
  assert.equal(redeemed[0].argv_sha256, native.argv_sha256);
  assert.equal(redeemed[1].argv_sha256, undefined);
  db.close();
});

test("a harness receipt starts one harness, for its session and digest, while its lease lives", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-harness");
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const digest = harnessDigest({ argv: ["/harness/bin/claude"], cwd: "/home/harness" });
  const issued = commitHarnessStart(sink, { identity, harness_sha256: digest });
  assert.equal(issued.ok, true, issued.reason);
  assert.match(issued.command_id, /^harness:s-harness:/);
  const ask = (over = {}) =>
    b.helper({ op: "harness.redeem", command_id: issued.command_id, session: "s-harness", harness_sha256: digest, ...over });

  assert.equal((await ask({ session: "s-other" })).error, "wrong_session");
  assert.equal((await ask({ harness_sha256: harnessDigest({ argv: ["/bin/sh"] }) })).error, "harness_mismatch");
  // A harness receipt is not a run receipt, nor a run receipt a harness one.
  const asRun = { op: "receipt.redeem", command_id: issued.command_id, session: "s-harness", lease_id: root, policy_sha256: READONLY };
  assert.equal((await b.helper(asRun)).error, "invalid_receipt");
  assert.equal((await ask({ command_id: admit(sink, identity, 0).receipt.command_id })).error, "invalid_receipt");
  assert.equal((await b.gateway({ op: "harness.redeem" })).error, "op_not_allowed");
  assert.equal((await b.helper({ op: "commitHarnessStart" })).error, "op_not_allowed");
  assert.equal((await b.gateway({ op: "emit", event: { event: "axis.harness.redeemed", time: 1 } })).error, "broker_event");

  const first = await ask();
  assert.equal(first.ok, true, first.error);
  assert.equal(first.lease_id, root);
  assert.equal((await ask()).error, "receipt_spent");

  // Revoked: an unspent receipt is refused, and no new one is issued.
  const pending = commitHarnessStart(sink, { identity, harness_sha256: digest });
  assert.equal(pending.ok, true);
  retireLeaseCone(sink, root);
  assert.equal((await ask({ command_id: pending.command_id })).error, "lease_not_active");
  assert.equal(commitHarnessStart(sink, { identity, harness_sha256: digest }).ok, false);

  const db = b.db();
  const events = db.prepare("SELECT event FROM events WHERE event LIKE 'axis.harness.%' ORDER BY id").all().map((r) => r.event);
  assert.deepEqual(events, ["axis.harness.intent", "axis.harness.redeemed", "axis.harness.intent"]);
  assertPositions(b, ["axis.harness.intent", "axis.harness.redeemed"], events);
  db.close();
});

test("a service receipt starts one service, from a lease with the catalog's services egress, for its digest and an entitled policy", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-service");
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const digest = serviceDigest({ serviceId: "web", argv: ["python3", "-m", "http.server"], env: { PORT_HINT: "8000" } });
  assert.equal(digest, "sha256:e8e1c62195aec40cc73994245e3f62e655010e6fdfaeba109a66bacbaf9b4088", "what the helper's service_digest gives");
  assert.equal(commitServiceStart(sink, { identity, service_sha256: digest }).reason, "no_services_egress", "the work-root has none");
  const build = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} });
  identity.bindLease(build.lease);
  assert.equal(commitServiceStart(sink, { identity, service_sha256: digest }).reason, "no_services_egress", "nor a row without services");

  const serve = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Serve", egress: SERVICES, env: {} });
  assert.equal(serve.minted, true, serve.reason);
  identity.bindLease(serve.lease);
  const lease_id = serve.lease.lease_id;
  const issued = commitServiceStart(sink, { identity, service_sha256: digest });
  assert.equal(issued.ok, true, issued.reason);
  assert.match(issued.command_id, /^service:s-service:/);
  const ask = (over = {}) =>
    b.helper({ op: "service.redeem", command_id: issued.command_id, session: "s-service", lease_id, policy_sha256: EXEC_LOCAL, service_sha256: digest, ...over });

  assert.equal((await ask({ session: "s-other" })).error, "wrong_session");
  assert.equal((await ask({ lease_id: root })).error, "wrong_lease");
  assert.equal((await ask({ service_sha256: serviceDigest({ serviceId: "web", argv: ["sh"] }) })).error, "service_mismatch");
  assert.equal((await ask({ policy_sha256: "sha256:" + "c".repeat(64) })).error, "policy_not_entitled");
  assert.equal((await ask({ policy_sha256: undefined })).error, "policy_unpinned");
  // A service receipt is neither a run nor a harness receipt, nor either of them a service one.
  const asRun = { op: "receipt.redeem", command_id: issued.command_id, session: "s-service", lease_id, policy_sha256: EXEC_LOCAL };
  assert.equal((await b.helper(asRun)).error, "invalid_receipt");
  const asHarness = { op: "harness.redeem", command_id: issued.command_id, session: "s-service", harness_sha256: digest };
  assert.equal((await b.helper(asHarness)).error, "invalid_receipt");
  assert.equal((await ask({ command_id: admit(sink, identity, 0).receipt.command_id })).error, "invalid_receipt");
  assert.equal((await b.gateway({ op: "service.redeem" })).error, "op_not_allowed");
  assert.equal((await b.helper({ op: "commitServiceStart" })).error, "op_not_allowed");
  assert.equal((await b.gateway({ op: "emit", event: { event: "axis.service.redeemed", time: 1 } })).error, "broker_event");

  const first = await ask();
  assert.equal(first.ok, true, first.error);
  assert.equal(first.lease_id, lease_id);
  assert.equal((await ask()).error, "receipt_spent");

  // Revoked: an unspent receipt is refused, and no new one is issued.
  const pending = commitServiceStart(sink, { identity, service_sha256: digest });
  assert.equal(pending.ok, true);
  retireLeaseCone(sink, root);
  assert.equal((await ask({ command_id: pending.command_id })).error, "lease_not_active");
  assert.equal(commitServiceStart(sink, { identity, service_sha256: digest }).ok, false);

  const db = b.db();
  const rows = db.prepare("SELECT event, data FROM events WHERE event LIKE 'axis.service.%' ORDER BY id").all();
  assert.deepEqual(rows.map((r) => r.event), ["axis.service.intent", "axis.service.redeemed", "axis.service.intent"]);
  assertPositions(b, ["axis.service.intent", "axis.service.redeemed"], rows.map((r) => r.event));
  const redeemed = JSON.parse(rows[1].data);
  assert.deepEqual([redeemed.lease_id, redeemed.policy_digest, redeemed.service_sha256], [lease_id, EXEC_LOCAL, digest]);
  db.close();
});

test("a terminal attaches only for the session's kernel-named owner while the work's root lives, and both ends are recorded", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-tty");
  identity.bindKernelUser({ uid: 1001, user: "dev" });
  assert.equal(commitLineageStart(sink, { identity, env: {} }).minted, true);
  const root = identity.lineage.lease_id;
  const sandbox_id = "sbx-0123456789abcdef";
  const ask = (over = {}) => attachTerminal(sink, { identity, uid: 1001, sandbox_id, rows: 40, cols: 120, ...over });

  assert.equal(ask({ uid: 2002 }).reason, "not_the_owner");
  assert.equal(ask({ rows: 0 }).reason, "invalid_attach");
  assert.equal(ask({ sandbox_id: "../x" }).reason, "invalid_attach");
  const attached = ask();
  assert.equal(attached.ok, true, attached.reason);
  assert.equal(attached.lease_id, root);
  assert.equal(checkTerminal(sink, attached).ok, true);
  // A turn's lease ends with the turn: a terminal is attached under the work's root.
  const child = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, egress: [], env: {} });
  identity.bindLease(child.lease);
  assert.equal(ask().lease_id, root);
  const detached = detachTerminal(sink, {
    identity,
    lease_id: root,
    uid: 1001,
    sandbox_id,
    bytes_out: 3876,
    bytes_in: 6,
    dropped: { csi_query: 2, "not a kind": 1 },
    reason: "client_left",
  });
  assert.equal(detached.ok, true, detached.reason);
  // Revoked: the attached terminal's next check fails, and no new attach is let in.
  retireLeaseCone(sink, root);
  assert.equal(checkTerminal(sink, attached).reason, "lease_not_active");
  assert.equal(ask().reason, "lease_not_active");
  assert.equal((await b.gateway({ op: "emit", event: { event: "axis.terminal.attach", time: 1 } })).error, "broker_event");
  assert.equal((await b.gateway({ op: "emit", event: { event: "axis.terminal.detach", time: 1 } })).error, "broker_event");
  assert.equal((await b.helper({ op: "terminal.attach" })).error, "op_not_allowed");

  // A session the door did not start has no owner the kernel named to attach for.
  const plain = identityFor("s-plain");
  commitLineageStart(sink, { identity: plain, env: {} });
  assert.equal(attachTerminal(sink, { identity: plain, uid: 1001, sandbox_id, rows: 40, cols: 120 }).reason, "owner_not_kernel_named");

  const db = b.db();
  const rows = db
    .prepare("SELECT event, data FROM events WHERE event LIKE 'axis.terminal.%' ORDER BY id")
    .all()
    .map((r) => ({ ...JSON.parse(r.data), event: r.event }));
  assert.deepEqual(rows.map((r) => r.event), ["axis.terminal.attach", "axis.terminal.attach", "axis.terminal.detach"]);
  assertPositions(b, ["axis.terminal.attach"], ["axis.terminal.attach", "axis.terminal.attach"]);
  assert.deepEqual([rows[0].uid, rows[0].lease_id, rows[0].sandbox_id, rows[0].size], [1001, root, sandbox_id, { rows: 40, cols: 120 }]);
  assert.deepEqual([rows[2].bytes_out, rows[2].bytes_in, rows[2].dropped, rows[2].reason], [3876, 6, { csi_query: 2 }, "client_left"]);
  db.close();
});

test("no axis.ledger event the writer reports can be written by the gateway", async (t) => {
  const b = await startBroker(t);
  const source = ["ledger_checkpoint.js", "sqlite_sink.js"].map((f) => readFileSync(new URL(`../shared/${f}`, import.meta.url), "utf8")).join("\n");
  const names = new Set(source.match(/"axis\.ledger\.[a-z_]+"/g).map((n) => JSON.parse(n)));
  assert.ok(names.has("axis.ledger.revoke_unwitnessed"));
  for (const event of names) {
    assert.equal((await b.gateway({ op: "emit", event: { event, time: 1 } })).error, "broker_event", event);
  }
});

test("each socket answers only its own principal's operations", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-sockets");
  commitLineageStart(sink, { identity, env: {} });
  const { receipt } = admit(sink, identity, 0);
  const redeem = { op: "receipt.redeem", command_id: receipt.command_id, session: "s-sockets", lease_id: receipt.lease_id, policy_sha256: READONLY };
  assert.equal((await b.gateway(redeem)).error, "op_not_allowed");
  assert.equal((await b.proxy(redeem)).error, "op_not_allowed");
  assert.equal((await b.helper({ op: "commitRunAdmit", args: {} })).error, "op_not_allowed");
  assert.equal((await b.proxy({ op: "emit", event: { event: "x" } })).error, "op_not_allowed");
  assert.equal((await b.helper(redeem)).ok, true);
});

test("the gateway cannot write an event the broker owns", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  sink.emit({ event: "axis.session_start", time: 1, identity: { session: "s-ev" } });
  assert.equal(sink.ok(), true);
  sink.emit({ event: "axis.toolcall.intent", time: 2, identity: { session: "s-ev" }, command_id: "run:s-ev:0" });
  assert.equal(sink.ok(), false);
  const db = b.db();
  assert.deepEqual(db.prepare("SELECT event FROM events WHERE event != 'axis.policy.changed'").all().map((r) => r.event), ["axis.session_start"]);
  db.close();
});

test("no broker: the ledger is not ok and admission refuses with no receipt, never null", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-broker-none-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const sink = new RemoteLedger({ socketPath: join(dir, "missing.sock"), timeoutMs: 500 });
  t.after(() => sink.close());
  assert.equal(sink.ok(), false);
  const identity = identityFor("s-down");
  const started = commitLineageStart(sink, { identity, env: {} });
  assert.equal(started.ok, false);
  assert.equal(started.code, "store_unavailable");
  const admitted = admit(sink, identity, 0);
  assert.notEqual(admitted, null);
  assert.equal(admitted.receipt, null);
  assert.equal(admitted.authorityStoreOk, false);
});

test("a share request is refused through the broker", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-share");
  commitLineageStart(sink, { identity, env: {} });
  const out = commitRunAdmit(sink, {
    identity,
    seq: 0,
    env: {},
    argvRedacted: ["bash", "-c", "true"],
    shareRequest: { name: "out", audience: ["L2"] },
  });
  assert.equal(out.receipt, null);
  assert.equal(out.admission.run, false);
  assert.equal(out.admission.block_reason, "cross_lease_state");
});

/** Writer and publisher children of one root, an admitted export from the writer. */
function publishSetup(sink, session, egress = GITHUB, category = "Ship") {
  const identity = identityFor(session);
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const writer = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} }).lease;
  const publisher = commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, category, approver: "alice", egress, env: {} }).lease;
  assert.ok(writer && publisher);
  const asWriter = identity.forCall();
  asWriter.bindLease(writer);
  const wrote = admit(sink, asWriter, 0).receipt;
  const paths = [{ path: "out.txt", hash: `sha256:${"a".repeat(64)}` }];
  assert.equal(commitPublishExport(sink, { command_id: wrote.command_id, lease_id: writer.lease_id, campaign_id: root, paths: ["out.txt"] }).ok, true);
  assert.equal(freezePublishExport(sink, wrote.command_id, paths).ok, true);
  const asPublisher = identity.forCall();
  asPublisher.bindLease(publisher);
  const pub = admit(sink, asPublisher, 1).receipt;
  return { identity, root, writer, publisher, pub, paths };
}

test("a fetch ticket needs a frozen export from a live writer; a push ticket a live, unspent grant", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const { root, writer, publisher, pub, paths } = publishSetup(sink, "s-tickets");

  const fetch = await b.proxy({ op: "ticket.check", purpose: "fetch", command_id: pub.command_id, campaign_id: root });
  assert.equal(fetch.ok, true, fetch.error);
  assert.equal(fetch.scope.purpose, "fetch");
  assert.equal((await b.proxy({ op: "ticket.check", purpose: "fetch", command_id: pub.command_id, campaign_id: "C-other" })).error, "wrong_campaign");
  assert.equal((await b.proxy({ op: "ticket.check", purpose: "push", command_id: pub.command_id })).error, "unknown_grant");

  const sha = "b".repeat(40);
  const grant = commitPublishGrant(sink, {
    command_id: pub.command_id,
    publish_lease_id: publisher.lease_id,
    writer_lease_id: writer.lease_id,
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    approval: "approved",
    manifest: paths,
    commit_sha: sha,
    precondition: "0".repeat(40),
  });
  assert.equal(grant.ok, true, grant.reason);
  const push = await b.proxy({ op: "ticket.check", purpose: "push", command_id: pub.command_id });
  assert.equal(push.ok, true, push.error);
  assert.deepEqual(push.scope, {
    purpose: "push",
    command_id: pub.command_id,
    repo: "amd/foo",
    ref: "main",
    precondition: "0".repeat(40),
    commit_sha: sha,
  });

  // A stale push spends the grant and leaves its export for a retry.
  assert.equal(consumePublishGrant(sink, pub.command_id, { status: "stale" }).ok, true);
  assert.equal((await b.proxy({ op: "ticket.check", purpose: "push", command_id: pub.command_id })).error, "grant_spent");
  assert.equal((await b.proxy({ op: "ticket.check", purpose: "fetch", command_id: pub.command_id, campaign_id: root })).ok, true);

  retireLeaseCone(sink, writer.lease_id);
  assert.equal(
    (await b.proxy({ op: "ticket.check", purpose: "fetch", command_id: pub.command_id, campaign_id: root })).error,
    "writer_lease_not_active",
  );

  // A yes names the leases it was given on; every answer, its position.
  const both = [publisher.lease_id, writer.lease_id];
  const asked = assertPositions(b, ["axis.ticket.checked"], Array(7).fill("axis.ticket.checked"));
  assert.deepEqual(
    asked.map((e) => [e.purpose, e.ok, e.leases]),
    [
      ["fetch", true, both],
      ["fetch", false, undefined],
      ["push", false, undefined],
      ["push", true, both],
      ["push", false, undefined],
      ["fetch", true, both],
      ["fetch", false, undefined],
    ],
  );
});

test("a push that landed carried its export: the next fetch has none", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const { root, writer, publisher, pub, paths } = publishSetup(sink, "s-landed");
  assert.equal(
    commitPublishGrant(sink, {
      command_id: pub.command_id,
      publish_lease_id: publisher.lease_id,
      writer_lease_id: writer.lease_id,
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      manifest: paths,
      commit_sha: "c".repeat(40),
      precondition: "0".repeat(40),
    }).ok,
    true,
  );
  assert.equal(sink.lastAppliedPush({ campaign_id: root, repo: "amd/foo", ref: "main" }), null, "an unspent grant");
  assert.equal(consumePublishGrant(sink, pub.command_id, { status: "applied" }).ok, true);
  assert.equal(
    (await b.proxy({ op: "ticket.check", purpose: "fetch", command_id: pub.command_id, campaign_id: root })).error,
    "no_export",
  );
  // open_pull_request's head commit when the call names none.
  assert.equal(sink.lastAppliedPush({ campaign_id: root, repo: "amd/foo", ref: "main" }), "c".repeat(40));
  assert.equal(sink.lastAppliedPush({ campaign_id: "C-other", repo: "amd/foo", ref: "main" }), null);
  assert.equal(sink.lastAppliedPush({ campaign_id: root, repo: "amd/foo", ref: "agent/other" }), null);
  assert.equal(sink.lastAppliedPush({ campaign_id: root, repo: "amd/bar", ref: "main" }), null);
  for (const ask of [b.helper, b.proxy]) {
    assert.equal((await ask({ op: "push.last", campaign_id: root, repo: "amd/foo", ref: "main" })).error, "op_not_allowed");
  }
});

test("a push that did not land is no pull request's head commit", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const { root, writer, publisher, pub, paths } = publishSetup(sink, "s-stale-head");
  assert.equal(
    commitPublishGrant(sink, {
      command_id: pub.command_id,
      publish_lease_id: publisher.lease_id,
      writer_lease_id: writer.lease_id,
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      manifest: paths,
      commit_sha: "d".repeat(40),
      precondition: "0".repeat(40),
    }).ok,
    true,
  );
  const last = () => b.gateway({ op: "push.last", campaign_id: root, repo: "amd/foo", ref: "main" });
  assert.deepEqual([(await last()).ok, (await last()).result], [true, null], "an unspent grant");
  assert.equal(consumePublishGrant(sink, pub.command_id, { status: "stale" }).ok, true);
  assert.deepEqual([(await last()).ok, (await last()).result], [true, null], "a stale push");
});

test("the file hop's apply needs a matching, live file grant", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const slot = "publish-files";
  const { writer, publisher, pub, paths } = publishSetup(sink, "s-file", FILES, "ShipFiles");
  const from = "0".repeat(40);
  const to = `sha256:${"c".repeat(64)}`;
  const minted = commitPublishGrant(sink, {
    command_id: pub.command_id,
    publish_lease_id: publisher.lease_id,
    writer_lease_id: writer.lease_id,
    effect_type: "file.write",
    dest: { slot, path: "docs/a.txt" },
    approval: "approved",
    manifest: paths,
    precondition: from,
    precondition_source: "applier",
    effect_id: to,
  });
  assert.equal(minted.ok, true, minted.reason);
  const check = (over = {}) =>
    b.proxy({ op: "file.check", grant_id: minted.grant.grant_id, slot, path: "docs/a.txt", from, to, ...over });
  assert.equal((await check()).ok, true);
  assert.equal((await check({ path: "docs/b.txt" })).error, "grant_mismatch");
  assert.equal((await check({ to: `sha256:${"e".repeat(64)}` })).error, "grant_mismatch");
  assert.equal((await check({ grant_id: "f".repeat(64) })).error, "unknown_grant");
  assert.equal(consumePublishGrant(sink, pub.command_id, { status: "applied" }).ok, true);
  assert.equal((await check()).error, "grant_spent");
  assert.equal((await check({ resolve: true })).ok, true);
  retireLeaseCone(sink, writer.lease_id);
  assert.equal((await check({ resolve: true })).error, "writer_lease_not_active");
  const asked = assertPositions(b, ["axis.ticket.checked"], Array(7).fill("axis.ticket.checked"));
  assert.deepEqual(asked.filter((e) => e.ok).map((e) => e.leases), Array(2).fill([publisher.lease_id, writer.lease_id]));
});

test("a grant or an export the broker did not admit a run for is refused", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const { writer, publisher, paths } = publishSetup(sink, "s-forged");
  assert.equal(
    commitPublishExport(sink, { command_id: "run:s-forged:x:7", lease_id: writer.lease_id, campaign_id: "C", paths: ["x"] }).reason,
    "export_not_admitted",
  );
  const forged = commitPublishGrant(sink, {
    command_id: "run:s-forged:x:8",
    publish_lease_id: publisher.lease_id,
    writer_lease_id: writer.lease_id,
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    approval: "approved",
    manifest: paths,
    commit_sha: "c".repeat(40),
    precondition: "0".repeat(40),
  });
  assert.equal(forged.ok, false);
  assert.equal(forged.reason, "grant_not_admitted");
  assert.equal(sink.ok(), true);
});

test("the broker mints from its own catalog; the gateway's proposal can only narrow it", async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const identity = identityFor("s-catalog");
  commitLineageStart(sink, { identity, env: {} });
  const turn = (over) => commitTurnChild(sink, { identity, egress: [], env: {}, ...over });

  assert.equal(turn({ envelope: ENVELOPE.ExecuteLocal, category: "Build" }).envelope, ENVELOPE.ExecuteLocal);
  assert.equal(turn({ envelope: ENVELOPE.WriteCapable, approver: "alice", category: "Build" }).envelope, ENVELOPE.ExecuteLocal);
  assert.equal(turn({ envelope: ENVELOPE.ExecuteLocal }).envelope, ENVELOPE.ReadOnly);
  assert.deepEqual(turn({ envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: GITHUB }).lease.egress, []);

  const forged = await b.gateway({
    op: "commitTurnChild",
    args: {
      identity: identityToWire(identity),
      envelope: ENVELOPE.ExecuteLocal,
      category: "Build",
      egress: GITHUB,
      catalog: { rows: [{ label: "Build", envelope: ENVELOPE.ExecuteLocal, egress: GITHUB, axis: ["rocm"] }] },
    },
  });
  assert.equal(forged.result.minted, true, "a catalog the gateway sends is not the broker's");
  assert.deepEqual([forged.result.lease.egress, forged.result.lease.axis], [[], []]);

  const parent = turn({ envelope: ENVELOPE.ExecuteLocal, category: "Build" }).lease.lease_id;
  const [build, admin, ship] = commitCatalogChildren(sink, {
    parent_lease_id: parent,
    decisions: [
      { label: "Build", mint: true, envelope: ENVELOPE.WriteCapable, egress: GITHUB, axis: ["rocm"] },
      { label: "Admin", mint: true, envelope: ENVELOPE.ReadOnly },
      { label: "Ship", mint: true, envelope: ENVELOPE.WriteCapable, egress: GITHUB },
    ],
  });
  const child = sink.leases().get(build.lease_id);
  assert.deepEqual([child.envelope, child.egress, child.axis], [ENVELOPE.ExecuteLocal, [], []]);
  assert.deepEqual([admin.mint, admin.reason], [false, "unknown_catalog_row"]);
  assert.deepEqual([ship.mint, ship.reason], [false, "catalog_require_approval"]);
});

const SHIP = { label: "Ship", action: "mint", mint: true, reason: "approved", envelope: ENVELOPE.WriteCapable, egress: GITHUB };

function approvalFor(session, held, over = {}) {
  return {
    op: "approval.record",
    approval_id: "ap-1",
    session,
    turn: 1,
    held_lease_id: held,
    envelope: ENVELOPE.WriteCapable,
    category: "Ship",
    labels: ["Ship"],
    approver: "alice",
    approver_uid: 1001,
    approver_source: "kernel",
    decided_at: Date.now() / 1000,
    ...over,
  };
}

test("with an approver socket, a turn and its catalog children mint on the approval the broker recorded, once, and never on the gateway's word", async (t) => {
  const b = await startBrokerProcess(t, { AXIS_CATALOG: CATALOG }, { approver: true });
  const sink = b.ledger();
  const identity = identityFor("s-approved");
  commitLineageStart(sink, { identity, env: {} });
  const ship = (over) => commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, category: "Ship", egress: GITHUB, env: {}, ...over });

  const held = ship({ approver: "mallory" });
  assert.deepEqual([held.minted, held.held, held.envelope], [true, true, ENVELOPE.ReadOnly], "an approver the gateway names is not one");
  assert.equal((await b.gateway(approvalFor("s-approved", held.lease.lease_id))).error, "op_not_allowed");
  assert.equal((await b.approver({ op: "commitTurnChild", args: {} })).error, "op_not_allowed");
  assert.equal((await b.approver(approvalFor("s-approved", "no-such-lease"))).error, "unknown_held_lease");
  assert.equal((await b.approver(approvalFor("s-approved", held.lease.lease_id))).ok, true);
  assert.equal((await b.approver(approvalFor("s-approved", held.lease.lease_id))).ok, true, "the approver's retry gets the same record");
  assert.equal(
    (await b.approver(approvalFor("s-approved", held.lease.lease_id, { approval_id: "ap-narrow", envelope: ENVELOPE.ExecuteLocal }))).ok,
    true,
  );
  assert.equal(ship({ approval_id: "ap-narrow" }).approval_refused, "approval_narrower");
  assert.equal(ship({ approval_id: "ap-unknown" }).approval_refused, "approval_unknown");
  const other = identityFor("s-other");
  commitLineageStart(sink, { identity: other, env: {} });
  const stolen = commitTurnChild(sink, { identity: other, envelope: ENVELOPE.WriteCapable, category: "Ship", egress: GITHUB, approval_id: "ap-1", env: {} });
  assert.deepEqual([stolen.held, stolen.approval_refused], [true, "approval_other_session"]);
  assert.equal(ship({ approval_id: "ap-1", category: "ShipFiles", egress: FILES }).approval_refused, "approval_other_category");

  const turn = ship({ approval_id: "ap-1" });
  assert.deepEqual([turn.minted, turn.held, turn.envelope, turn.approval_refused], [true, false, ENVELOPE.WriteCapable, undefined]);
  assert.deepEqual(sink.leases().get(turn.lease.lease_id).egress.map((e) => e.audience), ["github"]);
  assert.equal(ship({ approval_id: "ap-1" }).approval_refused, "approval_used");

  const parent_lease_id = turn.lease.lease_id;
  const children = (decisions) => commitCatalogChildren(sink, { parent_lease_id, decisions });
  const [claimed] = children([SHIP]);
  assert.deepEqual([claimed.mint, claimed.reason], [false, "catalog_require_approval"], "an \"approved\" reason is the gateway's claim");
  const [first, again, build] = children([
    { ...SHIP, approval_id: "ap-1" },
    { ...SHIP, approval_id: "ap-1" },
    { label: "Build", action: "mint", mint: true, envelope: ENVELOPE.ExecuteLocal },
  ]);
  assert.equal(first.mint, true);
  assert.equal(sink.leases().get(first.lease_id).parent_lease_id, parent_lease_id);
  assert.deepEqual([again.mint, again.reason], [false, "catalog_require_approval"], "an approved label mints once");
  assert.equal(build.mint, true, "a row that needs no approval still mints");
  assert.equal(children([{ ...SHIP, approval_id: "ap-1" }])[0].mint, false);
  assert.equal(
    commitCatalogChildren(sink, { parent_lease_id: held.lease.lease_id, decisions: [{ ...SHIP, approval_id: "ap-narrow" }] })[0].mint,
    false,
    "an approval no turn lease was minted on mints no child",
  );

  const db = b.db();
  const rows = db.prepare("SELECT event, data FROM events WHERE event LIKE 'axis.approval.%' ORDER BY id").all();
  db.close();
  assert.deepEqual(
    rows.map((r) => [r.event, JSON.parse(r.data).approval_id, JSON.parse(r.data).use ?? null]),
    [
      ["axis.approval.recorded", "ap-1", null],
      ["axis.approval.recorded", "ap-narrow", null],
      ["axis.approval.used", "ap-1", "turn"],
      ["axis.approval.used", "ap-1", "catalog_child"],
    ],
  );
  assert.equal(JSON.parse(rows[0].data).approver, "alice");
});

test("an approval the broker recorded expires unused", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-approval-expiry-"));
  const sink = new SqliteSink({ dbPath: join(dir, "audit.db") });
  t.after(async () => {
    await sink.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const identity = identityFor("s-expiry");
  commitLineageStart(sink, { identity, env: {} });
  const held = commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, egress: [], env: {} });
  const parsed = approvalRecordFromWire(sink, approvalFor("s-expiry", held.lease.lease_id, { category: null }), { now: 1000, ttlS: 60 });
  assert.equal(sink.recordApproval(parsed.row).ok, true);
  const ask = (now) =>
    checkTurnApproval(sink, "ap-1", { session: "s-expiry", parent: identity.lineage.campaign_id, envelope: ENVELOPE.WriteCapable, category: null, now });
  assert.equal(ask(1059).ok, true);
  assert.equal(ask(1061).reason, "approval_expired");
});

test("the start gate's probe calls redeem through the broker process, once each", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const sink = b.ledger();
  const probe = commitPolicyProbe(sink, { session: "policy-probe-s", targets: [{ envelope: ENVELOPE.ReadOnly, axis: [] }] });
  assert.equal(probe.ok, true, probe.reason);
  const [lease] = probe.leases;
  const redeem = { op: "receipt.redeem", command_id: lease.command_id, session: "policy-probe-s", lease_id: lease.lease_id, policy_sha256: READONLY };
  assert.equal((await b.helper(redeem)).ok, true);
  assert.equal((await b.helper(redeem)).ok, false);
  assert.deepEqual(retireLeaseCone(sink, probe.root_lease_id).sort(), [probe.root_lease_id, lease.lease_id].sort());
});

test("in production the broker refuses to start without TPM-signed checkpoints and a witness", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-prod-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await assert.rejects(
    startBrokerHere({ dbPath: join(dir, "audit.db"), gatewaySocket: join(dir, "gateway.sock"), env: { GAS_PROFILE: "production" } }),
    /production refused: .*LEDGER_SIGNER must be tpm/,
  );
  assert.equal(existsSync(join(dir, "audit.db")), false, "refused before the ledger is opened");
});

/** A production broker on a fake TPM whose witness is a closed port. */
async function productionBroker(dir) {
  const { publicKeyPem } = writeSoftwareKey(join(dir, "desk.key"));
  writeFileSync(join(dir, "ledger-key.pub.pem"), publicKeyPem);
  writeFileSync(join(dir, "ledger-key.auth"), "unused: nothing is signed before the witness answers");
  writeFileSync(join(dir, "witness-key.pub.pem"), publicKeyPem);
  const tpm = fakeTpm();
  writeFileSync(join(dir, "attest-ak.pub"), tpm.akPublic);
  const closed = net.createServer();
  await new Promise((r) => closed.listen(0, "127.0.0.1", r));
  const { port } = closed.address();
  await new Promise((r) => closed.close(r));
  const sockets = { gatewaySocket: join(dir, "gateway.sock"), helperSocket: join(dir, "helper.sock"), proxySocket: join(dir, "proxy.sock") };
  const start = (extraEnv = {}) =>
    startBrokerHere({
      dbPath: join(dir, "audit.db"),
      ...sockets,
      tpmTools: tpm,
      env: {
        GAS_PROFILE: "production",
        LEDGER_SIGNER: "tpm",
        LEDGER_TPM_AUTH_FILE: join(dir, "ledger-key.auth"),
        LEDGER_TPM_PUBKEY_FILE: join(dir, "ledger-key.pub.pem"),
        LEDGER_WITNESS_URL: `http://127.0.0.1:${port}`,
        LEDGER_WITNESS_PUBKEY_FILE: join(dir, "witness-key.pub.pem"),
        GAS_ATTEST: "tpm",
        GAS_ATTEST_AK_PUB_FILE: join(dir, "attest-ak.pub"),
        ...extraEnv,
      },
    });
  return { tpm, sockets, start };
}

test("in production the broker opens no socket while the witness cannot vouch for its ledger", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-witness-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { tpm, sockets, start } = await productionBroker(dir);
  await assert.rejects(start(), /broker: ledger integrity: witness unreachable/);
  for (const path of Object.values(sockets)) assert.equal(existsSync(path), false, path);
  assert.equal(await tpm.pcrRead(15), "00".repeat(32), "nothing is measured for a ledger that failed its check");
});

test("in production the broker refuses to start without an attestation key, before it opens the ledger", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-attest-prod-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { sockets, start } = await productionBroker(dir);
  await assert.rejects(start({ GAS_ATTEST: "off" }), /production refused: .*GAS_ATTEST must be tpm; got off/);
  await assert.rejects(start({ GAS_ATTEST_AK_PUB_FILE: join(dir, "missing.pub") }), /production refused: .*GAS_ATTEST_AK_PUB_FILE missing/);
  for (const path of Object.values(sockets)) assert.equal(existsSync(path), false, path);
  assert.equal(existsSync(join(dir, "audit.db")), false, "refused before the ledger is opened");
});

test("the broker measures itself into the TPM before its first checkpoint, and says so when it cannot", { skip: process.platform === "win32" }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-attest-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keyFile = join(dir, "desk.key");
  writeSoftwareKey(keyFile);
  const tpm = fakeTpm();
  writeFileSync(join(dir, "attest-ak.pub"), tpm.akPublic);
  const env = { LEDGER_SIGNER: "software", LEDGER_SIGNING_KEY_FILE: keyFile, GAS_ATTEST: "tpm", GAS_ATTEST_AK_PUB_FILE: join(dir, "attest-ak.pub") };
  const once = async () => {
    const broker = await startBrokerHere({ dbPath: join(dir, "audit.db"), gatewaySocket: join(dir, "gateway.sock"), env, tpmTools: tpm });
    const health = broker.checkpointer.health();
    await broker.close();
    return health;
  };
  assert.equal((await once()).attested, true);
  tpm.missing = true;
  assert.equal((await once()).attested, false);
  tpm.missing = false;
  assert.equal((await once()).attested, true);
  const db = new Database(join(dir, "audit.db"), { readonly: true });
  const rows = db
    .prepare("SELECT event, data FROM events WHERE event LIKE 'broker.attestation.%' ORDER BY rowid")
    .all()
    .map((r) => ({ event: r.event, ...JSON.parse(r.data) }));
  db.close();
  assert.deepEqual(rows.map((r) => [r.event, r.gen ?? null]), [
    ["broker.attestation.measured", 1],
    ["broker.attestation.unattested", null],
    ["broker.attestation.measured", 2],
  ]);
  assert.match(rows[1].reason, /attestation failed: .*not loaded/);
  assert.equal(rows[2].pcr_value, await tpm.pcrRead(15), "the second start extends the same PCR, replayed from its event log");
  assert.deepEqual(Object.keys(rows[0].components), ["code", "catalog", "axis_policy", "lease_limits"]);
});

test("the broker checkpoints the ledger it writes, from start to stop", { skip: process.platform === "win32" }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "broker-cp-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const keyFile = join(dir, "desk.key");
  writeSoftwareKey(keyFile);
  const broker = await startBrokerHere({
    dbPath: join(dir, "audit.db"),
    gatewaySocket: join(dir, "gateway.sock"),
    env: { LEDGER_SIGNER: "software", LEDGER_SIGNING_KEY_FILE: keyFile },
  });
  assert.ok(broker.checkpointer);
  await broker.close();
  const db = new Database(join(dir, "audit.db"), { readonly: true });
  const reasons = db
    .prepare("SELECT body FROM ledger_checkpoints ORDER BY seq")
    .all()
    .map((r) => JSON.parse(r.body).reason);
  db.close();
  assert.deepEqual([reasons[0], reasons.at(-1)], ["start", "stop"]);
});

test("verifyBrokerSocket wants the broker's uid on the socket and its directory", { skip: process.platform === "win32" }, async (t) => {
  const b = await startBroker(t);
  const me = process.getuid();
  assert.equal(verifyBrokerSocket(b.env.BROKER_PROXY_SOCKET, me).ok, true);
  assert.equal(verifyBrokerSocket(b.env.BROKER_PROXY_SOCKET, me + 1).reason, "socket_owner");
  assert.equal(verifyBrokerSocket(join(b.dir, "nope.sock"), me).reason, "no_socket");
});

test("the approver's broker: production needs its socket and the broker's uid, and a socket another uid owns records nothing", { skip: process.platform === "win32" }, async (t) => {
  assert.throws(() => brokerApprovalRecorderFromEnv({}, { production: true }), /APPROVER_BROKER_SOCKET unset/);
  assert.throws(() => brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: "/x.sock" }, { production: true }), /GAS_BROKER_UID unset/);
  assert.equal(brokerApprovalRecorderFromEnv({}), null);
  const b = await startBrokerProcess(t, { AXIS_CATALOG: CATALOG }, { approver: true });
  const record = brokerApprovalRecorderFromEnv({ APPROVER_BROKER_SOCKET: b.env.BROKER_APPROVER_SOCKET, GAS_BROKER_UID: String(process.getuid() + 1) });
  assert.equal((await record({ approval_id: "ap-x" })).error, "broker_socket_owner");
});
