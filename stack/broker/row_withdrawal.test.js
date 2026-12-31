// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas-approve withdraw-row end to end over the sockets: the approver's admin
// socket, the approver service, the broker's approver socket and the ledger.
// Neither the gateway's broker socket nor the approver's gateway socket can
// withdraw or restore a row.

import { test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { brokerRowsFromEnv } from "./client.js";
import { startBrokerProcess } from "./test_support.js";
import { startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { BLOCK_REASON } from "../gateway/tool_plane/disposition.js";
import { commitLineageStart, commitRunAdmit, commitTurnChild, rowWithdrawnChain } from "../gateway/tool_plane/broker.js";
import { defaultCatalogPath, loadCatalogFile } from "../shared/catalog.js";
import { registerInFlight, resetInFlight, startStopWatcher } from "../shared/in_flight.js";

const WHY = "credential leak suspected on this row";

function session(sink) {
  const id = randomUUID();
  const identity = new SessionIdentity({ AXIS_SESSION: `s-${id}`, AXIS_USER: `dev-${id.slice(0, 8)}`, AXIS_TENANT: "t1" });
  assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  const row = loadCatalogFile(defaultCatalogPath()).rows.find((r) => r.label === "Testing");
  const turn = commitTurnChild(sink, { identity, envelope: row.envelope, egress: [], category: "Testing", env: {} });
  assert.equal(turn.minted, true);
  return { identity, lease: turn.lease };
}

function admit(sink, s, seq) {
  const call = s.identity.forCall();
  call.bindLease(s.lease);
  return commitRunAdmit(sink, { identity: call, seq, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [] });
}

test("an approver withdraws a row on the admin socket; the broker records it and refuses both sessions' next admit", async (t) => {
  const b = await startBrokerProcess(t, { AXIS_CATALOG: defaultCatalogPath() }, { approver: true });
  const dir = await mkdtemp(join(tmpdir(), "row-withdrawal-approver-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`));
  const sockets = { gateway: ipc("approver-gw"), admin: ipc("approver-admin") };
  const approver = await startApprover({
    gatewaySocket: sockets.gateway,
    adminSocket: sockets.admin,
    timeoutS: 30,
    rowAuthority: brokerRowsFromEnv({ APPROVER_BROKER_SOCKET: b.env.BROKER_APPROVER_SOCKET }),
  });
  t.after(() => approver.close());

  const sink = b.ledger();
  const a = session(sink);
  const c = session(sink);
  assert.equal(admit(sink, a, 0).admission.run, true);

  assert.equal((await b.gateway({ op: "row.withdraw", label: "Testing", reason: WHY, approver: "gw" })).error, "op_not_allowed");
  const fromGateway = await requestOnce(sockets.gateway, { op: "withdraw_row", label: "Testing", reason: WHY, approver: "gw" });
  assert.equal(fromGateway.type, "error");
  assert.equal((await requestOnce(sockets.admin, { op: "withdraw_row", label: "Testing", reason: "short", approver: "ops" })).type, "error");
  assert.equal((await requestOnce(sockets.admin, { op: "withdraw_row", label: "Nope", reason: WHY, approver: "ops" })).error, "the broker refused: unknown_row");
  assert.deepEqual(await requestOnce(sockets.admin, { op: "rows" }), { type: "rows", withdrawals: [] });

  // A call of each session's turn is running, and one of a lease of no row.
  const killed = [];
  t.after(resetInFlight);
  for (const lease_id of [a.lease.lease_id, c.lease.lease_id, a.identity.lineage.lease_id]) registerInFlight({ lease_id, kill: () => killed.push(lease_id) });
  t.after(startStopWatcher(() => sink.leases(), { intervalMs: 20 }));
  await new Promise((done) => setTimeout(done, 100));
  assert.deepEqual(killed, []);

  const out = await requestOnce(sockets.admin, { op: "withdraw_row", label: "Testing", reason: WHY, approver: "ops" });
  assert.equal(out.type, "row_withdrawn", JSON.stringify(out));
  const { withdrawal_id } = out.withdrawal;
  assert.match(withdrawal_id, /^wd-/);
  assert.equal(out.withdrawal.approver, "ops");
  assert.equal(out.replay, false);
  assert.deepEqual((await requestOnce(sockets.admin, { op: "rows" })).withdrawals.map((w) => [w.label, w.withdrawal_id]), [["Testing", withdrawal_id]]);

  for (let i = 0; i < 100 && killed.length < 2; i += 1) await new Promise((done) => setTimeout(done, 20));
  assert.deepEqual(killed.sort(), [a.lease.lease_id, c.lease.lease_id].sort());

  for (const [s, seq] of [[a, 1], [c, 0]]) {
    const r = admit(sink, s, seq);
    assert.equal(r.admission.block_reason, BLOCK_REASON.row_withdrawn);
    assert.equal(r.admission.policyAdmission.withdrawal.withdrawal_id, withdrawal_id);
  }

  // What the gateway reads beside a call (its native view, a running subagent).
  assert.deepEqual([sink.leases().get(a.lease.lease_id).state, sink.leases().withdrawnLease(a.lease.lease_id).withdrawal_id], ["ACTIVE", withdrawal_id]);
  assert.equal(rowWithdrawnChain(sink, a.lease.lease_id).withdrawal_id, withdrawal_id);
  assert.equal(sink.leases().withdrawnChain(a.identity.lineage.lease_id), null, "the session's own lease is not of that row");

  const db = b.db();
  try {
    const rows = (event) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
    assert.deepEqual(rows("axis.row.withdrawn").map((e) => [e.label, e.withdrawal_id, e.approver, e.reason]), [["Testing", withdrawal_id, "ops", WHY]]);
    assert.equal(rows("axis.row.refused").filter((e) => e.check === "admit" && e.withdrawal_id === withdrawal_id).length, 2);
  } finally {
    db.close();
  }
  // The gateway cannot write the broker's withdrawal events.
  sink.emit({ event: "axis.row.restored", time: 1, label: "Testing", withdrawal_id });
  assert.equal(sink.ok(), false);

  const restored = await requestOnce(sockets.admin, { op: "restore_row", label: "Testing", withdrawal_id, reason: "rotated the credential", approver: "ops" });
  assert.equal(restored.type, "row_restored", JSON.stringify(restored));
  assert.deepEqual(await requestOnce(sockets.admin, { op: "rows" }), { type: "rows", withdrawals: [] });
});

test("without a broker to record it, the approver refuses to withdraw a row", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "row-withdrawal-nobroker-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const ipc = (name) => (process.platform === "win32" ? `\\\\.\\pipe\\${basename(dir)}-${name}` : join(dir, `${name}.sock`));
  const approver = await startApprover({ gatewaySocket: ipc("gw"), adminSocket: ipc("admin"), timeoutS: 30 });
  t.after(() => approver.close());
  const out = await requestOnce(ipc("admin"), { op: "withdraw_row", label: "Testing", reason: WHY, approver: "ops" });
  assert.equal(out.type, "error");
});
