// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { userInfo } from "node:os";

import { makeSessionId, SessionIdentity, resolveUser } from "../identity.js";

test("makeSessionId honors injected session", () => {
  assert.equal(makeSessionId("my-sess"), "my-sess");
  assert.equal(makeSessionId("  spaced  "), "spaced");
});

test("makeSessionId mints a cc-uuid when none given", () => {
  const a = makeSessionId("");
  const b = makeSessionId(undefined);
  assert.match(a, /^cc-[0-9a-f-]{36}$/);
  assert.notEqual(a, b);
});

test("identity block carries session/user/user_source/tenant/device with defaults", () => {
  const id = new SessionIdentity({});
  const blk = id.identityBlock();
  assert.equal(blk.session, id.session);
  // No AXIS_USER: default resolves to the OS login user, source "os"
  // (falls back to "unknown"/"unknown" only if the OS user can't be read).
  assert.ok(blk.user);
  assert.ok(["os", "unknown"].includes(blk.user_source));
  assert.equal(blk.tenant, "client-deskside");
  assert.ok(blk.device_id);
});

test("resolveUser: AXIS_USER wins as source=env", () => {
  assert.deepEqual(resolveUser({ AXIS_USER: "alice" }), { user: "alice", source: "env" });
  assert.deepEqual(resolveUser({ AXIS_USER: "  bob  " }), { user: "bob", source: "env" });
});

test("resolveUser: no env falls back to the OS login user as source=os", () => {
  const os = userInfo().username;
  assert.deepEqual(resolveUser({}), { user: os, source: "os" });
});

test("identity reads env overrides", () => {
  const id = new SessionIdentity({
    AXIS_SESSION: "sess-1",
    AXIS_USER: "alice",
    AXIS_TENANT: "acme",
    AXIS_DEVICE_ID: "dev-9",
    AXIS_POLICY_SOURCE: "cloud-control",
    AXIS_POLICY_ID: "strict",
  });
  assert.equal(id.session, "sess-1");
  assert.equal(id.user, "alice");
  assert.equal(id.userSource, "env");
  assert.equal(id.identityBlock().user_source, "env");
  assert.equal(id.tenant, "acme");
  assert.equal(id.deviceId, "dev-9");
  assert.equal(id.policySource, "cloud-control");
  assert.equal(id.policyId, "strict");
});

test("lifecycle: start once, seq increments, end once", () => {
  const id = new SessionIdentity({});
  assert.equal(id.start(), true, "first start true");
  assert.equal(id.start(), false, "second start false");
  assert.equal(id.nextSeq(), 0);
  assert.equal(id.nextSeq(), 1);
  assert.equal(id.nextSeq(), 2);
  assert.equal(id.end(), true, "first end true");
  assert.equal(id.end(), false, "second end false");
});

test("end before start returns false", () => {
  const id = new SessionIdentity({});
  assert.equal(id.end(), false);
});

test("omitted AXIS_LEASE_ID leaves lease_id null until broker start", () => {
  const id = new SessionIdentity({
    AXIS_SESSION: "sess-1",
    AXIS_USER: "alice",
    AXIS_NODE_ID: "node-root",
  });
  assert.equal(id.lineage.lease_id, null);
  assert.equal(id.lineageBound, false);
});

test("root lineage: campaign_id equals lease_id, actor equals principal", () => {
  const id = new SessionIdentity({
    AXIS_SESSION: "sess-1",
    AXIS_USER: "alice",
    AXIS_LEASE_ID: "lease-root",
    AXIS_NODE_ID: "node-root",
  });
  assert.equal(id.lineage.lease_id, "lease-root");
  assert.equal(id.lineage.campaign_id, "lease-root");
  assert.equal(id.lineage.parent_lease_id, null);
  assert.equal(id.lineage.parent_node_id, null);
  assert.equal(id.lineage.lease_epoch, 1);
  assert.equal(id.lineage.actor, "alice");
  assert.equal(id.lineage.principal, "alice");
  assert.equal(id.lineage.actor, id.lineage.principal);
});

test("child lineage keeps a campaign claim and actor/principal as distinct fields", () => {
  const id = new SessionIdentity({
    AXIS_USER: "alice",
    AXIS_LEASE_ID: "lease-child",
    AXIS_NODE_ID: "node-child",
    AXIS_PARENT_LEASE_ID: "lease-root",
    AXIS_PARENT_NODE_ID: "node-root",
    AXIS_CAMPAIGN_ID: "lease-root",
    AXIS_ACTOR: "worker",
    AXIS_PRINCIPAL: "alice",
  });
  assert.equal(id.lineage.parent_lease_id, "lease-root");
  assert.equal(id.lineage.claimed_campaign_id, "lease-root");
  assert.equal(id.lineage.campaign_id, "lease-root");
  assert.equal(id.lineage.actor, "worker");
  assert.equal(id.lineage.principal, "alice");
});

test("bindLease keeps why its lease was narrowed across the broker's renew, not onto another lease", () => {
  const id = new SessionIdentity({ AXIS_SESSION: "s-reason", AXIS_USER: "alice" });
  id.bindLease({ lease_id: "L1", lease_epoch: 1, envelope: "ReadOnly" });
  id.lineage.policy_digest_reason = "mismatch";
  id.bindLease({ lease_id: "L1", lease_epoch: 2, envelope: "ReadOnly" });
  assert.equal(id.lineage.policy_digest_reason, "mismatch");
  id.bindLease({ lease_id: "L2", lease_epoch: 1, envelope: "ExecuteLocal" });
  assert.equal(id.lineage.policy_digest_reason, null);
});

test("bindLease overwrites a forged campaign claim with the lease row's campaign_id", () => {
  const id = new SessionIdentity({
    AXIS_USER: "alice",
    AXIS_LEASE_ID: "lease-child",
    AXIS_PARENT_LEASE_ID: "lease-root",
    AXIS_CAMPAIGN_ID: "forged-other-tree",
  });
  assert.equal(id.lineage.claimed_campaign_id, "forged-other-tree");
  id.bindLease({
    lease_id: "lease-child",
    parent_lease_id: "lease-root",
    campaign_id: "lease-root",
    lease_epoch: 1,
  });
  assert.equal(id.lineage.campaign_id, "lease-root");
  assert.equal(id.lineage.claimed_campaign_id, "forged-other-tree");
});

test("forCall: the call's lineage is its own; sequence numbers and the mismatch record are the session's", () => {
  const session = new SessionIdentity({ AXIS_USER: "alice", AXIS_SESSION: "s-call" });
  session.bindLease({ lease_id: "L-A", parent_lease_id: "L-ROOT", lease_epoch: 1, envelope: "WriteCapable", egress: ["git"] });
  const call = session.forCall();
  session.bindLease({ lease_id: "L-B", parent_lease_id: "L-ROOT", lease_epoch: 1, envelope: "ReadOnly", egress: [] });
  assert.equal(call.lineage.lease_id, "L-A");
  assert.equal(call.lineage.envelope, "WriteCapable");
  assert.deepEqual(call.lineage.egress, ["git"]);

  call.bindLease({ lease_id: "L-C", parent_lease_id: "L-ROOT", lease_epoch: 2 });
  assert.equal(session.lineage.lease_id, "L-B");

  assert.equal(call.nextSeq(), 0);
  assert.equal(session.nextSeq(), 1);
  assert.equal(call.session, session.session);
  assert.equal(call.campaignMismatchKeys, session.campaignMismatchKeys);
  assert.ok(call instanceof SessionIdentity);
});

test("snapshotLineage / restoreLineage round-trips the process holder", () => {
  const id = new SessionIdentity({
    AXIS_USER: "alice",
    AXIS_LEASE_ID: "lease-root",
    AXIS_NODE_ID: "node-root",
  });
  id.bindLease({
    lease_id: "lease-child",
    parent_lease_id: "lease-root",
    lease_epoch: 1,
    envelope: "ExecuteLocal",
  });
  const snap = id.snapshotLineage();
  id.bindLease({
    lease_id: "other",
    parent_lease_id: "lease-root",
    lease_epoch: 2,
    envelope: "ReadOnly",
  });
  assert.equal(id.lineage.lease_id, "other");
  id.restoreLineage(snap);
  assert.equal(id.lineage.lease_id, "lease-child");
  assert.equal(id.lineage.envelope, "ExecuteLocal");
});
