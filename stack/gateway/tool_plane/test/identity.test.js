// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { userInfo } from "node:os";

import { makeSessionId, SessionIdentity, resolveUser } from "../identity.js";
import { ProxyIdentity } from "../../inference_plane/identity.js";
import { identityFromWire, identityToWire } from "../../../broker/identity_wire.js";
import { accountForUid, homeOfAccount } from "../../../shared/identity_utils.js";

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

test("bindKernelUser: the session is the account the kernel named, and its block carries the uid", () => {
  const id = new SessionIdentity({ AXIS_SESSION: "s-door", AXIS_USER: "alice", AXIS_TENANT: "acme" });
  assert.equal("uid" in id.identityBlock(), false, "no uid until the kernel names one");
  const keyBefore = id.walletKey;
  assert.equal(id.bindKernelUser({ uid: 1001, user: "bob" }), true);
  assert.deepEqual(id.identityBlock(), {
    session: "s-door", user: "bob", user_source: "kernel", uid: 1001, tenant: "acme", device_id: id.deviceId,
  });
  assert.equal(id.lineage.actor, "bob", "actor and principal followed the user");
  assert.equal(id.lineage.principal, "bob");
  assert.notEqual(id.walletKey, keyBefore, "the wallet is the bound user's");
  assert.equal(id.bindKernelUser({ uid: 1001, user: "bob" }), false, "the same uid again changes nothing");
  assert.throws(() => id.bindKernelUser({ uid: 1002, user: "carol" }), /belongs to uid 1001/);
  assert.equal(id.user, "bob");
  for (const bad of [{ uid: -1, user: "x" }, { uid: 1.5, user: "x" }, { uid: 1001, user: "" }, { uid: "1001", user: "x" }]) {
    assert.throws(() => new SessionIdentity({}).bindKernelUser(bad), /needs a uid/);
  }
});

test("bindKernelUser keeps an actor and principal that were set apart from the user", () => {
  const id = new SessionIdentity({ AXIS_USER: "alice", AXIS_ACTOR: "worker", AXIS_PRINCIPAL: "team-lead" });
  id.bindKernelUser({ uid: 1001, user: "alice" });
  assert.equal(id.lineage.actor, "worker");
  assert.equal(id.lineage.principal, "team-lead");
});

test("the broker wire carries the kernel's uid, and nothing that is not one", () => {
  const id = new SessionIdentity({ AXIS_SESSION: "s-wire", AXIS_USER: "alice" });
  id.bindKernelUser({ uid: 1001, user: "alice" });
  const back = identityFromWire(JSON.parse(JSON.stringify(identityToWire(id))));
  assert.equal(back.uid, 1001);
  assert.equal(back.userSource, "kernel");
  assert.equal(back.identityBlock().uid, 1001);
  for (const uid of ["1001", -3, 2.5, null, undefined]) {
    assert.equal(identityFromWire({ ...identityToWire(id), uid }).uid, null, String(uid));
  }
  assert.equal(identityToWire(new SessionIdentity({ AXIS_USER: "alice" })).uid, null);
});

test("processUid is the uid this process runs as, from the kernel: not in env, not on the block, and the wire's own", () => {
  const own = typeof process.getuid === "function" ? process.getuid() : null;
  const id = new SessionIdentity({ AXIS_SESSION: "s-proc", AXIS_USER: "alice", AXIS_PROCESS_UID: "0", PROCESS_UID: "0" });
  assert.equal(id.processUid, own);
  assert.equal("processUid" in id.identityBlock(), false);
  assert.equal(new SessionIdentity({}, { processUid: 1001 }).processUid, 1001);
  assert.equal(new SessionIdentity({}, { processUid: -1 }).processUid, null);
  assert.equal(id.forCall().processUid, own, "a call is its session's process");
  const sent = new SessionIdentity({ AXIS_SESSION: "s-sent" }, { processUid: 990 });
  assert.equal(identityFromWire(JSON.parse(JSON.stringify(identityToWire(sent)))).processUid, 990);
  assert.equal(identityFromWire({ ...identityToWire(sent), processUid: undefined }).processUid, null, "never the broker's own");
  assert.equal(identityFromWire({ ...identityToWire(sent), processUid: "990" }).processUid, null);
});

test("the inference plane names the same kernel-named user", () => {
  const p = new ProxyIdentity({ LLM_SESSION: "s-door", AXIS_USER: "alice" });
  assert.equal("uid" in p.identityBlock(), false);
  p.adoptKernelUser({ uid: 1001, user: "alice" });
  assert.equal(p.identityBlock().user_source, "kernel");
  assert.equal(p.identityBlock().uid, 1001);
});

test("accountForUid reads the user database's line for that uid, and nothing else", () => {
  const line = (s) => () => s;
  assert.deepEqual(accountForUid(1001, { lookup: line("bob:x:1001:1001:Bob:/home/bob:/bin/bash\n") }), {
    name: "bob", uid: 1001, gid: 1001, home: "/home/bob", shell: "/bin/bash",
  });
  assert.equal(accountForUid(1001, { lookup: line("") }), null);
  assert.equal(accountForUid(1001, { lookup: line("bob:x:1002:1002::/home/bob:/bin/bash") }), null, "another uid's line");
  assert.equal(accountForUid(1001, { lookup: line("malformed") }), null);
  assert.equal(accountForUid(-1, { lookup: line("root:x:0:0::/root:/bin/bash") }), null);
});

test("homeOfAccount reads the home from the user database's line for that name, and nothing else", () => {
  const line = (s) => () => s;
  assert.equal(homeOfAccount("bob", { lookup: line("bob:x:1001:1001:Bob:/home/bob:/bin/bash\n") }), "/home/bob");
  assert.equal(homeOfAccount("bob", { lookup: line("") }), null);
  assert.equal(homeOfAccount("bob", { lookup: line("alice:x:1002:1002::/home/alice:/bin/bash") }), null, "another account's line");
  assert.equal(homeOfAccount("bob", { lookup: line("bob:x:1001:1001::::") }), null, "no home");
  assert.equal(homeOfAccount("", { lookup: line("bob:x:1001:1001::/home/bob:/bin/bash") }), null);
});
