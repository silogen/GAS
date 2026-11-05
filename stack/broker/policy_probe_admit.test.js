// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The start gate's probe calls under broker receipts: commitPolicyProbe mints
// throwaway probe leases, the helper's redeem takes each receipt once and for
// the probe's session only, and retiring the probe root ends them.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SqliteSink } from "../shared/sqlite_sink.js";
import { ENVELOPE, selectPolicyForLease } from "../shared/envelope_policy.js";
import { POLICY_PROBE_PRINCIPAL, commitPolicyProbe, retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { redeemReceipt } from "./checks.js";

function withSink(fn) {
  const dir = mkdtempSync(join(tmpdir(), "probe-admit-"));
  const sink = new SqliteSink({ dbPath: join(dir, "audit.db") });
  try {
    return fn(sink);
  } finally {
    sink.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const TARGETS = [
  { envelope: ENVELOPE.ReadOnly, axis: [] },
  { envelope: ENVELOPE.WriteCapable, axis: [] },
];
const digest = (envelope) => selectPolicyForLease({ envelope, axis: [] }, {}).policyDigest;
const redeem = (sink, lease, session, envelope) =>
  redeemReceipt(sink, { command_id: lease.command_id, session, lease_id: lease.lease_id, policy_sha256: digest(envelope) }, { env: {} });

test("the gate's probe leases publish nothing, and each receipt is redeemed once, by the probe's session", () => {
  withSink((sink) => {
    const r = commitPolicyProbe(sink, { session: "policy-probe-s1", targets: TARGETS, env: {} });
    assert.equal(r.ok, true);
    assert.equal(sink.leases().get(r.root_lease_id).principal_user, POLICY_PROBE_PRINCIPAL);
    for (const [i, lease] of r.leases.entries()) {
      const row = sink.leases().get(lease.lease_id);
      assert.equal(row.parent_lease_id, r.root_lease_id);
      assert.equal(row.envelope, TARGETS[i].envelope);
      assert.deepEqual(row.egress ?? [], []);
      assert.equal(row.cred_ref, null);
      assert.equal(redeem(sink, lease, "another-session", TARGETS[i].envelope).reason, "wrong_session");
      assert.equal(redeem(sink, lease, "policy-probe-s1", TARGETS[i].envelope).ok, true);
      assert.equal(redeem(sink, lease, "policy-probe-s1", TARGETS[i].envelope).reason, "receipt_spent");
    }
    assert.equal(sink.leases().integrityReport().ok, true);
  });
});

test("retiring the probe root ends its receipts, and a root a crashed gate left is retired by the next probe", () => {
  withSink((sink) => {
    const first = commitPolicyProbe(sink, { session: "policy-probe-s1", targets: TARGETS, env: {} });
    const second = commitPolicyProbe(sink, { session: "policy-probe-s2", targets: TARGETS, env: {} });
    assert.equal(sink.leases().get(first.root_lease_id).state, "DRAINING");
    assert.equal(sink.leases().get(first.leases[0].lease_id).state, "DRAINING");
    retireLeaseCone(sink, second.root_lease_id);
    assert.equal(redeem(sink, second.leases[0], "policy-probe-s2", ENVELOPE.ReadOnly).reason, "lease_not_active");
  });
});

test("a probe naming an unknown envelope, an unverified policy or a bad session is refused and mints nothing", () => {
  withSink((sink) => {
    const bad = (targets, session = "policy-probe-s1") => commitPolicyProbe(sink, { session, targets, env: {} });
    assert.match(bad([{ envelope: "Root", axis: [] }]).reason, /^policy_unverified/);
    assert.match(bad([{ envelope: ENVELOPE.ReadOnly, axis: ["no-such-capability"] }]).reason, /^policy_unverified/);
    assert.equal(bad(TARGETS, "not a session!").reason, "invalid_session");
    assert.equal(bad([]).reason, "invalid_targets");
    assert.deepEqual(sink.leases().listResumableRoots({ user: POLICY_PROBE_PRINCIPAL }), []);
  });
});
