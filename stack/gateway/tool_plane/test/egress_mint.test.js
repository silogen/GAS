// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { LEASE_STATE } from "../../../shared/lease_authority.js";
import { EgressDerivation } from "../../../shared/egress_mint.js";
import { networkModeForEgress, NETWORK_MODE } from "../../../shared/network_mode.js";

function lease(over = {}) {
  return {
    lease_id: "L123",
    lease_epoch: 7,
    state: LEASE_STATE.ACTIVE,
    egress: [{ audience: "github", scopes: ["repo.push"] }],
    ...over,
  };
}

test("networkModeForEgress is block unless the lease has an audience", () => {
  assert.equal(networkModeForEgress([]), NETWORK_MODE.block);
  assert.equal(networkModeForEgress([{ audience: "github", scopes: [] }]), NETWORK_MODE.gatewayOnly);
});

test("derive is bound to this request_id; revoke drops the cache; unwrap stays out of authorize-fail", () => {
  const box = new EgressDerivation();
  let unwraps = 0;
  const unwrap = () => {
    unwraps += 1;
    return "pat-value";
  };

  const denied = box.derive({
    lease: lease({ egress: [] }),
    audience: "github",
    request_id: "R891",
    unwrap,
  });
  assert.equal(denied.ok, false);
  assert.equal(denied.reason, "audience_not_on_lease");
  assert.equal(denied.token, null);
  assert.equal(unwraps, 0);

  const t1 = box.derive({
    lease: lease(),
    audience: "github",
    request_id: "R891",
    unwrap,
  });
  assert.equal(t1.ok, true);
  assert.equal(t1.token, "pat-value");
  assert.equal(t1.cred_ref, "cred://github/R891");
  assert.equal(box.has("L123", 7, "github", "R891"), true);

  const t2 = box.derive({
    lease: lease(),
    audience: "github",
    request_id: "R892",
    unwrap,
  });
  assert.equal(t2.cred_ref, "cred://github/R892");
  assert.notEqual(t1.cred_ref, t2.cred_ref);

  box.invalidate("L123");
  assert.equal(box.has("L123", 7, "github", "R891"), false);
  assert.equal(box.has("L123", 7, "github", "R892"), false);

  const revoked = box.derive({
    lease: lease({ state: LEASE_STATE.DRAINING }),
    audience: "github",
    request_id: "R893",
    unwrap,
  });
  assert.equal(revoked.ok, false);
  assert.equal(revoked.reason, "lease_revoked");
  assert.equal(revoked.token, null);
});
