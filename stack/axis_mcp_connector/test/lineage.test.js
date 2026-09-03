// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { lineageEventFields, resolveLineage } from "../../shared/lineage.js";

test("resolveLineage mints a root: campaign_id is lease_id, parents null", () => {
  const L = resolveLineage({ AXIS_LEASE_ID: "L1", AXIS_NODE_ID: "N1" }, { user: "alice" });
  assert.equal(L.lease_id, "L1");
  assert.equal(L.campaign_id, "L1");
  assert.equal(L.parent_lease_id, null);
  assert.equal(L.parent_node_id, null);
  assert.equal(L.actor, "alice");
  assert.equal(L.principal, "alice");
  assert.equal(L.lease_epoch, 1);
});

test("resolveLineage child without AXIS_CAMPAIGN_ID is rejected", () => {
  assert.throws(
    () =>
      resolveLineage(
        { AXIS_LEASE_ID: "Lc", AXIS_PARENT_LEASE_ID: "Lr" },
        { user: "alice" },
      ),
    /AXIS_CAMPAIGN_ID/,
  );
});

test("lineageEventFields rejects a missing lease_id", () => {
  assert.throws(() => lineageEventFields({}), /lease_id/);
});
