// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { lineageEventFields, resolveLineage } from "../../../shared/lineage.js";

test("resolveLineage presents an env root: campaign_id is lease_id, parents null", () => {
  const L = resolveLineage({ AXIS_LEASE_ID: "L1", AXIS_NODE_ID: "N1" }, { user: "alice" });
  assert.equal(L.lease_id, "L1");
  assert.equal(L.campaign_id, "L1");
  assert.equal(L.parent_lease_id, null);
  assert.equal(L.parent_node_id, null);
  assert.equal(L.actor, "alice");
  assert.equal(L.principal, "alice");
  assert.equal(L.lease_epoch, 1);
});

test("resolveLineage child without AXIS_CAMPAIGN_ID is a missing claim, not a stored campaign", () => {
  const L = resolveLineage(
    { AXIS_LEASE_ID: "Lc", AXIS_PARENT_LEASE_ID: "Lr" },
    { user: "alice" },
  );
  assert.equal(L.claimed_campaign_id, null);
  assert.equal(L.campaign_id, null);
  assert.equal(L.parent_lease_id, "Lr");
});

test("lineageEventFields rejects a missing lease_id", () => {
  assert.throws(() => lineageEventFields({}), /lease_id/);
});

test("resolveLineage does not mint when env and wallet are empty", () => {
  const L = resolveLineage({ AXIS_NODE_ID: "N1" }, { user: "alice" });
  assert.equal(L.lease_id, null);
  assert.equal(L.campaign_id, null);
});

test("resolveLineage does not attach a wallet root when AXIS_LEASE_ID is unset", () => {
  const L = resolveLineage(
    { AXIS_NODE_ID: "N1" },
    { user: "alice", wallet: { lease_id: "L101", campaign_id: "L101" } },
  );
  assert.equal(L.lease_id, null);
  assert.equal(L.campaign_id, null);
});

test("resolveLineage: AXIS_LEASE_ID wins over wallet", () => {
  const L = resolveLineage(
    { AXIS_LEASE_ID: "L202", AXIS_NODE_ID: "N1" },
    { user: "alice", wallet: { lease_id: "L101", campaign_id: "L101" } },
  );
  assert.equal(L.lease_id, "L202");
});

test("resolveLineage child may take a campaign claim from wallet", () => {
  const L = resolveLineage(
    { AXIS_LEASE_ID: "Lc", AXIS_PARENT_LEASE_ID: "Lr", AXIS_NODE_ID: "Nc" },
    { user: "alice", wallet: { lease_id: "Lc", campaign_id: "Lr" } },
  );
  assert.equal(L.claimed_campaign_id, "Lr");
  assert.equal(L.campaign_id, "Lr");
  assert.equal(L.parent_lease_id, "Lr");
});

test("resolveLineage treats AXIS_CAMPAIGN_ID as a claim, not the join key", () => {
  const L = resolveLineage(
    {
      AXIS_LEASE_ID: "Lc",
      AXIS_PARENT_LEASE_ID: "Lr",
      AXIS_CAMPAIGN_ID: "forged",
    },
    { user: "alice" },
  );
  assert.equal(L.claimed_campaign_id, "forged");
  assert.equal(L.campaign_id, "forged");
});
