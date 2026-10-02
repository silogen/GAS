// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// D1 authority references. Identity only — no admission or evidence.
// Lease state (ACTIVE / DRAINING / REVOKED) lives on the lease row, not here.
//
// campaign_id defaults to the root lease_id so D4 can name two campaigns
// without a fourth object. actor and principal are distinct fields; D1 stamps
// the same value in both.

import { randomUUID } from "node:crypto";

function trimOrNull(v) {
  if (v === undefined || v === null) return null;
  const s = String(v).trim();
  return s ? s : null;
}

function parseEpoch(raw) {
  const n = Number.parseInt(raw ?? "1", 10);
  return Number.isFinite(n) && n >= 1 ? n : 1;
}

/** Resolve lineage from env. Wallet may re-present a root; it does not mint.
 *  Omitted lease_id stays null until the broker allocates. */
export function resolveLineage(env = {}, { user, wallet } = {}) {
  const parent_lease_id = trimOrNull(env.AXIS_PARENT_LEASE_ID);
  const parent_node_id = trimOrNull(env.AXIS_PARENT_NODE_ID);
  const fromEnv = trimOrNull(env.AXIS_LEASE_ID);
  const fromWallet = trimOrNull(wallet?.lease_id);
  const lease_id = fromEnv || fromWallet || null;
  const node_id = trimOrNull(env.AXIS_NODE_ID) || randomUUID();
  const campaignEnv = trimOrNull(env.AXIS_CAMPAIGN_ID);
  if (parent_lease_id && !campaignEnv && !trimOrNull(wallet?.campaign_id)) {
    throw new Error("child lease requires AXIS_CAMPAIGN_ID (root lease_id)");
  }
  const campaign_id =
    campaignEnv || trimOrNull(wallet?.campaign_id) || lease_id;
  const lease_epoch = parseEpoch(env.AXIS_LEASE_EPOCH);
  const actor = trimOrNull(env.AXIS_ACTOR) || user || "unknown";
  const principal = trimOrNull(env.AXIS_PRINCIPAL) || actor;
  // Envelope (capability class) may be presented by a harness-spawned
  // sub-session (AXIS_ENVELOPE); otherwise it is filled from the lease row when
  // the broker binds the lease. policy_digest is stamped at policy selection.
  const envelope = trimOrNull(env.AXIS_ENVELOPE);
  return {
    campaign_id,
    node_id,
    parent_node_id,
    lease_id,
    lease_epoch,
    actor,
    principal,
    parent_lease_id,
    envelope,
    policy_digest: null,
    egress: [],
    network_mode: "block",
  };
}

/** Fields frozen on axis.toolcall (not parent_lease_id — that lives on the lease row). */
export function lineageEventFields(lineage) {
  if (!lineage?.lease_id) {
    throw new Error("axis.toolcall requires lease_id (schema 1.1)");
  }
  return {
    campaign_id: lineage.campaign_id,
    node_id: lineage.node_id,
    parent_node_id: lineage.parent_node_id,
    lease_id: lineage.lease_id,
    lease_epoch: lineage.lease_epoch,
    actor: lineage.actor,
    principal: lineage.principal,
  };
}

export function leaseRecordFromLineage(lineage, created_at) {
  if (!lineage?.lease_id) {
    throw new Error("lease row requires lease_id");
  }
  return {
    lease_id: lineage.lease_id,
    parent_lease_id: lineage.parent_lease_id,
    lease_epoch: lineage.lease_epoch,
    created_at,
    scope: null,
    budget: null,
    depth: null,
    expiry: null,
  };
}
