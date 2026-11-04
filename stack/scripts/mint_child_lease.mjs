#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Broker-mediated mint of a child lease under a parent, at a given envelope.
// Used by spawn_subagent_session.sh to give a harness-spawned subagent its own
// lease before the sub-session presents it. The broker is still the only minter;
// the subagent sub-session only ever LOOKS UP the id it is handed.
//
// Env: AUDIT_DB (required), AXIS_PARENT_LEASE_ID (required; the turn/root lease),
//      AXIS_CAMPAIGN_ID (defaults to parent), AXIS_ENVELOPE (defaults ReadOnly).
// Prints the new child lease_id on stdout. Exit non-zero on failure. Under work
// whose owner the kernel named, only a process running as that uid mints.

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { commitTurnChild, principalRefusal } from "../gateway/tool_plane/broker.js";
import {
  normalizeEnvelope,
  verifyEnvelopePolicyDigest,
} from "../shared/envelope_policy.js";

const parent = String(process.env.AXIS_PARENT_LEASE_ID || "").trim();
const campaign = String(process.env.AXIS_CAMPAIGN_ID || "").trim() || parent;
const envelope = normalizeEnvelope(process.env.AXIS_ENVELOPE);
const dbPath = String(process.env.AUDIT_DB || "").trim();

if (!parent || !dbPath) {
  console.error("mint_child_lease: set AUDIT_DB and AXIS_PARENT_LEASE_ID");
  process.exit(2);
}

const sink = new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error("mint_child_lease: audit sink unavailable");
  process.exit(1);
}

const owner = principalRefusal(
  { processUid: typeof process.getuid === "function" ? process.getuid() : null },
  sink.leases()?.get(parent) ?? null,
);
if (owner) {
  sink.close();
  console.error(`mint_child_lease: ${parent} is another account's work (${owner})`);
  process.exit(1);
}

const verified = verifyEnvelopePolicyDigest(envelope, process.env, {
  required: false,
});
const res = commitTurnChild(sink, {
  identity: { lineage: { campaign_id: campaign, lease_id: parent } },
  envelope,
  approval: "allow",
  parent_lease_id: parent,
  policyDigest: verified.ok ? verified.actual : null,
});
sink.close();

if (!res?.minted) {
  console.error(`mint_child_lease: mint failed (${res?.reason || "unknown"})`);
  process.exit(1);
}
process.stdout.write(res.lease.lease_id + "\n");
