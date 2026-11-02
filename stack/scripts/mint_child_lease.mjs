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
//      AXIS_CAMPAIGN_ID (defaults to parent), AXIS_ENVELOPE (defaults ReadOnly),
//      GAS_BROKER_SOCKET (set: the broker process mints in its own ledger and
//      AUDIT_DB is not opened, as for the gateway).
// The child gets no wider an envelope than its parent has; stderr says when it
// got less than AXIS_ENVELOPE, and why.
// Prints the new child lease_id on stdout (--with-envelope: "<lease_id>
// <envelope>", the envelope it got). Exit non-zero on failure.

import { brokerLedgerFromEnv } from "../broker/client.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { commitTurnChild } from "../gateway/tool_plane/broker.js";
import {
  normalizeEnvelope,
  verifyEnvelopePolicyDigest,
} from "../shared/envelope_policy.js";
import { isProduction } from "../shared/gas_profile.js";

const parent = String(process.env.AXIS_PARENT_LEASE_ID || "").trim();
const campaign = String(process.env.AXIS_CAMPAIGN_ID || "").trim() || parent;
const envelope = normalizeEnvelope(process.env.AXIS_ENVELOPE);
const dbPath = String(process.env.AUDIT_DB || "").trim();

if (!parent || !dbPath) {
  console.error("mint_child_lease: set AUDIT_DB and AXIS_PARENT_LEASE_ID");
  process.exit(2);
}

const sink =
  brokerLedgerFromEnv(process.env, { production: isProduction(process.env) }) ?? new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error(`mint_child_lease: audit sink unavailable (${sink.health().target})`);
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
if (res.envelope !== envelope) {
  const why = res.capped
    ? `no wider than its parent ${parent}`
    : res.held
      ? "WriteCapable needs an approver"
      : `its policy did not verify: ${res.policyReason || "unknown"}`;
  console.error(`mint_child_lease: ${res.lease.lease_id} is ${res.envelope}, not ${envelope} (${why})`);
}
const withEnvelope = process.argv.includes("--with-envelope");
process.stdout.write(withEnvelope ? `${res.lease.lease_id} ${res.envelope}\n` : `${res.lease.lease_id}\n`);
