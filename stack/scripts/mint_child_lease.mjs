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
//      AXIS_CAMPAIGN_ID (defaults to parent), AXIS_ENVELOPE (defaults to the
//      category's envelope, else ReadOnly), AXIS_CATEGORY (the catalog label the
//      subagent's task was classified as, in AXIS_CATALOG or the default catalog:
//      the child gets that row's AXIS capabilities and egress; without it, none),
//      GAS_BROKER_SOCKET (set: the broker process mints in its own ledger and
//      AUDIT_DB is not opened, as for the gateway).
// The child gets no wider an envelope than its parent has, and only the egress
// and AXIS capabilities its parent holds; stderr says when it got less than it
// asked for, and why. It counts as a subagent: the mint fails (subagent_depth,
// subagent_fanout, subagent_limit) past the limits in shared/subagent_limits.js.
// Prints the new child lease_id on stdout (--with-envelope: "<lease_id>
// <envelope>", the envelope it got). Exit non-zero on failure. Under work whose
// owner the kernel named, only a process running as that uid mints.

import { brokerLedgerFromEnv } from "../broker/client.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { commitTurnChild, principalRefusal } from "../gateway/tool_plane/broker.js";
import { rowCapabilities } from "../shared/axis_capabilities.js";
import { defaultCatalogPath, loadCatalogFile, normalizeEgress } from "../shared/catalog.js";
import {
  normalizeEnvelope,
  verifyEnvelopePolicyDigest,
} from "../shared/envelope_policy.js";
import { isProduction, removedSettingsReasons } from "../shared/gas_profile.js";

// The sub-session's connector refuses these settings too. Check them before
// the broker commits a lease for a session that cannot start.
const retired = removedSettingsReasons();
if (retired.length) {
  console.error(`mint_child_lease: refused to start: ${retired.join("; ")}`);
  process.exit(2);
}

const parent = String(process.env.AXIS_PARENT_LEASE_ID || "").trim();
const campaign = String(process.env.AXIS_CAMPAIGN_ID || "").trim() || parent;
const category = String(process.env.AXIS_CATEGORY || "").trim() || null;
const dbPath = String(process.env.AUDIT_DB || "").trim();

if (!parent || !dbPath) {
  console.error("mint_child_lease: set AUDIT_DB and AXIS_PARENT_LEASE_ID");
  process.exit(2);
}

let catalog = null;
let row = null;
if (category) {
  const path = String(process.env.AXIS_CATALOG || "").trim() || defaultCatalogPath();
  catalog = loadCatalogFile(path);
  row = catalog.rows.find((r) => r.label === category) ?? null;
  if (!row) {
    console.error(`mint_child_lease: AXIS_CATEGORY ${category} is not a row of ${path}`);
    process.exit(2);
  }
}
const envelope = normalizeEnvelope(String(process.env.AXIS_ENVELOPE || "").trim() || row?.envelope);
const egress = normalizeEgress(row?.egress);
const axis = rowCapabilities(catalog, category, envelope);

const sink =
  brokerLedgerFromEnv(process.env, { production: isProduction(process.env) }) ?? new SqliteEventSink({ dbPath });
if (!sink.ok()) {
  console.error(`mint_child_lease: audit sink unavailable (${sink.health().target})`);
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
  approval: row?.approval === "require_approval" ? "require_approval" : "allow",
  parent_lease_id: parent,
  egress,
  catalog,
  category,
  subagent: true,
  policyDigest: verified.ok ? verified.actual : null,
});
sink.close();

if (!res?.minted) {
  console.error(`mint_child_lease: mint failed (${res?.reason || "unknown"})`);
  process.exit(1);
}
const child = res.lease.lease_id;
if (res.envelope !== envelope) {
  const why = res.capped
    ? `no wider than its parent ${parent}`
    : res.held
      ? `${envelope} needs an approver`
      : `its policy did not verify: ${res.policyReason || "unknown"}`;
  console.error(`mint_child_lease: ${child} is ${res.envelope}, not ${envelope} (${why})`);
}
const missing = (asked, got) => asked.filter((g) => !got.some((h) => JSON.stringify(h) === JSON.stringify(g)));
const lostAxis = res.envelope === envelope ? missing(axis, res.lease.axis ?? []) : [];
const lostEgress = res.envelope === envelope ? missing(egress, res.lease.egress ?? []) : [];
if (lostAxis.length || lostEgress.length) {
  const what = [
    ...lostAxis.map((name) => `AXIS capability ${name}`),
    ...lostEgress.map((g) => `egress ${g.audience}`),
  ].join(", ");
  console.error(`mint_child_lease: ${child} has no ${what} (its parent ${parent} does not hold it)`);
}
const withEnvelope = process.argv.includes("--with-envelope");
process.stdout.write(withEnvelope ? `${child} ${res.envelope}\n` : `${child}\n`);
