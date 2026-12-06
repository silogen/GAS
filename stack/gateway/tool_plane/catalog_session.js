// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Catalog children of a classified user turn. classifyTurn scores the turn;
// the broker is the only mint. A session is never admitted at its start.

import { commitCatalogChildren } from "./broker.js";
import { otelEnvelope } from "./otel.js";
import { newSpanId } from "./trace.js";

function emitAdmit(sink, identity, {
  parent_lease_id,
  task_digest,
  task_source,
  jev,
  authorities,
}) {
  const event = {
    event: "axis.catalog.admit",
    time: Date.now() / 1000,
    ...otelEnvelope({ identity, trace: null, spanId: newSpanId(), parentSpanId: null }),
    identity: identity.identityBlock?.() || null,
    parent_lease_id,
    campaign_id: identity.lineage.campaign_id,
    task_digest,
    task_source,
    jev_source: jev.source || (jev.replay ? "replay" : "unknown"),
    replay: jev.replay === true,
    live: jev.live === true,
    authorities: authorities.map((a) => ({
      role_id: a.role_id ?? null,
      label: a.label,
      action: a.action,
      mint: a.mint === true,
      lease_id: a.lease_id || null,
      envelope: a.envelope ?? null,
      reason: a.reason || null,
    })),
  };
  if (typeof sink?.emit === "function") sink.emit(event);
  return event;
}

function leaseIdForFromEnv(env = {}) {
  const raw = String(env.AXIS_CATALOG_LEASE_MAP || "").trim();
  if (!raw) return null;
  const map = JSON.parse(raw);
  return (label) => map[label] || null;
}

/**
 * Mint catalog children under a turn lease. `decisions` come from classifyTurn
 * (already scored). The turn envelope caps how wide a child may be.
 */
export function commitTurnCatalogAdmit({
  sink,
  identity,
  decisions = [],
  parent_lease_id,
  maxEnvelope = null,
  jev_source = "unknown",
  replay = false,
  live = false,
  task_digest = null,
  task_source = "chat",
  leaseIdFor = null,
  env = {},
} = {}) {
  const jev = { source: jev_source, replay, live };
  const authorities = commitCatalogChildren(sink, {
    parent_lease_id: parent_lease_id || identity.lineage.lease_id,
    decisions,
    leaseIdFor: leaseIdFor || leaseIdForFromEnv(env),
    maxEnvelope,
    presented_lease_id: identity.presentedLeaseId ?? null,
    env,
  });
  const event = emitAdmit(sink, identity, {
    parent_lease_id: parent_lease_id || identity.lineage.lease_id,
    task_digest,
    task_source,
    jev,
    authorities,
  });
  return {
    skipped: false,
    authorities,
    jev_source: event.jev_source,
    replay,
    live,
    task_source,
    task_digest,
  };
}
