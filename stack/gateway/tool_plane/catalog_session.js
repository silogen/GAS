// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Catalog leases of a classified user turn. classifyTurn scores the turn;
// the broker is the only mint. A session is never admitted at its start.
//
// Every row a turn needs gets one lease. The row the turn is classified as
// is the turn lease itself; every other row is a sibling of it, minted beside
// it under the same parent (the lease the session presented, else the work
// root) at its own row's envelope. A row waiting for approval has no lease:
// it is a held record of the turn.

import { commitCatalogChildren } from "./broker.js";
import { otelEnvelope } from "./otel.js";
import { newSpanId } from "./trace.js";

function emitAdmit(sink, identity, {
  parent_lease_id,
  turn_lease_id,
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
    turn_lease_id: turn_lease_id ?? null,
    campaign_id: identity.lineage.campaign_id,
    task_digest,
    task_source,
    jev_source: jev.source || (jev.replay ? "replay" : "unknown"),
    replay: jev.replay === true,
    live: jev.live === true,
    authorities: authorities
      .filter((a) => a.action !== "require_approval")
      .map((a) => ({
        role_id: a.role_id ?? null,
        label: a.label,
        action: a.action,
        mint: a.mint === true,
        lease_id: a.lease_id || null,
        envelope: a.envelope ?? null,
        reason: a.reason || null,
        ...(a.turn_row ? { turn_row: true } : {}),
        ...(a.kept_from ? { kept_from: a.kept_from } : {}),
      })),
    held: authorities
      .filter((a) => a.action === "require_approval")
      .map((a) => ({ role_id: a.role_id ?? null, label: a.label, reason: a.reason || null })),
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
 * Mint a turn's catalog leases. `decisions` come from classifyTurn (already
 * scored). With `turn` (the turn lease's row: { lease_id, parent_lease_id,
 * label }), the decision for `turn.label` is the turn lease, and the others
 * are minted as its siblings under its parent, no wider than `maxEnvelope`;
 * `keep(d, beside)` may return a lease of an earlier turn to keep for a
 * decision instead of minting one, after checking it against `beside` (the
 * siblingFits arguments for this turn). Without
 * `turn`, children are minted under `parent_lease_id`, no wider than
 * `maxEnvelope`. `catalog` is the writer's own, for the rows the work
 * started with (shared/session_ceiling.js).
 */
export function commitTurnCatalogAdmit({
  sink,
  identity,
  decisions = [],
  parent_lease_id,
  turn = null,
  keep = null,
  maxEnvelope = null,
  jev_source = "unknown",
  replay = false,
  live = false,
  task_digest = null,
  task_source = "chat",
  leaseIdFor = null,
  catalog = null,
  env = {},
} = {}) {
  const jev = { source: jev_source, replay, live };
  const parent = turn ? turn.parent_lease_id : parent_lease_id || identity.lineage.lease_id;
  const own = (d) => Boolean(turn?.label && d?.mint && d.label === turn.label);
  const kept = new Map();
  if (turn && typeof keep === "function") {
    const beside = {
      parent_lease_id: parent,
      turn_lease_id: turn.lease_id,
      maxEnvelope,
      presented_lease_id: identity.presentedLeaseId ?? null,
    };
    for (const d of decisions) {
      if (!d?.mint || own(d)) continue;
      const k = keep(d, beside);
      if (k) kept.set(d.label, k);
    }
  }
  const toMint = decisions.filter((d) => !own(d) && !kept.has(d?.label));
  const minted = commitCatalogChildren(sink, {
    parent_lease_id: parent,
    decisions: toMint,
    leaseIdFor: leaseIdFor || leaseIdForFromEnv(env),
    maxEnvelope,
    presented_lease_id: identity.presentedLeaseId ?? null,
    turn_lease_id: turn?.lease_id ?? null,
    catalog,
    env,
  });
  const byDecision = new Map(toMint.map((d, i) => [d, minted[i]]));
  const authorities = decisions.map((d) => {
    if (own(d)) return { ...d, lease_id: turn.lease_id, parent, turn_row: true };
    if (kept.has(d?.label)) return kept.get(d.label);
    return byDecision.get(d) ?? { ...d, lease_id: null };
  });
  const event = emitAdmit(sink, identity, {
    parent_lease_id: parent,
    turn_lease_id: turn?.lease_id ?? null,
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
