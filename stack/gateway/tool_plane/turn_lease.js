// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Resolve a user turn's proposed envelope from the ledger seam, mint the turn's
// child lease under the lease the session presented (a subagent's own) or else
// the work-root, and switch the acting lease to it. Extracted from server.js so
// the per-turn flow is testable without the MCP transport.

import { commitTurnChild } from "./broker.js";
import { DEFAULT_ENVELOPE, normalizeEnvelope } from "../../shared/envelope_policy.js";

/**
 * @param {{
 *   sink: object, identity: object, turn: number, env?: object,
 *   envelopeSource?: (session: string, turn: number) => object|null,
 *   approver?: string|null
 * }} args
 *   envelopeSource resolves the turn's proposed envelope. Defaults to the ledger
 *   read (sink.latestTurnEnvelope) for the two-process design; the unified
 *   gateway passes an in-memory TurnEnvelopeState source instead (no DB hop).
 *   approver, when set, authorizes a WriteCapable turn (re-admission).
 *   approval_id names the approver service's decision; a broker process
 *   mints against its own record of it, not against `approver`.
 *   catalog, the gateway's pinned catalog: the broker reads the turn's row from
 *   it (by category) for the AXIS capabilities it grants.
 *   succeeds, the turn's lease this one replaces because its authority
 *   changed: the new lease continues its lease_epoch.
 * @returns {{
 *   acted: boolean, minted?: boolean, held?: boolean,
 *   envelope?: string, category?: string|null, lease?: object,
 *   policyDigest?: string|null, reason?: string, withdrawal?: object, asked?: string
 * }}
 *   withdrawal: the turn was not minted because its catalog row is withdrawn;
 *   asked is the envelope it asked for.
 */
export function mintTurnChild({ sink, identity, turn, env = process.env, envelopeSource = null, approver = null, approval_id = null, catalog = null, tools = [], succeeds = null }) {
  // A session its start did not bind has no root; a claimed campaign id is not one.
  if (!identity?.lineageBound) return { acted: false, reason: "unbound" };
  const resolve =
    envelopeSource ||
    (typeof sink?.latestTurnEnvelope === "function"
      ? (s, t) => sink.latestTurnEnvelope(s, t)
      : () => null);
  const cls = resolve(identity.session, turn);
  // No proposal for this turn → keep the current acting lease (legacy / no proxy).
  if (!cls) return { acted: false, reason: "no_classification" };

  // The broker decides the EFFECTIVE envelope (downgrades WriteCapable w/o approver
  // to ReadOnly) and computes the verified policy digest. We trust its result.
  // Under a subagent's own lease its turns are never wider than that lease, and
  // revoking the lease it was spawned under ends them too.
  const res = commitTurnChild(sink, {
    identity,
    parent_lease_id: identity.presentedLeaseId ?? null,
    envelope: normalizeEnvelope(cls.envelope),
    approval: cls.approval,
    approver,
    approval_id,
    egress: cls.egress ?? [],
    catalog,
    category: cls.category ?? null,
    plan_digest: cls.plan_digest ?? null,
    tools,
    succeeds,
    env,
  });

  // sink is not a ledger → fail-closed: force the narrowest envelope.
  if (res === null) {
    identity.lineage.envelope = DEFAULT_ENVELOPE;
    identity.lineage.policy_digest = null;
    return { acted: false, reason: "no_ledger" };
  }

  if (res.minted) {
    identity.bindLease(res.lease); // copies envelope + policy_digest from the row
    identity.lineage.policy_digest = res.policyDigest ?? null;
    // The lease's calls say why it is narrower than the turn asked for.
    identity.lineage.policy_digest_reason = res.policyReason ?? null;
    return {
      acted: true,
      minted: true,
      held: res.held === true,
      envelope: res.envelope,
      category: cls.category ?? null,
      lease: res.lease,
      policyDigest: res.policyDigest ?? null,
      ...(res.approval_refused ? { approval_refused: res.approval_refused } : {}),
    };
  }

  // Mint failed (e.g. revoked/draining root) → fail-closed ReadOnly on the lineage.
  identity.lineage.envelope = DEFAULT_ENVELOPE;
  identity.lineage.policy_digest = null;
  return {
    acted: true,
    minted: false,
    held: true,
    envelope: DEFAULT_ENVELOPE,
    category: cls.category ?? null,
    reason: res.reason,
    ...(res.withdrawal ? { withdrawal: res.withdrawal, asked: normalizeEnvelope(cls.envelope) } : {}),
  };
}
