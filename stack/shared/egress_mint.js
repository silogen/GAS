// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-receipt credential derivation. The lease authorises; this module mints
// a short artifact for (lease_id, epoch, audience, request_id). The token is
// returned only to the egress injector — never to AXIS env or MCP text.
// Standing secrets stay in the caller-supplied unwrap(); this module does
// not read process.env for provider keys.

import { LEASE_STATE } from "./lease_authority.js";
import { egressHasAudience } from "./catalog.js";

export function receiptTuple({ lease_id, epoch, audience, request_id }) {
  return `${lease_id}|${epoch}|${audience}|${request_id}`;
}

export class EgressDerivation {
  #cache = new Map();

  authorize({ lease, audience, request_id, approvalSatisfied = true }) {
    if (!lease?.lease_id) {
      return { ok: false, reason: "no_lease" };
    }
    if (lease.state !== LEASE_STATE.ACTIVE) {
      return { ok: false, reason: "lease_revoked" };
    }
    if (!audience) {
      return { ok: false, reason: "no_audience" };
    }
    if (!request_id) {
      return { ok: false, reason: "no_request_id" };
    }
    if (!egressHasAudience(lease.egress, audience)) {
      return { ok: false, reason: "audience_not_on_lease" };
    }
    if (!approvalSatisfied) {
      return { ok: false, reason: "approval_required" };
    }
    return { ok: true, reason: null };
  }

  /**
   * @param {{
   *   lease: object,
   *   audience: string,
   *   request_id: string,
   *   approvalSatisfied?: boolean,
   *   unwrap: () => string
   * }} args
   *   unwrap runs only after authorize succeeds. It must return the standing
   *   secret from a store — not from AXIS env.
   */
  derive({ lease, audience, request_id, approvalSatisfied = true, unwrap }) {
    const auth = this.authorize({ lease, audience, request_id, approvalSatisfied });
    if (!auth.ok) return { ...auth, token: null, cred_ref: null };
    if (typeof unwrap !== "function") {
      return { ok: false, reason: "no_unwrap", token: null, cred_ref: null };
    }
    const token = unwrap();
    if (!token) {
      return { ok: false, reason: "unwrap_empty", token: null, cred_ref: null };
    }
    const cred_ref = `cred://${audience}/${request_id}`;
    this.#cache.set(
      receiptTuple({
        lease_id: lease.lease_id,
        epoch: lease.lease_epoch,
        audience,
        request_id,
      }),
      { cred_ref, issuedAt: Date.now() },
    );
    return { ok: true, reason: null, token, cred_ref };
  }

  /** Drop derived tuples for this lease at this epoch (revoke / authority_change). */
  invalidate(lease_id, epoch = null) {
    const prefix =
      epoch == null ? `${lease_id}|` : `${lease_id}|${epoch}|`;
    for (const key of this.#cache.keys()) {
      if (key.startsWith(prefix)) this.#cache.delete(key);
    }
  }

  has(lease_id, epoch, audience, request_id) {
    return this.#cache.has(
      receiptTuple({ lease_id, epoch, audience, request_id }),
    );
  }
}

export const defaultEgressDerivation = new EgressDerivation();
