// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A catalog row named on `run` (its role_id, or exactly its label) is a
// claim. It maps to the lease the turn holds for that row. The model is PIP;
// this module is PDP. Never throws. Never stores the claim as the acting lease.

import { catalogByRoleId } from "./catalog.js";
import { ENVELOPE_RANK } from "./catalog_admit.js";
import { LEASE_STATE } from "./lease_authority.js";

export const AUTHORITY_MISMATCH_REASON = {
  omitted: "omitted",
  not_integer: "not_integer",
  out_of_range: "out_of_range",
  ambiguous_row: "ambiguous_row",
  unknown_catalog_row: "unknown_catalog_row",
  not_minted: "not_minted",
  catalog_require_approval: "catalog_require_approval",
  none_active: "none_active",
};

export function parseRoleId(raw) {
  if (raw === undefined || raw === null || raw === "") {
    return { ok: false, claimed: null, reason: AUTHORITY_MISMATCH_REASON.omitted };
  }
  if (typeof raw === "number" && Number.isInteger(raw)) {
    return { ok: true, claimed: raw, reason: null };
  }
  if (typeof raw === "string") {
    const t = raw.trim();
    if (/^-?\d+$/.test(t)) {
      const n = Number(t);
      if (Number.isInteger(n)) return { ok: true, claimed: n, reason: null };
    }
    return { ok: false, claimed: raw, reason: AUTHORITY_MISMATCH_REASON.not_integer };
  }
  return { ok: false, claimed: raw, reason: AUTHORITY_MISMATCH_REASON.not_integer };
}

export function hasCatalogSession(catalogAdmit) {
  return Boolean(
    catalogAdmit &&
      catalogAdmit.skipped !== true &&
      !catalogAdmit.error &&
      Array.isArray(catalogAdmit.authorities),
  );
}

function envelopeRank(envelope) {
  return ENVELOPE_RANK[envelope] ?? 0;
}

export function narrowestActiveMinted(authorities, leaseGet) {
  const active = [];
  for (const a of authorities || []) {
    if (!a?.mint || !a.lease_id) continue;
    const row = typeof leaseGet === "function" ? leaseGet(a.lease_id) : null;
    const state = row?.state ?? LEASE_STATE.ACTIVE;
    if (state !== LEASE_STATE.ACTIVE) continue;
    active.push({
      ...a,
      envelope: a.envelope ?? row?.envelope ?? null,
      state,
      lease: row,
    });
  }
  active.sort((a, b) => envelopeRank(a.envelope) - envelopeRank(b.envelope));
  return active[0] ?? null;
}

function leaseForBind(minted, leaseGet) {
  const row = minted?.lease_id && typeof leaseGet === "function" ? leaseGet(minted.lease_id) : null;
  if (row?.lease_id) return row;
  if (!minted?.lease_id) return null;
  return {
    lease_id: minted.lease_id,
    parent_lease_id: minted.parent ?? minted.parent_lease_id ?? null,
    campaign_id: minted.campaign_id ?? null,
    lease_epoch: 1,
    envelope: minted.envelope ?? null,
    policy_digest: minted.policy_digest ?? null,
    egress: minted.egress ?? [],
    axis: minted.axis ?? [],
    state: LEASE_STATE.ACTIVE,
  };
}

function failClosed({ claimed, reason, fallback, leaseGet }) {
  if (!fallback?.lease_id) {
    return {
      bind: false,
      claimed_role_id: claimed,
      derived_role_id: null,
      derived_lease_id: null,
      mismatch: {
        claimed_role_id: claimed,
        derived_role_id: null,
        derived_lease_id: null,
        reason: AUTHORITY_MISMATCH_REASON.none_active,
      },
      lease: null,
      reason: AUTHORITY_MISMATCH_REASON.none_active,
    };
  }
  const derived_role_id = fallback.role_id ?? null;
  return {
    bind: true,
    claimed_role_id: claimed,
    derived_role_id,
    derived_lease_id: fallback.lease_id,
    mismatch: {
      claimed_role_id: claimed,
      derived_role_id,
      derived_lease_id: fallback.lease_id,
      reason,
    },
    lease: leaseForBind(fallback, leaseGet),
    reason,
  };
}

// A claim that is exactly a row's label names that row.
function rowByLabel(catalog, raw) {
  if (typeof raw !== "string" || !raw) return null;
  return (catalog?.rows ?? []).find((r) => r?.label === raw) ?? null;
}

/**
 * The row of `catalog` a claim names: { row, claimed }, or { row: null,
 * claimed, reason }. A claim that reads as an integer (a number, or a string
 * of digits) is a role_id, as it was before rows could be named by label;
 * one that is also the label of a row other than that role_id's names
 * neither (`ambiguous_row`), and a number given as a number never is. Any
 * other claim is an exact label.
 */
export function claimedRow(catalog, raw) {
  const parsed = parseRoleId(raw);
  const byLabel = rowByLabel(catalog, raw);
  if (!parsed.ok) {
    if (byLabel) return { row: byLabel, claimed: byLabel.label };
    return { row: null, claimed: parsed.claimed, reason: parsed.reason };
  }
  let byId = null;
  try {
    byId = catalogByRoleId(catalog).get(parsed.claimed) ?? null;
  } catch {
    byId = null;
  }
  if (byLabel && byLabel !== byId) return { row: null, claimed: parsed.claimed, reason: AUTHORITY_MISMATCH_REASON.ambiguous_row };
  if (!byId) return { row: null, claimed: parsed.claimed, reason: AUTHORITY_MISMATCH_REASON.out_of_range };
  return { row: byId, claimed: parsed.claimed };
}

/** The row of `catalog` a claim names (claimedRow); null when it names none. */
export function namedRow(catalog, raw) {
  return claimedRow(catalog, raw).row;
}

/** How a resolved call came to its lease, as the ledger records it: the row
 *  it named, the turn's own lease when it named none, or the fallback for
 *  a claim that did not hold, with why. */
export function routeOfResolved(resolved) {
  const why = resolved?.mismatch?.reason ?? null;
  if (resolved?.reason === "no_catalog_session" || why === AUTHORITY_MISMATCH_REASON.omitted) return { by: "turn" };
  if (why) return { by: "fallback", reason: why };
  return { by: "named", reason: resolved?.reason ?? null };
}

function holdReason(row) {
  if (!row) return AUTHORITY_MISMATCH_REASON.unknown_catalog_row;
  if (row.approval === "require_approval") return AUTHORITY_MISMATCH_REASON.catalog_require_approval;
  return AUTHORITY_MISMATCH_REASON.not_minted;
}

/**
 * Map a PIP claim to a derived catalog child.
 * Selection failure → fallbackLease (the turn envelope) when provided, else
 * the narrowest ACTIVE minted child (not the root) + mismatch.
 * In-range ordinal of a minted child, including REVOKED → honor the map,
 * except the row fallbackLease.label names, the turn's own, and only while
 * that row's minted child is still ACTIVE: then the turn lease. A channel
 * does not pass the label, so it stays on its child. A child that is no
 * longer ACTIVE stays that child, and the call is refused.
 */
export function resolveRunAuthority({
  claimedRaw,
  catalog,
  catalogAdmit,
  leaseGet = null,
  fallbackLease = null,
} = {}) {
  if (!hasCatalogSession(catalogAdmit) || !catalog?.rows) {
    return {
      bind: false,
      claimed_role_id: null,
      derived_role_id: null,
      derived_lease_id: null,
      mismatch: null,
      lease: null,
      reason: "no_catalog_session",
    };
  }

  const authorities = catalogAdmit.authorities || [];
  const fallback = fallbackLease?.lease_id
    ? {
        lease_id: fallbackLease.lease_id,
        role_id: fallbackLease.role_id ?? null,
        envelope: fallbackLease.envelope ?? null,
        parent_lease_id: fallbackLease.parent_lease_id ?? null,
        campaign_id: fallbackLease.campaign_id ?? null,
        lease_epoch: fallbackLease.lease_epoch ?? 1,
        egress: fallbackLease.egress ?? [],
        axis: fallbackLease.axis ?? [],
        policy_digest: fallbackLease.policy_digest ?? null,
      }
    : narrowestActiveMinted(authorities, leaseGet);
  const parsed = claimedRow(catalog, claimedRaw);
  const row = parsed.row;
  if (!row) {
    return failClosed({ claimed: parsed.claimed, reason: parsed.reason, fallback, leaseGet });
  }

  // By label: a child's role_id is its position in the catalog it was minted
  // from, which need not be the copy the model was shown.
  const minted = authorities.find((a) => a.mint && a.lease_id && a.label === row.label);
  if (!minted) {
    return failClosed({
      claimed: parsed.claimed,
      reason: holdReason(row),
      fallback,
      leaseGet,
    });
  }

  // The turn lease was minted for this row too, with its envelope and egress,
  // and it holds the project head; the catalog child has its own files.
  // A claim for the turn's own row acts on the turn lease, as an
  // unbound call does, while that child is still ACTIVE. Once it is revoked
  // the claim stays on the child, so the refusal is the child's.
  const child = typeof leaseGet === "function" ? leaseGet(minted.lease_id) : null;
  const childActive = (child?.state ?? LEASE_STATE.ACTIVE) === LEASE_STATE.ACTIVE;
  if (childActive && fallback?.lease_id && fallbackLease?.label === row.label) {
    return {
      bind: true,
      claimed_role_id: parsed.claimed,
      // The broker's role for this row. The call runs on the turn lease, and
      // the ordinal the model was shown need not be this role's number.
      derived_role_id: minted.role_id ?? null,
      derived_lease_id: fallback.lease_id,
      mismatch: null,
      lease: leaseForBind(fallback, leaseGet),
      reason: "turn_row",
    };
  }

  return {
    bind: true,
    claimed_role_id: parsed.claimed,
    // The role whose lease the call runs under, in the catalog it was minted from.
    derived_role_id: minted.role_id ?? null,
    derived_lease_id: minted.lease_id,
    mismatch: null,
    lease: leaseForBind(minted, leaseGet),
    reason: "catalog_allow",
  };
}

/** session_info: report state, including revoked. Do not filter labels. */
export function catalogSessionView(catalogAdmit, leaseGet, catalog) {
  if (!catalogAdmit) return catalogAdmit;
  const byLabel = new Map((catalog?.rows || []).map((r) => [r.label, r]));
  const authorities = (catalogAdmit.authorities || []).map((a) => {
    const row = byLabel.get(a.label);
    const lease = a.lease_id && typeof leaseGet === "function" ? leaseGet(a.lease_id) : null;
    return {
      role_id: a.role_id ?? row?.role_id ?? null,
      label: a.label,
      lease_id: a.lease_id || null,
      action: a.action,
      mint: a.mint === true,
      envelope: a.envelope ?? row?.envelope ?? null,
      state: lease?.state ?? null,
      reason: a.reason || null,
    };
  });
  return { ...catalogAdmit, authorities };
}
