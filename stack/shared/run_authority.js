// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Catalog role_id on `run` is a claim. The broker maps it to a minted child.
// The model is PIP; this module is PDP. Never throws. Never stores the claim
// as the acting lease. A string label is not a lookup.

import { catalogByRoleId } from "./catalog.js";
import { ENVELOPE_RANK } from "./catalog_admit.js";
import { LEASE_STATE } from "./lease_authority.js";

export const AUTHORITY_MISMATCH_REASON = {
  omitted: "omitted",
  not_integer: "not_integer",
  out_of_range: "out_of_range",
  unknown_catalog_row: "unknown_catalog_row",
  not_minted: "not_minted",
  catalog_require_approval: "catalog_require_approval",
  folded: "folded",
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

function holdReason(row) {
  if (!row) return AUTHORITY_MISMATCH_REASON.unknown_catalog_row;
  if (row.approval === "require_approval") return AUTHORITY_MISMATCH_REASON.catalog_require_approval;
  if (row.authority_boundary !== true) return AUTHORITY_MISMATCH_REASON.folded;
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
  const parsed = parseRoleId(claimedRaw);
  if (!parsed.ok) {
    return failClosed({ claimed: parsed.claimed, reason: parsed.reason, fallback, leaseGet });
  }

  let row = null;
  try {
    row = catalogByRoleId(catalog).get(parsed.claimed) ?? null;
  } catch {
    row = null;
  }
  if (!row) {
    return failClosed({
      claimed: parsed.claimed,
      reason: AUTHORITY_MISMATCH_REASON.out_of_range,
      fallback,
      leaseGet,
    });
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
  // and it holds the work; the catalog child beside it is not seeded with the
  // work. A claim for the turn's own row acts on the turn lease, as an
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
