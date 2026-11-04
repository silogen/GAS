// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The session identity as it crosses the broker socket. The gateway sends a
// snapshot with each authority call; the broker rebuilds a SessionIdentity
// from it, runs the same writer the in-process path runs, and returns what
// that writer changed (lineage binding, campaign-mismatch dedup keys), which
// the gateway applies to its own object. Everything in the snapshot is the
// gateway's claim; STATE in the ledger is what the broker checks it against.

import { SessionIdentity } from "../gateway/tool_plane/identity.js";

function str(v, max = 256) {
  return typeof v === "string" ? v.slice(0, max) : null;
}

function lineageOf(lineage) {
  const out = { ...(lineage && typeof lineage === "object" ? lineage : {}) };
  delete out.campaign_mismatch_keys;
  out.egress = Array.isArray(out.egress) ? [...out.egress] : [];
  return out;
}

function mismatchKeys(identity) {
  return identity?.campaignMismatchKeys ?? identity?.lineage?.campaign_mismatch_keys ?? null;
}

export function identityToWire(identity) {
  return {
    session: identity.session,
    runNonce: identity.runNonce ?? "",
    user: identity.user ?? null,
    userSource: identity.userSource ?? null,
    uid: Number.isInteger(identity.uid) ? identity.uid : null,
    processUid: Number.isInteger(identity.processUid) ? identity.processUid : null,
    tenant: identity.tenant ?? null,
    deviceId: identity.deviceId ?? null,
    policyId: identity.policyId ?? null,
    lineageBound: identity.lineageBound === true,
    lineage: lineageOf(identity.lineage),
    campaignMismatchKeys: [...(mismatchKeys(identity) ?? [])],
  };
}

export function identityFromWire(wire) {
  const w = wire && typeof wire === "object" ? wire : {};
  const identity = Object.create(SessionIdentity.prototype);
  Object.assign(identity, {
    session: str(w.session, 128) || "",
    runNonce: str(w.runNonce, 64) || "",
    user: str(w.user),
    userSource: str(w.userSource, 64),
    uid: Number.isInteger(w.uid) && w.uid >= 0 ? w.uid : null,
    processUid: Number.isInteger(w.processUid) && w.processUid >= 0 ? w.processUid : null,
    tenant: str(w.tenant),
    deviceId: str(w.deviceId),
    policyId: str(w.policyId),
    walletPath: "",
    lineageBound: w.lineageBound === true,
    lineage: lineageOf(w.lineage),
    campaignMismatchKeys: new Set(
      (Array.isArray(w.campaignMismatchKeys) ? w.campaignMismatchKeys : []).map(String).slice(0, 1024),
    ),
  });
  return identity;
}

/** What a writer changed on the identity, to send back to the gateway. */
export function identityPatch(identity) {
  return {
    lineageBound: identity.lineageBound === true,
    lineage: lineageOf(identity.lineage),
    campaignMismatchKeys: [...(identity.campaignMismatchKeys ?? [])],
  };
}

/** Applies a broker patch in place: the writers only set lineage fields. */
export function applyIdentityPatch(identity, patch) {
  if (!identity || !patch || typeof patch !== "object") return;
  identity.lineageBound = patch.lineageBound === true;
  if (patch.lineage && typeof patch.lineage === "object") {
    if (!identity.lineage || typeof identity.lineage !== "object") identity.lineage = {};
    Object.assign(identity.lineage, lineageOf(patch.lineage));
  }
  if (Array.isArray(patch.campaignMismatchKeys) && patch.campaignMismatchKeys.length) {
    const keys = mismatchKeys(identity) ?? (identity.lineage.campaign_mismatch_keys = new Set());
    for (const key of patch.campaignMismatchKeys) keys.add(String(key));
  }
}
