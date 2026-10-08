// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// EffectGrant: one broker object for every credentialed effect, not a
// git-only PublishGrant. The broker does not learn git, SQL, or SMTP.
// An adapter supplies freeze → manifest, precondition(target) → state token,
// optional derive(manifest) → effect_id, and apply(grant, credential).
// apply is the only place a sealed credential handle is unsealed, and the
// only place the CAS is honored. Git push is adapter one.
// apply_receipt is not the run/MCP receipt: it records whether apply landed
// (applied), dest CAS failed (stale), or dest was unchanged and the remote
// refused the object (rejected). Slot spend without that status makes replay
// look like a successful no-op.
//
// Verifiability is what the broker can independently establish:
//   verification — artifact is content-addressed and re-derivable (git, OCI)
//   approval     — readable precondition, result not re-derivable (DB row, ETag)
//   attribution  — irreversible / unobservable (mail, DROP, external payment)
// Reversibility, not adapter identity, drives approval mode.
//
// Q3: agent and broker hold credentials only as handles. A same-identity extra
// process is not isolation. Stamper/applier counts only if the stamper
// credential is unreachable from the applier.

export const EFFECT_TYPE = Object.freeze({
  gitPush: "git.push",
});

export const VERIFIABILITY = Object.freeze({
  verification: "verification",
  approval: "approval",
  attribution: "attribution",
});

export const REVERSIBILITY = Object.freeze({
  recoverableIdempotent: "recoverable_idempotent",
  recoverableEffort: "recoverable_effort",
  irreversible: "irreversible",
});

/** Outcome of apply. Not a run receipt. Replay of applied is a no-op;
 *  stale (dest moved) and rejected (policy/hook) are not. */
export const APPLY_STATUS = Object.freeze({
  applied: "applied",
  stale: "stale",
  rejected: "rejected",
});

function isApplyStatus(status) {
  return (
    status === APPLY_STATUS.applied ||
    status === APPLY_STATUS.stale ||
    status === APPLY_STATUS.rejected
  );
}

export const GIT_PUSH_DESCRIPTOR = Object.freeze({
  effect_type: EFFECT_TYPE.gitPush,
  verifiability: VERIFIABILITY.verification,
  reversibility: REVERSIBILITY.recoverableIdempotent,
});

const DESCRIPTORS = Object.freeze({
  [EFFECT_TYPE.gitPush]: GIT_PUSH_DESCRIPTOR,
});

/** Unknown type → null (fail closed). Omitted type is git.push, adapter one. */
export function descriptorFor(effect_type) {
  const type = String(effect_type || EFFECT_TYPE.gitPush).trim();
  return DESCRIPTORS[type] || null;
}

export function stampEffectDescriptor(grant, descriptor) {
  const desc = descriptor || descriptorFor(grant?.effect_type);
  if (!desc) return grant;
  return {
    ...grant,
    effect_type: desc.effect_type,
    verifiability: desc.verifiability,
    reversibility: desc.reversibility,
  };
}

export function stampApplyReceipt(status, { summary } = {}) {
  if (!isApplyStatus(status)) return null;
  const receipt = { status, at: Date.now() / 1000 };
  const s = String(summary || "").trim();
  if (s) receipt.summary = s.slice(0, 240);
  return receipt;
}

export function parseApplyReceipt(raw) {
  if (raw == null || raw === "") return null;
  let obj = raw;
  if (typeof raw === "string") {
    try {
      obj = JSON.parse(raw);
    } catch {
      return null;
    }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  if (!isApplyStatus(obj.status)) return null;
  const ts = Number(obj.at);
  if (!Number.isFinite(ts) || ts <= 0) return null;
  const out = { status: obj.status, at: ts };
  if (obj.summary != null && obj.summary !== "") {
    const s = String(obj.summary).trim().slice(0, 240);
    if (s) out.summary = s;
  }
  return out;
}
