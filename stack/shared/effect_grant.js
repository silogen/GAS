// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// EffectGrant: one broker object for every credentialed effect, not a
// git-only PublishGrant. The broker does not learn git, SQL, or SMTP.
// An adapter supplies freeze → manifest, precondition(target) → state token,
// optional derive(manifest) → effect_id, and apply(grant, credential).
// apply is the only place a sealed credential handle is unsealed, and the
// only place the CAS is honored. Git push is adapter one.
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
