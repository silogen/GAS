// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// EffectGrant: one broker object for every credentialed effect, not a
// git-only PublishGrant. The broker does not learn git, SQL, or SMTP.
// An adapter supplies freeze -> manifest, precondition(target) -> state token,
// optional derive(manifest) -> effect_id, and apply(grant, credential).
// apply is the only place a sealed credential handle is presented, and the
// only place the CAS is honored. The standing secret is not in the gateway
// process; a credential proxy swaps a synthetic ticket. Git push is adapter one.
// apply_receipt is not the run/MCP receipt: it records whether apply landed
// (applied), dest CAS failed (stale), or dest was unchanged and the remote
// refused the object (rejected). Slot spend without that status makes replay
// look like a successful no-op.
// grant_id is a domain-separated digest of the tuple (not a UUID / command_id).
// valid_until is stamped from the descriptor window, not the caller.
//
// Verifiability is what the broker can independently establish:
//   verification - artifact is content-addressed and re-derivable (git, OCI)
//   transition   - readable precondition, result not re-derivable (DB row, ETag)
//   attribution  - irreversible / unobservable (mail, DROP, external payment)
// Reversibility, not adapter identity, drives approval mode.
//
// Q3: agent and broker hold credentials only as handles. A same-identity extra
// process is not isolation. Stamper/applier counts only if the stamper
// credential is unreachable from the applier.

import { createHash } from "node:crypto";

export const EFFECT_TYPE = Object.freeze({
  gitPush: "git.push",
  sqlUpdate: "sql.update",
  fileWrite: "file.write",
  mailSend: "mail.send",
});

export const VERIFIABILITY = Object.freeze({
  verification: "verification",
  transition: "transition",
  attribution: "attribution",
});

export const REVERSIBILITY = Object.freeze({
  recoverableIdempotent: "recoverable_idempotent",
  recoverableEffort: "recoverable_effort",
  irreversible: "irreversible",
});

/** Outcome of apply. Not a run receipt. Replay of applied is a no-op;
 *  stale (dest moved) and rejected (policy/hook) are not. Mail hold is
 *  never applied: the grant is spent as one of MAIL_APPLY_STATUS. */
export const APPLY_STATUS = Object.freeze({
  applied: "applied",
  stale: "stale",
  rejected: "rejected",
});

/** Directory-per-state mail outcomes. Not APPLY_STATUS.applied. */
export const MAIL_APPLY_STATUS = Object.freeze({
  held: "held",
  confirmed: "confirmed",
  attempting: "attempting",
  receipted: "receipted",
  canceled: "canceled",
  quarantined: "quarantined",
});

export function isMailApplyStatus(status) {
  return (
    status === MAIL_APPLY_STATUS.held ||
    status === MAIL_APPLY_STATUS.confirmed ||
    status === MAIL_APPLY_STATUS.attempting ||
    status === MAIL_APPLY_STATUS.receipted ||
    status === MAIL_APPLY_STATUS.canceled ||
    status === MAIL_APPLY_STATUS.quarantined
  );
}

function isApplyStatus(status) {
  return (
    status === APPLY_STATUS.applied ||
    status === APPLY_STATUS.stale ||
    status === APPLY_STATUS.rejected ||
    isMailApplyStatus(status)
  );
}

const GRANT_ID_DOMAIN = "gas.effect_grant.v1";

/** GitHub App installation tokens last 1h; grant must not outlive that class. */
export const GIT_PUSH_VALID_FOR_MS = 60 * 60 * 1000;

/** Sealed audience names. Not PAT / DSN / SMTP password. cred://file is the
 *  catalog slot audience, not a standing secret in the git proxy. */
export const GITHUB_CREDENTIAL_HANDLE = "cred://github";
export const SQL_CREDENTIAL_HANDLE = "cred://sql";
export const FILE_CREDENTIAL_HANDLE = "cred://file";
export const MAIL_CREDENTIAL_HANDLE = "cred://smtp";

export const GIT_PUSH_DESCRIPTOR = Object.freeze({
  effect_type: EFFECT_TYPE.gitPush,
  verifiability: VERIFIABILITY.verification,
  reversibility: REVERSIBILITY.recoverableIdempotent,
  valid_for_ms: GIT_PUSH_VALID_FOR_MS,
  credential_handle: GITHUB_CREDENTIAL_HANDLE,
});

export const SQL_UPDATE_DESCRIPTOR = Object.freeze({
  effect_type: EFFECT_TYPE.sqlUpdate,
  verifiability: VERIFIABILITY.transition,
  reversibility: REVERSIBILITY.recoverableEffort,
  valid_for_ms: GIT_PUSH_VALID_FOR_MS,
  credential_handle: SQL_CREDENTIAL_HANDLE,
});

export const FILE_WRITE_DESCRIPTOR = Object.freeze({
  effect_type: EFFECT_TYPE.fileWrite,
  verifiability: VERIFIABILITY.verification,
  reversibility: REVERSIBILITY.recoverableIdempotent,
  valid_for_ms: GIT_PUSH_VALID_FOR_MS,
  credential_handle: FILE_CREDENTIAL_HANDLE,
});

/** Where dest state was observed at mint. Applier-read, not a ledger cache. */
export const PRECONDITION_SOURCE = Object.freeze({
  applier: "applier",
  ledger: "ledger",
});

export const MAIL_SEND_DESCRIPTOR = Object.freeze({
  effect_type: EFFECT_TYPE.mailSend,
  verifiability: VERIFIABILITY.attribution,
  reversibility: REVERSIBILITY.irreversible,
  valid_for_ms: GIT_PUSH_VALID_FOR_MS,
  credential_handle: MAIL_CREDENTIAL_HANDLE,
});

const DESCRIPTORS = Object.freeze({
  [EFFECT_TYPE.gitPush]: GIT_PUSH_DESCRIPTOR,
  [EFFECT_TYPE.sqlUpdate]: SQL_UPDATE_DESCRIPTOR,
  [EFFECT_TYPE.fileWrite]: FILE_WRITE_DESCRIPTOR,
  [EFFECT_TYPE.mailSend]: MAIL_SEND_DESCRIPTOR,
});

/** Unknown type -> null (fail closed). Omitted type is git.push, adapter one. */
export function descriptorFor(effect_type) {
  const type = String(effect_type || EFFECT_TYPE.gitPush).trim();
  return DESCRIPTORS[type] || null;
}

export function requiresNamedHuman(descriptor) {
  return (
    descriptor?.verifiability === VERIFIABILITY.attribution ||
    descriptor?.reversibility === REVERSIBILITY.irreversible
  );
}

export function isNamedHuman(value) {
  const v = String(value || "").trim();
  if (!/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(v)) return false;
  return !destLooksLikeSecret(v);
}

export function destLooksLikeSecret(value) {
  const s = String(value || "");
  if (!s) return false;
  return (
    /postgres:\/\//i.test(s) ||
    /mysql:\/\//i.test(s) ||
    /mongodb:\/\//i.test(s) ||
    /smtps?:\/\//i.test(s) ||
    /\bgh[pousr]_/i.test(s) ||
    /github_pat_/i.test(s) ||
    /password=/i.test(s) ||
    /\/\/[^/\s]+:[^/\s]+@/i.test(s)
  );
}

export function stampEffectDescriptor(grant, descriptor) {
  const desc = descriptor || descriptorFor(grant?.effect_type);
  if (!desc) return grant;
  return {
    ...grant,
    effect_type: desc.effect_type,
    verifiability: desc.verifiability,
    reversibility: desc.reversibility,
    credential_handle: stampCredentialHandle(desc),
  };
}

/** Handle from the adapter descriptor. Caller-supplied value is ignored. */
export function stampCredentialHandle(descriptor) {
  const handle = String(descriptor?.credential_handle || "").trim();
  if (!handle.startsWith("cred://") || handle === "cred://" || /\s/.test(handle)) return null;
  if (handle.startsWith("tkt_")) return null;
  return handle;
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

/** Window from freeze (or now). Future frozen_at cannot extend past now.
 *  Caller-supplied valid_until is ignored. Broker stamps this, not apply. */
export function stampValidity(frozen_at, descriptor, now = Date.now() / 1000) {
  const ms = Number(descriptor?.valid_for_ms);
  if (!Number.isFinite(ms) || ms <= 0) return null;
  const clock = Number(now);
  if (!Number.isFinite(clock) || clock <= 0) return null;
  const frozen = Number(frozen_at);
  const origin = Number.isFinite(frozen) && frozen > 0 ? Math.min(frozen, clock) : clock;
  return origin + ms / 1000;
}

export function grantExpired(grant, now = Date.now() / 1000) {
  const until = Number(grant?.valid_until);
  if (!Number.isFinite(until) || until <= 0) return true;
  return Number(now) > until;
}

export function canonicalManifest(manifest) {
  if (!Array.isArray(manifest)) return [];
  return manifest
    .map((item) => ({
      path: String(typeof item === "string" ? item : item?.path || ""),
      hash: String(typeof item === "string" ? "" : item?.hash || ""),
    }))
    .filter((item) => item.path)
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** Domain-separated digest over the transition tuple. Not command_id. */
export function grantIdFor(grant) {
  const desc = descriptorFor(grant?.effect_type);
  const writer_lease_id = String(grant?.writer_lease_id || "").trim();
  const publish_lease_id = String(grant?.publish_lease_id || grant?.lease_id || "").trim();
  const effect_type = String(grant?.effect_type || EFFECT_TYPE.gitPush).trim();
  const precondition = String(grant?.precondition || grant?.expected_old || "").trim();
  const manifest = canonicalManifest(grant?.manifest);
  if (
    !desc ||
    !writer_lease_id ||
    !publish_lease_id ||
    writer_lease_id === publish_lease_id ||
    !precondition ||
    !manifest.length
  ) {
    return null;
  }
  if (desc.effect_type === EFFECT_TYPE.gitPush) {
    const repo = String(grant?.repo || grant?.dest?.repo || "").trim();
    const remote = String(grant?.remote || grant?.dest?.remote || "").trim();
    const ref = String(grant?.ref || grant?.dest?.ref || "").trim();
    const commit_sha = String(grant?.commit_sha || grant?.effect_id || "").trim();
    if (!repo || !remote || !ref || !commit_sha) return null;
    const payload = JSON.stringify({
      writer_lease_id,
      publish_lease_id,
      dest: { repo, remote, ref },
      precondition,
      commit_sha,
      effect_type,
      manifest,
    });
    return createHash("sha256").update(`${GRANT_ID_DOMAIN}\n`).update(payload).digest("hex");
  }
  const dest = canonicalDest(grant, desc);
  if (!dest) return null;
  const payload = JSON.stringify({
    writer_lease_id,
    publish_lease_id,
    dest,
    precondition,
    effect_id: String(grant?.effect_id || grant?.commit_sha || ""),
    effect_type,
    manifest,
  });
  return createHash("sha256").update(`${GRANT_ID_DOMAIN}\n`).update(payload).digest("hex");
}

export function canonicalDest(grant, descriptor) {
  const desc = descriptor || descriptorFor(grant?.effect_type);
  if (!desc) return null;
  if (desc.effect_type === EFFECT_TYPE.gitPush) {
    const repo = String(grant?.repo || grant?.dest?.repo || "").trim();
    const remote = String(grant?.remote || grant?.dest?.remote || "").trim();
    const ref = String(grant?.ref || grant?.dest?.ref || "").trim();
    if (!repo || !remote || !ref) return null;
    const dest = { repo, remote, ref };
    if (destLooksLikeSecret(JSON.stringify(dest))) return null;
    return dest;
  }
  const raw = grant?.dest && typeof grant.dest === "object" && !Array.isArray(grant.dest) ? grant.dest : {};
  let dest = null;
  if (desc.effect_type === EFFECT_TYPE.sqlUpdate) {
    if (
      raw.dest_root != null ||
      raw.destRoot != null ||
      raw.root != null ||
      raw.db != null ||
      raw.dbPath != null ||
      raw.dsn != null
    ) {
      return null;
    }
    if (
      raw.sql != null ||
      raw.statement != null ||
      raw.query != null ||
      raw.text != null ||
      raw.version != null
    ) {
      return null;
    }
    const resource = String(raw.resource || "").trim();
    const slot = String(raw.slot || "").trim();
    if (!/^[A-Za-z0-9._-]+$/.test(resource)) return null;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) return null;
    dest = { slot, resource };
  } else if (desc.effect_type === EFFECT_TYPE.fileWrite) {
    if (raw.dest_root != null || raw.destRoot != null || raw.root != null) return null;
    const path = String(raw.path || "").trim().replaceAll("\\", "/");
    const slot = String(raw.slot || "").trim();
    if (!path || path.startsWith("/") || path.includes("..") || path.includes("\\")) return null;
    if (path.split("/").includes(".gas-file-journal")) return null;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) return null;
    dest = { path, slot };
  } else if (desc.effect_type === EFFECT_TYPE.mailSend) {
    if (
      raw.to != null ||
      raw.from != null ||
      raw.cc != null ||
      raw.bcc != null ||
      raw.smtp != null ||
      raw.dsn != null ||
      raw.relay != null ||
      raw.host != null ||
      raw.dest_root != null ||
      raw.destRoot != null ||
      raw.root != null
    ) {
      return null;
    }
    const slot = String(raw.slot || "").trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) return null;
    dest = { slot };
  }
  if (!dest || destLooksLikeSecret(JSON.stringify(dest))) return null;
  return dest;
}
