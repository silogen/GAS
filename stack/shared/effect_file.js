// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// File adapter: freeze is content-addressed bytes. Precondition is dest
// content hash (zeros if missing), observed by the file applier through
// openat2 — not by this process. Dest is { slot, path }. Slot indexes the
// operator catalog dest-root; path is relative inside it. dest_root is never
// a grant field and never a ticket field. apply talks to the applier unix
// socket. cred://file is the catalog audience name, not a vault PAT.

import { createHash } from "node:crypto";

import { APPLY_STATUS, EFFECT_TYPE, FILE_WRITE_DESCRIPTOR, PRECONDITION_SOURCE, canonicalDest, grantExpired, stampApplyReceipt } from "./effect_grant.js";
import {
  fileApplierApply,
  fileApplierPrecondition,
  fileApplierSock,
  issueFileTicket,
  revokeFileTicket,
} from "./file_applier.js";

export const FILE_EMPTY = "0".repeat(40);

/** The applier needs openat2, so elsewhere file effects are refused by name. */
function noApplierReason(platform = process.platform) {
  return platform === "linux" ? "no_file_applier" : "file_effects_linux_only";
}

function sha256(buf) {
  return `sha256:${createHash("sha256").update(buf).digest("hex")}`;
}

export function freezeFile(bytes) {
  if (bytes == null) return { ok: false, reason: "no_bytes", manifest: [] };
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes));
  const hash = sha256(buf);
  return { ok: true, reason: null, manifest: [{ path: "bytes", hash }], hash, bytes: buf };
}

const APPLY_FILE_KEYS = new Set(["dest", "bytes", "to", "grant_id", "ticket", "ticketSock", "env", "precondition"]);
const PRECONDITION_FILE_KEYS = new Set(["ticketSock", "ticket", "dest", "env"]);

function refuseDestRoot(args, allowed) {
  if (!args || typeof args !== "object") return false;
  if (args.destRoot != null || args.dest_root != null || args.root != null) return true;
  if (allowed && Object.keys(args).some((key) => !allowed.has(key))) return true;
  return false;
}

/** Mint-time dest hash. Observation is the applier, labeled as such. */
export async function filePrecondition({ ticketSock, ticket, dest, env } = {}) {
  if (refuseDestRoot(arguments[0], PRECONDITION_FILE_KEYS) || refuseDestRoot(dest)) {
    return { ok: false, reason: "dest_root_not_allowed", precondition: null, source: null };
  }
  const canon = canonicalDest({ dest, effect_type: EFFECT_TYPE.fileWrite }, FILE_WRITE_DESCRIPTOR);
  if (!canon) return { ok: false, reason: "bad_dest", precondition: null, source: null };
  const sock = ticketSock || fileApplierSock(env);
  if (!sock) return { ok: false, reason: noApplierReason(), precondition: null, source: null };
  let tkt = ticket;
  let minted = false;
  if (!tkt) {
    const issued = await issueFileTicket(sock, canon.slot);
    if (!issued.ok) return { ok: false, reason: issued.reason || "no_ticket", precondition: null, source: null };
    tkt = issued.ticket;
    minted = true;
  }
  try {
    const out = await fileApplierPrecondition(sock, { ticket: tkt, path: canon.path, slot: canon.slot });
    if (!out?.ok) {
      return { ok: false, reason: out?.reason || "io", precondition: null, source: null };
    }
    const source = out.source === PRECONDITION_SOURCE.ledger ? PRECONDITION_SOURCE.ledger : PRECONDITION_SOURCE.applier;
    return {
      ok: true,
      reason: null,
      precondition: String(out.precondition || FILE_EMPTY),
      source,
    };
  } finally {
    if (minted) await revokeFileTicket(sock, tkt);
  }
}

/** Broker mints file.write grants. Dest I/O is the applier, not this function. */
export async function applyFile(args = {}) {
  if (refuseDestRoot(args, APPLY_FILE_KEYS) || refuseDestRoot(args.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  const sock = args.ticketSock || fileApplierSock(args.env);
  if (!sock) return { ok: false, reason: noApplierReason(), status: null };
  const dest = canonicalDest({ dest: args.dest, effect_type: EFFECT_TYPE.fileWrite }, FILE_WRITE_DESCRIPTOR);
  if (!dest) return { ok: false, reason: "bad_dest", status: null };
  const frozen = freezeFile(args.bytes);
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  const to = String(args.to || frozen.hash);
  if (to !== frozen.hash) return { ok: false, reason: "hash_mismatch", status: null };
  const grant_id =
    String(args.grant_id || "").trim() ||
    createHash("sha256").update(dest.slot).update("\n").update(dest.path).update("\n").update(to).digest("hex");
  let ticket = args.ticket;
  let minted = false;
  if (!ticket) {
    const issued = await issueFileTicket(sock, dest.slot);
    if (!issued.ok) return { ok: false, reason: issued.reason || "no_ticket", status: null };
    ticket = issued.ticket;
    minted = true;
  }
  try {
    const out = await fileApplierApply(sock, {
      ticket,
      path: dest.path,
      slot: dest.slot,
      from: args.precondition || FILE_EMPTY,
      to,
      grant_id,
      bytes: frozen.bytes,
    });
    if (out?.reason === "stale" || out?.status === APPLY_STATUS.stale) {
      return { ok: false, reason: "stale", status: APPLY_STATUS.stale, source: PRECONDITION_SOURCE.applier };
    }
    if (!out?.ok) return { ok: false, reason: out?.reason || "io", status: null };
    if (out.status !== APPLY_STATUS.applied || String(out.dest_hash || "") !== to) {
      return {
        ok: false,
        reason: out.reason || "stale_lock",
        status: null,
        source: PRECONDITION_SOURCE.applier,
        dest_hash: out.dest_hash || null,
      };
    }
    return {
      ok: true,
      reason: null,
      status: APPLY_STATUS.applied,
      source: PRECONDITION_SOURCE.applier,
      dest_hash: out.dest_hash,
    };
  } finally {
    if (minted) await revokeFileTicket(sock, ticket);
  }
}

/**
 * Apply an approved file.write grant and spend the slot.
 * @param {object} args
 * @param {object} args.grant
 * @param {Buffer|string} args.bytes
 * @param {function(string, object): {ok?: boolean, reason?: string, grant?: object}} args.consumeGrant
 *   Required. Invoked only for applied|stale. Hash runs before replay:
 *   re-freeze is the grant binding, not a second authorization. Matching
 *   bytes on a spent applied grant stay idempotent success; other bytes
 *   are hash_mismatch, not replay. Helper io/locked/journal_failed leaves
 *   the grant unspent.
 * @param {string} [args.ticketSock]
 * @param {NodeJS.ProcessEnv} [args.env]
 */
export async function executeFileGrant(args) {
  const consumeGrant = args?.consumeGrant;
  const grant = args?.grant;
  const bytes = args?.bytes;
  const ticketSock = args?.ticketSock;
  const env = args?.env;
  if (typeof consumeGrant !== "function") {
    return { ok: false, reason: "grant_mismatch", status: null };
  }
  if (refuseDestRoot(grant) || refuseDestRoot(grant?.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  const dest = canonicalDest(grant, FILE_WRITE_DESCRIPTOR);
  if (!dest || (grant?.effect_type || EFFECT_TYPE.fileWrite) !== EFFECT_TYPE.fileWrite) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  if (grant.approval !== "approved") {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  const frozen = freezeFile(bytes);
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  const want = String(grant.effect_id || grant.manifest?.[0]?.hash || "").trim();
  if (!want || frozen.hash !== want) {
    return { ok: false, reason: "hash_mismatch", status: null };
  }
  if (Array.isArray(grant.manifest) && grant.manifest[0]?.hash && grant.manifest[0].hash !== frozen.hash) {
    return { ok: false, reason: "hash_mismatch", status: null };
  }
  if (grant.consumed_at) {
    const status = grant.apply_receipt?.status;
    if (status === APPLY_STATUS.applied) {
      return { ok: true, reason: "replay", status: APPLY_STATUS.applied };
    }
    if (status === APPLY_STATUS.stale) {
      return { ok: false, reason: "stale", status: APPLY_STATUS.stale };
    }
    return { ok: false, reason: "already_consumed", status: null };
  }
  if (grantExpired(grant)) {
    return { ok: false, reason: "grant_expired", status: null };
  }
  if (grant.precondition_source === PRECONDITION_SOURCE.ledger) {
    /* labeled fallback only; apply still re-hashes */
  } else if (grant.precondition_source && grant.precondition_source !== PRECONDITION_SOURCE.applier) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  const applied = await applyFile({
    dest,
    bytes: frozen.bytes,
    precondition: grant.precondition,
    grant_id: grant.grant_id,
    ticketSock,
    env,
  });
  const status = applied.status || (applied.reason === "stale" ? APPLY_STATUS.stale : null);
  if (status !== APPLY_STATUS.applied && status !== APPLY_STATUS.stale) {
    return applied;
  }
  const spent = consumeGrant(grant.command_id, stampApplyReceipt(status, { summary: applied.reason || status }));
  if (spent?.reason === "replay" || spent?.reason === "already_consumed") {
    const recorded = spent.grant?.apply_receipt?.status || status;
    if (recorded === APPLY_STATUS.applied) {
      return { ok: true, reason: "replay", status: recorded };
    }
    if (recorded === APPLY_STATUS.stale) {
      return { ok: false, reason: "stale", status: APPLY_STATUS.stale };
    }
    return { ok: false, reason: "already_consumed", status: null };
  }
  if (applied.ok && spent?.ok === false) {
    return { ok: false, reason: spent?.reason || "consume_failed", status: null };
  }
  return applied;
}

export { FILE_EMPTY as ZERO_LIKE_FILE };
