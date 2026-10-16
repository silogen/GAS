// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Mail adapter: freeze is { slot, subject, body }. Catalog owns From and To.
// Pinning To bounds the audience, not the content — subject and body stay
// caller-controlled. apply talks to the mail applier unix socket and only
// reserves a hold. It does not confirm and does not speak SMTP.
// cred://smtp is the catalog audience name, not a standing secret in the
// git proxy. The broker mints mail.send grants and does not learn SMTP.

import { createHash } from "node:crypto";

import {
  APPLY_STATUS,
  EFFECT_TYPE,
  MAIL_SEND_DESCRIPTOR,
  canonicalDest,
  destLooksLikeSecret,
  grantExpired,
  isMailApplyStatus,
  stampApplyReceipt,
} from "./effect_grant.js";
import {
  issueMailTicket,
  mailApplierApply,
  mailApplierSock,
  mailBodyForbidden,
  revokeMailTicket,
} from "./mail_applier.js";

function sha256(text) {
  return `sha256:${createHash("sha256").update(String(text)).digest("hex")}`;
}

function hasSmtp(args) {
  if (!args || typeof args !== "object") return false;
  return args.smtp != null || args.dsn != null || args.relay != null || args.host != null || args.port != null;
}

function hasCallerRecipients(args) {
  if (!args || typeof args !== "object") return false;
  return args.to != null || args.from != null || args.cc != null || args.bcc != null;
}

function hasDestRoot(args) {
  if (!args || typeof args !== "object") return false;
  return args.destRoot != null || args.dest_root != null || args.root != null;
}

export function freezeMail(args = {}) {
  if (hasSmtp(args) || hasSmtp(args.dest)) {
    return { ok: false, reason: "smtp_not_allowed", manifest: [] };
  }
  if (hasCallerRecipients(args) || hasCallerRecipients(args.dest)) {
    return { ok: false, reason: "to_not_allowed", manifest: [] };
  }
  if (hasDestRoot(args) || hasDestRoot(args.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", manifest: [] };
  }
  const dest = canonicalDest({ dest: args.dest, effect_type: EFFECT_TYPE.mailSend }, MAIL_SEND_DESCRIPTOR);
  if (!dest) return { ok: false, reason: "bad_dest", manifest: [] };
  const subject = String(args.subject || "").trim();
  const body = String(args.body || "");
  if (!subject || !body) return { ok: false, reason: "no_message", manifest: [] };
  if (/[\r\n]/.test(subject) || mailBodyForbidden(body)) return { ok: false, reason: "usage", manifest: [] };
  const canonical = JSON.stringify({ slot: dest.slot, subject, body });
  if (destLooksLikeSecret(canonical)) return { ok: false, reason: "secret_in_mail", manifest: [] };
  const hash = sha256(canonical);
  return { ok: true, reason: null, manifest: [{ path: "message", hash }], hash, canonical, subject, body, dest };
}

/** Broker mints mail.send grants. This function reserves a hold; it does not send. */
export async function applyMail(args = {}) {
  if (hasSmtp(args) || hasSmtp(args.dest)) {
    return { ok: false, reason: "smtp_not_allowed", status: null };
  }
  if (hasCallerRecipients(args) || hasCallerRecipients(args.dest)) {
    return { ok: false, reason: "to_not_allowed", status: null };
  }
  if (hasDestRoot(args) || hasDestRoot(args.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  const sock = args.ticketSock || mailApplierSock(args.env);
  if (!sock) return { ok: false, reason: "no_mail_applier", status: null };
  const frozen = freezeMail(args);
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  const grant_id = String(args.grant_id || "").trim();
  if (!/^[a-f0-9]{64}$/.test(grant_id)) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  let ticket = args.ticket;
  let minted = false;
  if (!ticket) {
    const issued = await issueMailTicket(sock, frozen.dest.slot);
    if (!issued.ok) return { ok: false, reason: issued.reason || "no_ticket", status: null };
    ticket = issued.ticket;
    minted = true;
  }
  try {
    const out = await mailApplierApply(sock, {
      ticket,
      slot: frozen.dest.slot,
      grant_id,
      subject: frozen.subject,
      body: frozen.body,
      valid_until:
        args.valid_until != null
          ? args.valid_until
          : Math.floor((Date.now() + MAIL_SEND_DESCRIPTOR.valid_for_ms) / 1000),
    });
    if (!out?.ok) {
      return {
        ok: false,
        reason: out?.reason || "io",
        status: isMailApplyStatus(out?.status) ? out.status : null,
      };
    }
    if (!isMailApplyStatus(out.status) || out.status === APPLY_STATUS.applied) {
      return { ok: false, reason: "unmatched", status: null };
    }
    return {
      ok: true,
      reason: null,
      status: out.status,
      digest: out.digest,
      grant_id,
      source: "applier",
    };
  } finally {
    if (minted) await revokeMailTicket(sock, ticket);
  }
}

/**
 * Gateway checks before hold. Confirm/send stay off this path.
 * Consume stamps a mail hold status, never applied.
 * @param {function(string, object): {ok?: boolean, reason?: string, grant?: object}} args.consumeGrant
 *   Required. Missing is grant_mismatch, not a skip. Hash runs before replay.
 */
export async function executeMailGrant(args) {
  const consumeGrant = args?.consumeGrant;
  const grant = args?.grant;
  const subject = args?.subject;
  const body = args?.body;
  const ticketSock = args?.ticketSock;
  const env = args?.env;
  if (typeof consumeGrant !== "function") {
    return { ok: false, reason: "grant_mismatch", status: null };
  }
  if (hasSmtp(grant) || hasSmtp(grant?.dest)) {
    return { ok: false, reason: "smtp_not_allowed", status: null };
  }
  if (hasCallerRecipients(grant) || hasCallerRecipients(grant?.dest)) {
    return { ok: false, reason: "to_not_allowed", status: null };
  }
  if (hasDestRoot(grant) || hasDestRoot(grant?.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  const dest = canonicalDest(grant, MAIL_SEND_DESCRIPTOR);
  if (!dest || (grant?.effect_type || EFFECT_TYPE.mailSend) !== EFFECT_TYPE.mailSend) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  if (grant.approval !== "approved") {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  if (!/^[a-f0-9]{64}$/.test(String(grant.grant_id || "").trim())) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  const frozen = freezeMail({ dest, subject, body });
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
    if (isMailApplyStatus(status)) {
      return { ok: true, reason: "replay", status };
    }
    return { ok: false, reason: "already_consumed", status: null };
  }
  if (grantExpired(grant)) {
    return { ok: false, reason: "grant_expired", status: null };
  }
  const held = await applyMail({
    dest,
    subject: frozen.subject,
    body: frozen.body,
    grant_id: grant.grant_id,
    valid_until: grant.valid_until,
    ticketSock,
    env,
  });
  if (!held.ok || !isMailApplyStatus(held.status)) {
    return held;
  }
  const spent = consumeGrant(grant.command_id, stampApplyReceipt(held.status, { summary: held.reason || held.status }));
  if (spent?.reason === "replay" || spent?.reason === "already_consumed") {
    const recorded = spent.grant?.apply_receipt?.status || held.status;
    if (isMailApplyStatus(recorded)) {
      return { ok: true, reason: "replay", status: recorded };
    }
    return { ok: false, reason: "already_consumed", status: null };
  }
  if (spent?.ok === false) {
    return { ok: false, reason: spent?.reason || "consume_failed", status: null };
  }
  return held;
}
