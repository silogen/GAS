// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Mail adapter: freeze is a canonical message. Dest is a recipient address,
// never an SMTP URL. Verifiability is attribution; reversibility is
// irreversible: named human required, not GATEWAY_APPROVER auto-approve.
// apply presents a ticket to a transport; this module does not hold a password.
// The broker does not learn SMTP.

import { createHash } from "node:crypto";

import {
  APPLY_STATUS,
  EFFECT_TYPE,
  MAIL_SEND_DESCRIPTOR,
  canonicalDest,
  destLooksLikeSecret,
  isNamedHuman,
  requiresNamedHuman,
} from "./effect_grant.js";

export function freezeMail({ subject, body } = {}) {
  const subjectText = String(subject || "").trim();
  const bodyText = String(body || "");
  if (!subjectText || !bodyText) return { ok: false, reason: "no_message", manifest: [] };
  const canonical = JSON.stringify({ subject: subjectText, body: bodyText });
  if (destLooksLikeSecret(canonical)) return { ok: false, reason: "secret_in_mail", manifest: [] };
  const hash = `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
  return { ok: true, reason: null, manifest: [{ path: "message", hash }], canonical };
}

export function applyMail({ dest, named_approver, subject, body, ticket, transport }) {
  if (!requiresNamedHuman(MAIL_SEND_DESCRIPTOR)) {
    return { ok: false, reason: "not_attribution", status: null };
  }
  if (!isNamedHuman(named_approver)) {
    return { ok: false, reason: "named_human_required", status: null };
  }
  if (!String(ticket || "").startsWith("tkt_")) {
    return { ok: false, reason: "no_ticket", status: null };
  }
  const destCanon = canonicalDest({ dest, effect_type: EFFECT_TYPE.mailSend }, MAIL_SEND_DESCRIPTOR);
  if (!destCanon) return { ok: false, reason: "bad_dest", status: null };
  const frozen = freezeMail({ subject, body });
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  if (typeof transport !== "function") {
    return { ok: false, reason: "no_transport", status: null };
  }
  const sent = transport({
    to: destCanon.to,
    ticket,
    canonical: frozen.canonical,
  });
  if (sent?.ok !== true) {
    return { ok: false, reason: sent?.reason || "send_failed", status: null };
  }
  return { ok: true, reason: null, status: APPLY_STATUS.applied };
}
