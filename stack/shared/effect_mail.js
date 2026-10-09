// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Mail adapter: freeze is a canonical message. Dest is a recipient address,
// never an SMTP URL. Verifiability is attribution; reversibility is
// irreversible: named human required, not GATEWAY_APPROVER auto-approve.
// The broker mints mail.send grants and does not learn SMTP. apply is not wired.

import { createHash } from "node:crypto";

import { destLooksLikeSecret } from "./effect_grant.js";

export function freezeMail({ subject, body } = {}) {
  const subjectText = String(subject || "").trim();
  const bodyText = String(body || "");
  if (!subjectText || !bodyText) return { ok: false, reason: "no_message", manifest: [] };
  const canonical = JSON.stringify({ subject: subjectText, body: bodyText });
  if (destLooksLikeSecret(canonical)) return { ok: false, reason: "secret_in_mail", manifest: [] };
  const hash = `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
  return { ok: true, reason: null, manifest: [{ path: "message", hash }], canonical };
}

/** Broker mints mail.send grants. This adapter does not send mail. */
export function applyMail(_args = {}) {
  return { ok: false, reason: "not_wired", status: null };
}
