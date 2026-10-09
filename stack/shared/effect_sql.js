// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SQL adapter: freeze is caller params (body) plus dest { slot, resource }.
// The catalog owns the statement. This process does not open the dest
// database. apply talks to the SQL applier unix socket. cred://sql is the
// catalog audience name, not a DSN in the git proxy. canonicalSql DROP/;
// checks are hygiene on catalog statements, not the hop.

import { createHash } from "node:crypto";

import {
  APPLY_STATUS,
  EFFECT_TYPE,
  PRECONDITION_SOURCE,
  SQL_UPDATE_DESCRIPTOR,
  canonicalDest,
  destLooksLikeSecret,
  stampApplyReceipt,
} from "./effect_grant.js";
import {
  issueSqlTicket,
  revokeSqlTicket,
  sqlApplierApply,
  sqlApplierPrecondition,
  sqlApplierSock,
  SQL_EMPTY as APPLIER_EMPTY,
} from "./sql_applier.js";

export const SQL_EMPTY = APPLIER_EMPTY;

function sha256(text) {
  return `sha256:${createHash("sha256").update(String(text)).digest("hex")}`;
}

function hasSqlText(args) {
  if (!args || typeof args !== "object") return false;
  return args.sql != null || args.statement != null || args.query != null || args.text != null;
}

function hasDestRoot(args) {
  if (!args || typeof args !== "object") return false;
  return (
    args.destRoot != null ||
    args.dest_root != null ||
    args.root != null ||
    args.db != null ||
    args.dbPath != null ||
    args.dsn != null
  );
}

/** Hygiene only. Not an allowlist. Catalog load uses this; caller SQL does not. */
export function canonicalSql(sql, params = []) {
  const text = String(sql || "").trim().replace(/\s+/g, " ");
  if (!text) return { ok: false, reason: "no_sql", text: null };
  if (text.includes(";") || /--|\/\*/.test(text)) return { ok: false, reason: "multi_statement", text: null };
  if (!/^(insert|update)\b/i.test(text)) return { ok: false, reason: "not_update", text: null };
  if (/\b(drop|alter|grant|revoke|attach|detach)\b/i.test(text)) {
    return { ok: false, reason: "forbidden_sql", text: null };
  }
  if (!Array.isArray(params)) return { ok: false, reason: "bad_params", text: null };
  const payload = JSON.stringify({ sql: text, params });
  if (destLooksLikeSecret(payload)) return { ok: false, reason: "secret_in_sql", text: null };
  return { ok: true, reason: null, text: payload };
}

export function freezeSql(args = {}) {
  if (hasSqlText(args) || hasSqlText(args.dest) || hasSqlText(args.params)) {
    return { ok: false, reason: "sql_not_allowed", manifest: [] };
  }
  if (hasDestRoot(args) || hasDestRoot(args.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", manifest: [] };
  }
  if (args.version != null || args.dest?.version != null) {
    return { ok: false, reason: "version_not_allowed", manifest: [] };
  }
  const dest = canonicalDest({ dest: args.dest, effect_type: EFFECT_TYPE.sqlUpdate }, SQL_UPDATE_DESCRIPTOR);
  if (!dest) return { ok: false, reason: "bad_dest", manifest: [] };
  if (args.body == null) return { ok: false, reason: "no_body", manifest: [] };
  const body = String(args.body);
  const payload = JSON.stringify({ slot: dest.slot, resource: dest.resource, body });
  if (destLooksLikeSecret(payload)) return { ok: false, reason: "secret_in_sql", manifest: [] };
  const hash = sha256(payload);
  return { ok: true, reason: null, manifest: [{ path: "params", hash }], hash, body, dest };
}

export async function sqlPrecondition({ ticketSock, ticket, dest, env } = {}) {
  if (hasSqlText(arguments[0]) || hasSqlText(dest)) {
    return { ok: false, reason: "sql_not_allowed", precondition: null, source: null };
  }
  if (hasDestRoot(arguments[0]) || hasDestRoot(dest)) {
    return { ok: false, reason: "dest_root_not_allowed", precondition: null, source: null };
  }
  const canon = canonicalDest({ dest, effect_type: EFFECT_TYPE.sqlUpdate }, SQL_UPDATE_DESCRIPTOR);
  if (!canon) return { ok: false, reason: "bad_dest", precondition: null, source: null };
  const sock = ticketSock || sqlApplierSock(env);
  if (!sock) return { ok: false, reason: "no_sql_applier", precondition: null, source: null };
  let tkt = ticket;
  let minted = false;
  if (!tkt) {
    const issued = await issueSqlTicket(sock, canon.slot);
    if (!issued.ok) return { ok: false, reason: issued.reason || "no_ticket", precondition: null, source: null };
    tkt = issued.ticket;
    minted = true;
  }
  try {
    const out = await sqlApplierPrecondition(sock, { ticket: tkt, resource: canon.resource, slot: canon.slot });
    if (!out?.ok) {
      return { ok: false, reason: out?.reason || "io", precondition: null, source: null };
    }
    const source = out.source === PRECONDITION_SOURCE.ledger ? PRECONDITION_SOURCE.ledger : PRECONDITION_SOURCE.applier;
    return {
      ok: true,
      reason: null,
      precondition: String(out.precondition ?? SQL_EMPTY),
      source,
    };
  } finally {
    if (minted) await revokeSqlTicket(sock, tkt);
  }
}

export async function applySql(args = {}) {
  if (hasSqlText(args) || hasSqlText(args.dest)) {
    return { ok: false, reason: "sql_not_allowed", status: null };
  }
  if (hasDestRoot(args) || hasDestRoot(args.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  if (args.version != null || args.dest?.version != null) {
    return { ok: false, reason: "version_not_allowed", status: null };
  }
  const sock = args.ticketSock || sqlApplierSock(args.env);
  if (!sock) return { ok: false, reason: "no_sql_applier", status: null };
  const dest = canonicalDest({ dest: args.dest, effect_type: EFFECT_TYPE.sqlUpdate }, SQL_UPDATE_DESCRIPTOR);
  if (!dest) return { ok: false, reason: "bad_dest", status: null };
  const frozen = freezeSql({ dest, body: args.body });
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  const grant_id =
    String(args.grant_id || "").trim() ||
    createHash("sha256").update(dest.slot).update("\n").update(dest.resource).update("\n").update(frozen.hash).digest("hex");
  let ticket = args.ticket;
  let minted = false;
  if (!ticket) {
    const issued = await issueSqlTicket(sock, dest.slot);
    if (!issued.ok) return { ok: false, reason: issued.reason || "no_ticket", status: null };
    ticket = issued.ticket;
    minted = true;
  }
  try {
    const out = await sqlApplierApply(sock, {
      ticket,
      resource: dest.resource,
      slot: dest.slot,
      from: args.precondition || SQL_EMPTY,
      grant_id,
      body: frozen.body,
    });
    if (out?.reason === "busy") return { ok: false, reason: "busy", status: null };
    if (out?.reason === "stale" || out?.status === APPLY_STATUS.stale) {
      return { ok: false, reason: "stale", status: APPLY_STATUS.stale, source: PRECONDITION_SOURCE.applier };
    }
    if (!out?.ok) return { ok: false, reason: out?.reason || "io", status: null };
    return {
      ok: true,
      reason: null,
      status: APPLY_STATUS.applied,
      source: PRECONDITION_SOURCE.applier,
      dest_hash: out.dest_hash || null,
    };
  } finally {
    if (minted) await revokeSqlTicket(sock, ticket);
  }
}

export async function executeSqlGrant({ grant, body, ticketSock, env, consumeGrant } = {}) {
  if (hasSqlText(grant) || hasSqlText(grant?.dest)) {
    return { ok: false, reason: "sql_not_allowed", status: null };
  }
  if (hasDestRoot(grant) || hasDestRoot(grant?.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  const dest = canonicalDest(grant, SQL_UPDATE_DESCRIPTOR);
  if (!dest || (grant?.effect_type || EFFECT_TYPE.sqlUpdate) !== EFFECT_TYPE.sqlUpdate) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  if (grant.precondition_source === PRECONDITION_SOURCE.ledger) {
    /* labeled fallback only; apply still re-reads */
  } else if (grant.precondition_source && grant.precondition_source !== PRECONDITION_SOURCE.applier) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  const applied = await applySql({
    dest,
    body,
    precondition: grant.precondition,
    grant_id: grant.grant_id,
    ticketSock,
    env,
  });
  const status = applied.status || (applied.reason === "stale" ? APPLY_STATUS.stale : null);
  if (typeof consumeGrant === "function" && status) {
    consumeGrant(grant.command_id, stampApplyReceipt(status, { summary: applied.reason || status }));
  }
  return applied;
}

export { SQL_EMPTY as ZERO_LIKE_SQL };
