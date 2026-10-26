// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SQL adapter: freeze is caller params (body) plus dest { slot, resource }.
// The catalog owns the statement. This process does not open the dest
// database. apply talks to the SQL applier unix socket. cred://sql is the
// catalog audience name, not a DSN in the git proxy. canonicalSql DROP/;
// checks are hygiene on catalog statements, not the hop.
//
// Hash definition: canonical JSON of { slot, resource, body }. Slot is the
// catalog statement identity (caller SQL is refused). resource and body are
// the bound parameters. Hashing statement text only would leave params free.

import { createHash } from "node:crypto";

import {
  APPLY_STATUS,
  EFFECT_TYPE,
  PRECONDITION_SOURCE,
  SQL_UPDATE_DESCRIPTOR,
  canonicalDest,
  destLooksLikeSecret,
  grantExpired,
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

function hasCallerNonce(args) {
  if (!args || typeof args !== "object") return false;
  return args.last_lease_id != null || args.lastLeaseId != null;
}

function hasLeaseId(args) {
  if (!args || typeof args !== "object") return false;
  return hasCallerNonce(args) || args.lease_id != null || args.leaseId != null;
}

/** Hygiene only. Not an allowlist. Catalog load uses this; caller SQL does not. */
export function canonicalSql(sql, params = []) {
  const text = String(sql || "").trim().replace(/\s+/g, " ");
  if (!text) return { ok: false, reason: "no_sql", text: null };
  if (text.includes(";") || /--|\/\*/.test(text)) return { ok: false, reason: "multi_statement", text: null };
  if (!/^(insert|update)\b/i.test(text)) return { ok: false, reason: "not_update", text: null };
  if (/\b(create|drop|alter|grant|revoke|attach|detach)\b/i.test(text)) {
    return { ok: false, reason: "forbidden_sql", text: null };
  }
  if (/^insert\b/i.test(text) && /\bselect\b/i.test(text)) {
    return { ok: false, reason: "multi_row", text: null };
  }
  if (/\bon\s+conflict\b/i.test(text)) return { ok: false, reason: "on_conflict", text: null };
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
  if (hasLeaseId(args) || hasLeaseId(args.dest)) {
    return { ok: false, reason: "last_lease_id_not_allowed", manifest: [] };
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
  if (hasLeaseId(arguments[0]) || hasLeaseId(dest)) {
    return { ok: false, reason: "last_lease_id_not_allowed", precondition: null, source: null };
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
  if (hasLeaseId(args) || hasLeaseId(args.dest)) {
    return { ok: false, reason: "last_lease_id_not_allowed", status: null };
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
  const grant_id = String(args.grant_id || "").trim();
  if (!/^[a-f0-9]{8,64}$/.test(grant_id)) {
    return { ok: false, reason: "grant_mismatch", status: null };
  }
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

/**
 * Apply an approved sql.update grant and spend the slot.
 * @param {object} args
 * @param {object} args.grant
 * @param {string} args.body
 * @param {function(string, object): {ok?: boolean, reason?: string, grant?: object}} args.consumeGrant
 *   Required. Invoked only for applied|stale. Replay of a spent grant must
 *   return the recorded outcome (already_consumed / replay is not a failure).
 *   Helper io/locked/journal_failed leaves the grant unspent.
 * @param {string} [args.ticketSock]
 * @param {NodeJS.ProcessEnv} [args.env]
 */
export async function executeSqlGrant(args) {
  const consumeGrant = args?.consumeGrant;
  const grant = args?.grant;
  const body = args?.body;
  const ticketSock = args?.ticketSock;
  const env = args?.env;
  if (typeof consumeGrant !== "function") {
    return { ok: false, reason: "grant_mismatch", status: null };
  }
  if (hasSqlText(grant) || hasSqlText(grant?.dest)) {
    return { ok: false, reason: "sql_not_allowed", status: null };
  }
  if (hasDestRoot(grant) || hasDestRoot(grant?.dest)) {
    return { ok: false, reason: "dest_root_not_allowed", status: null };
  }
  if (hasCallerNonce(grant) || hasLeaseId(grant?.dest) || hasLeaseId(args)) {
    return { ok: false, reason: "last_lease_id_not_allowed", status: null };
  }
  const dest = canonicalDest(grant, SQL_UPDATE_DESCRIPTOR);
  if (!dest || (grant?.effect_type || EFFECT_TYPE.sqlUpdate) !== EFFECT_TYPE.sqlUpdate) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  if (grant.approval !== "approved") {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  const frozen = freezeSql({ dest, body });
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
    /* labeled fallback only; apply still re-reads */
  } else if (grant.precondition_source && grant.precondition_source !== PRECONDITION_SOURCE.applier) {
    return { ok: false, reason: "invalid_grant", status: null };
  }
  if (!/^[a-f0-9]{8,64}$/.test(String(grant.grant_id || "").trim())) {
    return { ok: false, reason: "grant_mismatch", status: null };
  }
  const applied = await applySql({
    dest,
    body: frozen.body,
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

export { SQL_EMPTY as ZERO_LIKE_SQL };
