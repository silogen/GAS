// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SQL adapter: freeze is a canonical statement plus bound params. Dest is a
// resource name, never a DSN. apply CAS-updates a version token. The broker
// does not parse SQL. The standing DSN (if any) stays in the credential proxy.

import { createHash } from "node:crypto";
import Database from "better-sqlite3";

import { APPLY_STATUS, EFFECT_TYPE, canonicalDest, destLooksLikeSecret } from "./effect_grant.js";

export const SQL_EMPTY = "0".repeat(40);

function sha256(text) {
  return `sha256:${createHash("sha256").update(String(text)).digest("hex")}`;
}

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

export function freezeSql({ sql, params = [] } = {}) {
  const canon = canonicalSql(sql, params);
  if (!canon.ok) return { ok: false, reason: canon.reason, manifest: [] };
  return {
    ok: true,
    reason: null,
    manifest: [{ path: "statement", hash: sha256(canon.text) }],
    canonical: canon.text,
  };
}

function openEffects(dbPath) {
  const db = new Database(dbPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS gas_effect (
      resource TEXT PRIMARY KEY,
      body TEXT NOT NULL,
      version TEXT NOT NULL
    )
  `);
  return db;
}

export function sqlPrecondition(dbPath, dest) {
  const canon = canonicalDest({ dest, effect_type: EFFECT_TYPE.sqlUpdate }, null);
  if (!canon) return { ok: false, reason: "bad_dest", precondition: null };
  const db = openEffects(dbPath);
  try {
    const row = db.prepare("SELECT version FROM gas_effect WHERE resource = ?").get(canon.resource);
    return { ok: true, reason: null, precondition: row?.version || SQL_EMPTY };
  } finally {
    db.close();
  }
}

export function applySql({ dbPath, dest, precondition, sql, params = [], ticket }) {
  if (!String(ticket || "").startsWith("tkt_")) {
    return { ok: false, reason: "no_ticket", status: null };
  }
  const frozen = freezeSql({ sql, params });
  if (!frozen.ok) return { ok: false, reason: frozen.reason, status: null };
  const canon = canonicalDest({ dest, effect_type: EFFECT_TYPE.sqlUpdate }, null);
  if (!canon) return { ok: false, reason: "bad_dest", status: null };
  const db = openEffects(dbPath);
  try {
    const row = db.prepare("SELECT version FROM gas_effect WHERE resource = ?").get(canon.resource);
    const have = row?.version || SQL_EMPTY;
    if (have !== String(precondition || "")) {
      return { ok: false, reason: "stale_dest", status: APPLY_STATUS.stale };
    }
    const next = sha256(`${frozen.canonical}|${have}`);
    if (!row) {
      db.prepare("INSERT INTO gas_effect(resource, body, version) VALUES(?, ?, ?)").run(
        canon.resource,
        frozen.canonical,
        next,
      );
    } else {
      const info = db
        .prepare("UPDATE gas_effect SET body = ?, version = ? WHERE resource = ? AND version = ?")
        .run(frozen.canonical, next, canon.resource, have);
      if (info.changes !== 1) {
        return { ok: false, reason: "stale_dest", status: APPLY_STATUS.stale };
      }
    }
    return { ok: true, reason: null, status: APPLY_STATUS.applied, version: next };
  } finally {
    db.close();
  }
}
