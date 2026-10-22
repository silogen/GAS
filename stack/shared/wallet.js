// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Gateway wallet: last-used lineage roots for (user × tenant × workspace).
// Freeze: pointer only. Not STATE, Not a grant, not epoch, not a handle.
// Lives beside AUDIT_DB. Broker lookup still decides if the root may act.
// Ledger listResumableRoots is the fail-closed set for this identity on this
// db. Wallet last-N still seeds extra names. Resume never attaches from a
// wallet hit.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, parse as parsePath, resolve } from "node:path";

const MAX_ROOTS = 16;

export function walletPathFromAuditDb(auditDb) {
  const db = resolve(String(auditDb || "./audit.db"));
  const p = parsePath(db);
  return join(p.dir, `${p.name}.wallet.json`);
}

export function walletKey({ user, tenant, workspace }) {
  const ws = resolve(String(workspace || "."));
  return `${String(user || "")}|${String(tenant || "")}|${ws}`;
}

export function loadStore(path) {
  try {
    const j = JSON.parse(readFileSync(path, "utf8"));
    if (j && typeof j === "object" && j.entries && typeof j.entries === "object") {
      return j;
    }
  } catch {
    /* missing or unreadable → empty */
  }
  return { entries: {} };
}

function normalizeRoot(row) {
  const lease_id = row?.lease_id ? String(row.lease_id).trim() : "";
  if (!lease_id) return null;
  const campaign = row.campaign_id ? String(row.campaign_id).trim() : "";
  const updated_at = Number(row.updated_at);
  return {
    lease_id,
    campaign_id: campaign || lease_id,
    updated_at: Number.isFinite(updated_at) ? updated_at : 0,
  };
}

/** Last-N roots for this key, newest first. Accepts the legacy single-id shape. */
export function listCandidates(path, key) {
  if (!path || !key) return [];
  const row = loadStore(path).entries[key];
  if (!row) return [];
  if (Array.isArray(row.roots) && row.roots.length) {
    const out = [];
    const seen = new Set();
    for (const r of row.roots) {
      const n = normalizeRoot(r);
      if (!n || seen.has(n.lease_id)) continue;
      seen.add(n.lease_id);
      out.push(n);
    }
    return out;
  }
  const n = normalizeRoot(row);
  return n ? [n] : [];
}

export function lookup(path, key) {
  const [first] = listCandidates(path, key);
  if (!first) return null;
  return { lease_id: first.lease_id, campaign_id: first.campaign_id };
}

export function remember(path, key, { lease_id, campaign_id }) {
  const id = String(lease_id || "").trim();
  if (!path || !key || !id) return false;
  mkdirSync(dirname(resolve(path)), { recursive: true });
  const store = loadStore(path);
  const campaign = String(campaign_id || id).trim() || id;
  const updated_at = Date.now() / 1000;
  const rest = listCandidates(path, key).filter((r) => r.lease_id !== id);
  const roots = [{ lease_id: id, campaign_id: campaign, updated_at }, ...rest].slice(
    0,
    MAX_ROOTS,
  );
  store.entries[key] = {
    lease_id: id,
    campaign_id: campaign,
    updated_at,
    roots,
  };
  writeFileSync(path, `${JSON.stringify(store, null, 2)}\n`);
  return true;
}
