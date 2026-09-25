// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Gateway wallet: last-used lineage root for (user × tenant × workspace).
// Freeze: pointer only. Not STATE, not a grant, not epoch, not a handle.
// Lives beside AUDIT_DB. Broker lookup still decides if the root may act.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, parse as parsePath, resolve } from "node:path";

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

export function lookup(path, key) {
  if (!path || !key) return null;
  const row = loadStore(path).entries[key];
  const lease_id = row?.lease_id ? String(row.lease_id).trim() : "";
  if (!lease_id) return null;
  const campaign = row.campaign_id ? String(row.campaign_id).trim() : "";
  return {
    lease_id,
    campaign_id: campaign || lease_id,
  };
}

export function remember(path, key, { lease_id, campaign_id }) {
  const id = String(lease_id || "").trim();
  if (!path || !key || !id) return false;
  mkdirSync(dirname(resolve(path)), { recursive: true });
  const store = loadStore(path);
  store.entries[key] = {
    lease_id: id,
    campaign_id: String(campaign_id || id).trim() || id,
    updated_at: Date.now() / 1000,
  };
  writeFileSync(path, `${JSON.stringify(store, null, 2)}\n`);
  return true;
}
