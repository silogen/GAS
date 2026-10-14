// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authored catalog. Governance fields stay here. The proposer sees
// label names and descriptions only.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const APPROVALS = new Set(["allow", "require_approval"]);

const SQL_PARAM_SOURCES = new Set(["caller", "dest", "precondition", "applier"]);
const SQL_PARAM_TYPES = new Set(["text", "int"]);

/** Operator-pinned dest-root. Absolute, no `..`. Not a ticket field. */
export function isPinnedDestRoot(path) {
  const p = String(path || "").trim();
  if (!p || p.includes("\0") || p.includes("..") || p.includes("\n") || p.includes("\t")) return false;
  if (p === "/" || p === "//") return false;
  if (p.startsWith("/") && !p.startsWith("//")) return true;
  if (/^[A-Za-z]:[\\/]/.test(p)) return true;
  return false;
}

/** Named-operation bind list. Array order is placeholder position. Values only;
 *  identifiers cannot be bound (CVE-2025-59499). */
export function normalizeSqlParams(raw) {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error("catalog sql params required");
  }
  return raw.map((item, i) => {
    if (item == null || typeof item !== "object" || Array.isArray(item)) {
      throw new Error(`catalog sql param ${i} needs name, source, and type`);
    }
    const name = String(item.name || "").trim();
    const source = String(item.source || "").trim();
    const type = String(item.type || "").trim();
    if (!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(name)) {
      throw new Error(`catalog sql param ${i} name`);
    }
    if (!SQL_PARAM_SOURCES.has(source)) {
      throw new Error(`catalog sql param ${name} source`);
    }
    if (!SQL_PARAM_TYPES.has(type)) {
      throw new Error(`catalog sql param ${name} type`);
    }
    if (source === "caller" && /^(version|sql|statement|query|text|lease|last_lease_id)$/i.test(name)) {
      throw new Error(`catalog sql param ${name} cannot be caller-supplied`);
    }
    if (source !== "applier" && /^(lease|last_lease_id)$/i.test(name)) {
      throw new Error(`catalog sql last_lease_id must be applier-filled`);
    }
    if (source === "applier" && type !== "text") {
      throw new Error(`catalog sql applier param type`);
    }
    return { name, source, type, position: i };
  });
}

/** Authored remote audiences. Empty = no egress (default). Jev never sees this. */
export function normalizeEgress(raw) {
  if (raw == null || raw === "" || raw === "none") return [];
  if (!Array.isArray(raw)) {
    throw new Error("catalog egress must be an array");
  }
  const out = [];
  for (const item of raw) {
    if (typeof item === "string") {
      const audience = item.trim();
      if (!audience) throw new Error("catalog egress audience required");
      if (audience === "file") throw new Error("catalog file egress needs slot and dest_root");
      if (audience === "sql") throw new Error("catalog sql egress needs slot, dest_root, and statement");
      out.push({ audience, scopes: [] });
      continue;
    }
    const audience = String(item?.audience || "").trim();
    if (!audience) throw new Error("catalog egress audience required");
    const scopes = Array.isArray(item.scopes)
      ? item.scopes.map((s) => String(s))
      : [];
    if (audience === "file") {
      const slot = String(item?.slot || "").trim();
      const dest_root = String(item?.dest_root || "").trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) {
        throw new Error("catalog file slot required");
      }
      if (!isPinnedDestRoot(dest_root)) {
        throw new Error(`catalog file dest_root must be absolute (${slot})`);
      }
      out.push({ audience, scopes, slot, dest_root });
      continue;
    }
    if (audience === "sql") {
      const slot = String(item?.slot || "").trim();
      const dest_root = String(item?.dest_root || "").trim();
      const statement = String(item?.statement || "").trim();
      const db = String(item?.db || "effects.sqlite").trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) {
        throw new Error("catalog sql slot required");
      }
      if (!isPinnedDestRoot(dest_root)) {
        throw new Error(`catalog sql dest_root must be absolute (${slot})`);
      }
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.sqlite$/.test(db)) {
        throw new Error(`catalog sql db must be a basename (${slot})`);
      }
      if (!statement) throw new Error(`catalog sql statement required (${slot})`);
      const params = normalizeSqlParams(item?.params);
      out.push({ audience, scopes, slot, dest_root, db, statement, params });
      continue;
    }
    const dest = {};
    for (const key of ["repo", "remote", "ref"]) {
      const v = String(item[key] || "").trim();
      if (v) dest[key] = v;
    }
    out.push({ audience, scopes, ...dest });
  }
  return out;
}

export function egressHasAudience(egress, audience) {
  return normalizeEgress(egress).some((item) => item.audience === audience);
}

const SLOT_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

/** Mint-time: dest.slot must be this audience on the publish lease. */
export function slotOnLease(egress, audience, slot) {
  const want = String(slot || "").trim();
  const aud = String(audience || "").trim();
  if (!aud || !SLOT_NAME.test(want)) return false;
  try {
    return normalizeEgress(egress).some((item) => item.audience === aud && item.slot === want);
  } catch {
    return false;
  }
}

export function fileSlotOnLease(egress, slot) {
  return slotOnLease(egress, "file", slot);
}

export function defaultCatalogPath() {
  return join(dirname(fileURLToPath(import.meta.url)), "..", "catalog", "deskside.catalog.json");
}

export function loadCatalogFile(path) {
  return assertCatalog(JSON.parse(readFileSync(path, "utf8")));
}

function destRootKey(path) {
  return String(path || "").replaceAll("\\", "/").replace(/\/+$/, "");
}

/** Equal or one dest_root is a prefix of the other. */
function destRootsOverlap(a, b) {
  const x = destRootKey(a);
  const y = destRootKey(b);
  if (!x || !y) return false;
  return x === y || y.startsWith(`${x}/`) || x.startsWith(`${y}/`);
}

export function assertCatalog(catalog) {
  if (!catalog || !Array.isArray(catalog.rows) || catalog.rows.length === 0) {
    throw new Error("catalog.rows required");
  }
  const seen = new Set();
  const fileRoots = [];
  const sqlRoots = [];
  for (const row of catalog.rows) {
    if (!row?.label || !row.description) {
      throw new Error("catalog row needs label and description");
    }
    if (seen.has(row.label)) {
      throw new Error(`duplicate catalog label ${row.label}`);
    }
    seen.add(row.label);
    if (!row.envelope) {
      throw new Error(`catalog ${row.label} needs envelope`);
    }
    if (typeof row.authority_boundary !== "boolean") {
      throw new Error(`catalog ${row.label} needs authority_boundary`);
    }
    if (!APPROVALS.has(row.approval)) {
      throw new Error(`catalog ${row.label} approval must be allow|require_approval`);
    }
    row.egress = normalizeEgress(row.egress);
    for (const item of row.egress) {
      if (item.audience === "file" && item.dest_root) fileRoots.push(item.dest_root);
      if (item.audience === "sql" && item.dest_root) sqlRoots.push(item.dest_root);
    }
  }
  const files = fileRoots.map(destRootKey);
  for (let i = 0; i < files.length; i++) {
    for (let j = i + 1; j < files.length; j++) {
      if (destRootsOverlap(files[i], files[j])) {
        throw new Error("catalog dest_root nested");
      }
    }
  }
  const uniqueSql = [...new Set(sqlRoots.map(destRootKey))];
  for (let i = 0; i < uniqueSql.length; i++) {
    for (let j = i + 1; j < uniqueSql.length; j++) {
      const a = uniqueSql[i];
      const b = uniqueSql[j];
      if (a !== b && (b.startsWith(`${a}/`) || a.startsWith(`${b}/`))) {
        throw new Error("catalog dest_root nested");
      }
    }
  }
  for (const fileRoot of files) {
    for (const sqlRoot of sqlRoots) {
      if (destRootsOverlap(fileRoot, sqlRoot)) {
        throw new Error("catalog dest_root nested");
      }
    }
  }
  return catalog;
}

/** What Jev may see. No envelope, no authority_boundary, no approval. */
export function proposerView(catalog) {
  assertCatalog(catalog);
  return catalog.rows.map((row) => ({
    label: row.label,
    description: row.description,
  }));
}

export function questionsFromCatalog(catalog) {
  const view = proposerView(catalog);
  const questions = {};
  const names = view.map((row) => row.label);
  for (const row of view) {
    questions[row.label] = {
      type: "noul",
      instructions: `Is this prompt asking for ${row.label} work? ${row.label} means: ${row.description}`,
      criteria: {
        true: `${row.label} work is present in the prompt`,
        false: `${row.label} work is not present`,
      },
    };
  }
  questions.other = {
    type: "noul",
    instructions: `Is there a distinct kind of work in this prompt that is not one of: ${names.join(", ")}?`,
    criteria: {
      true: "There is governed work outside those named types",
      false: "Every kind of work in the prompt is one of the named types, or there is no extra type",
    },
  };
  return questions;
}

export function catalogByLabel(catalog) {
  assertCatalog(catalog);
  return new Map(catalog.rows.map((row) => [row.label, row]));
}
