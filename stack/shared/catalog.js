// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authored catalog. Governance fields stay here. The proposer sees
// label names and descriptions only.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** Numeric GitHub repo id from the catalog row. Same rules as github_app_token. */
function parseRepositoryId(value) {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value) || value <= 0) return null;
    return value;
  }
  const s = String(value ?? "").trim();
  if (!/^[1-9][0-9]{0,15}$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n <= 0) return null;
  return n;
}

/** owner/name from the catalog row. Empty if the shape is wrong. */
function catalogFullName(value) {
  const s = String(value || "").trim();
  if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(s)) return "";
  return s;
}

const APPROVALS = new Set(["allow", "require_approval"]);

/** Operator-pinned dest-root. Absolute, no `..`. Not a ticket field. */
export function isPinnedDestRoot(path) {
  const p = String(path || "").trim();
  if (!p || p.includes("\0") || p.includes("..") || p.includes("\n") || p.includes("\t")) return false;
  if (p === "/" || p === "//") return false;
  if (p.startsWith("/") && !p.startsWith("//")) return true;
  if (/^[A-Za-z]:[\\/]/.test(p)) return true;
  return false;
}

function githubDestFields(item) {
  const dest = {};
  for (const key of ["repo", "remote", "ref"]) {
    const v = String(item?.[key] || "").trim();
    if (v) dest[key] = v;
  }
  const hasId = item?.repository_id != null && item?.repository_id !== "";
  const repository_id = hasId ? parseRepositoryId(item.repository_id) : null;
  if (hasId && repository_id == null) {
    throw new Error("catalog github repository_id");
  }
  if (repository_id != null) dest.repository_id = repository_id;
  if (dest.repo) {
    const nwo = catalogFullName(dest.repo);
    if (!nwo) throw new Error("catalog github repo");
    dest.repo = nwo;
  }
  const hasAny = Boolean(dest.repo || dest.remote || dest.ref || dest.repository_id);
  if (hasAny && (!dest.repo || !dest.remote || !dest.ref || dest.repository_id == null)) {
    throw new Error("catalog github dest needs repo, remote, ref, and repository_id");
  }
  return dest;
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
    const dest = audience === "github" ? githubDestFields(item) : {};
    if (audience !== "github") {
      for (const key of ["repo", "remote", "ref"]) {
        const v = String(item[key] || "").trim();
        if (v) dest[key] = v;
      }
    }
    out.push({ audience, scopes, ...dest });
  }
  return out;
}

/** Catalog-pinned GitHub dest. Numeric id is the pin; the nwo must agree at mint. */
export function githubCatalogDest(catalog) {
  const dests = [];
  for (const row of catalog?.rows || []) {
    for (const item of normalizeEgress(row.egress)) {
      if (item.audience === "github" && item.repository_id != null) dests.push(item);
    }
  }
  if (dests.length === 0) return { ok: false, reason: "no_github_repository_id" };
  const ids = new Set(dests.map((d) => d.repository_id));
  const names = new Set(dests.map((d) => String(d.repo || "").toLowerCase()));
  if (ids.size !== 1 || names.size !== 1) return { ok: false, reason: "multiple_github_repository_ids" };
  const d = dests[0];
  return {
    ok: true,
    reason: null,
    repository_id: d.repository_id,
    repo: d.repo,
    remote: d.remote,
    ref: d.ref,
  };
}

/** Audience claim only. Dest schema (nwo + repository_id) is catalog load / App mint, not hop-check. Lease dest.repo is owner/name; git HTTPS is derived at fetch/push. */
export function egressHasAudience(egress, audience) {
  const want = String(audience || "").trim();
  if (!want || !Array.isArray(egress)) return false;
  return egress.some((item) => {
    if (typeof item === "string") return item.trim() === want;
    return String(item?.audience || "").trim() === want;
  });
}

/** Mint-time: dest.slot must be a file audience on the publish lease. */
export function fileSlotOnLease(egress, slot) {
  const want = String(slot || "").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(want)) return false;
  try {
    return normalizeEgress(egress).some((item) => item.audience === "file" && item.slot === want);
  } catch {
    return false;
  }
}

/** A row's AXIS capability names, sorted and unique. Whether the platform
 *  defines them is checked where its axis-capabilities.yaml is loaded
 *  (shared/axis_capabilities.js). */
export function normalizeAxis(raw) {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw new Error("axis must be an array of capability names");
  for (const name of raw) {
    if (typeof name !== "string" || !/^[a-z][a-z0-9-]*$/.test(name)) {
      throw new Error(`axis entry ${JSON.stringify(name)} is not a capability name`);
    }
  }
  return [...new Set(raw)].sort();
}

export function defaultCatalogPath() {
  return join(dirname(fileURLToPath(import.meta.url)), "..", "catalog", "deskside.catalog.json");
}

export function loadCatalogFile(path) {
  return assertCatalog(JSON.parse(readFileSync(path, "utf8")));
}

export function assertCatalog(catalog) {
  if (!catalog || !Array.isArray(catalog.rows) || catalog.rows.length === 0) {
    throw new Error("catalog.rows required");
  }
  const seen = new Set();
  const seenRole = new Set();
  const fileRoots = [];
  for (let i = 0; i < catalog.rows.length; i += 1) {
    const row = catalog.rows[i];
    if (!row?.label || !row.description) {
      throw new Error("catalog row needs label and description");
    }
    if (seen.has(row.label)) {
      throw new Error(`duplicate catalog label ${row.label}`);
    }
    seen.add(row.label);
    if (!Number.isInteger(row.role_id) || row.role_id !== i) {
      throw new Error(`catalog ${row.label} role_id must be the row ordinal ${i}`);
    }
    if (seenRole.has(row.role_id)) {
      throw new Error(`duplicate catalog role_id ${row.role_id}`);
    }
    seenRole.add(row.role_id);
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
    }
    try {
      row.axis = normalizeAxis(row.axis);
    } catch (e) {
      throw new Error(`catalog ${row.label}: ${e.message}`);
    }
  }
  const sorted = fileRoots.map((p) => String(p).replaceAll("\\", "/").replace(/\/+$/, "")).sort();
  for (let i = 0; i < sorted.length; i++) {
    for (let j = i + 1; j < sorted.length; j++) {
      if (sorted[j] === sorted[i] || sorted[j].startsWith(`${sorted[i]}/`)) {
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

/** Ordinal → row. The model-facing PIP argument is this integer, not a label. */
export function catalogByRoleId(catalog) {
  assertCatalog(catalog);
  return new Map(catalog.rows.map((row) => [row.role_id, row]));
}

/** Gateway-authored commentary for the run tool. Not a grant. */
export function catalogRoleHelp(catalog) {
  if (!catalog?.rows?.length) return "";
  return catalog.rows.map((row) => `${row.role_id}=${row.label}`).join(", ");
}
