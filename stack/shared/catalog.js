// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authored catalog. Governance fields stay here. The proposer sees
// label names and descriptions only.

import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { isNamedHuman } from "./effect_grant.js";
import { WEB_AUDIENCE, normalizeWebEgress } from "./web_fetch.js";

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
    if (source === "caller" && name !== "body") {
      throw new Error(`catalog sql param ${name} caller must be body`);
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
      if (audience === "mail") throw new Error("catalog mail egress needs slot, from, and to");
      if (audience === WEB_AUDIENCE) throw new Error("catalog web egress needs sites and pages");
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
    if (audience === "mail") {
      const slot = String(item?.slot || "").trim();
      const from = String(item?.from || "").trim();
      const to = String(item?.to || "").trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) {
        throw new Error("catalog mail slot required");
      }
      if (item?.smtp != null || item?.dsn != null || item?.relay != null || item?.host != null) {
        throw new Error(`catalog mail smtp is not a catalog field (${slot})`);
      }
      if (item?.cc != null || item?.bcc != null || Array.isArray(item?.to) || Array.isArray(item?.from)) {
        throw new Error(`catalog mail To is a single pinned recipient (${slot})`);
      }
      if (/[\r\n,]/.test(String(item?.from || "")) || /[\r\n,]/.test(String(item?.to || ""))) {
        throw new Error(`catalog mail to must be a named mailbox (${slot})`);
      }
      if (!isNamedHuman(from)) {
        throw new Error(`catalog mail from must be a named mailbox (${slot})`);
      }
      if (!isNamedHuman(to)) {
        throw new Error(`catalog mail to must be a named mailbox (${slot})`);
      }
      out.push({ audience, scopes, slot, from, to });
      continue;
    }
    if (audience === WEB_AUDIENCE) {
      out.push({ audience, scopes, ...normalizeWebEgress(item) });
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

export function mailSlotOnLease(egress, slot) {
  return slotOnLease(egress, "mail", slot);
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

/** The shipped catalogs an installer may name instead of a file. */
export const SHIPPED_CATALOGS = Object.freeze({
  interactive: "interactive.catalog.json",
  production: "deskside.catalog.json",
});

export function shippedCatalogPath(name) {
  const file = SHIPPED_CATALOGS[name];
  if (!file) throw new Error(`no shipped catalog ${JSON.stringify(name)} (${Object.keys(SHIPPED_CATALOGS).join(", ")})`);
  return join(dirname(fileURLToPath(import.meta.url)), "..", "catalog", file);
}

/** The catalog with its one github egress item pinned to dest (repo, remote,
 *  ref, repository_id), as a GitHub App needs. Refuses a catalog with no
 *  github egress or more than one. */
export function pinGithubDest(catalog, dest) {
  const out = structuredClone(catalog);
  const items = [];
  for (const row of out?.rows || []) {
    for (const item of Array.isArray(row.egress) ? row.egress : []) {
      if (item && typeof item === "object" && String(item.audience || "").trim() === "github") items.push(item);
    }
  }
  if (items.length === 0) throw new Error("the catalog has no github egress to pin");
  if (items.length > 1) throw new Error("the catalog has more than one github egress; pin it by hand");
  const pinned = githubDestFields({ remote: "origin", ...dest });
  if (pinned.repository_id == null) throw new Error("catalog github dest needs repo, remote, ref, and repository_id");
  Object.assign(items[0], pinned);
  return assertCatalog(out);
}

export function loadCatalogFile(path) {
  return assertCatalog(JSON.parse(readFileSync(path, "utf8")));
}

/** String pre-filter only. Collapses `//` and `/./` so a catalog cannot
 *  spell the same tree two ways. Containment of live dests is
 *  `assertHeldCatalogDests` (held dirfd, walk-up by inode). */
export function destRootKey(path) {
  let p = String(path || "").replaceAll("\\", "/");
  for (let i = 0; i < 8; i++) {
    const next = p.replace(/\/+/g, "/").replace(/\/\.(?=\/|$)/g, "");
    if (next === p) break;
    p = next;
  }
  return p.replace(/\/+$/, "");
}

/** Equal or one dest_root is a prefix of the other. */
export function destRootsOverlap(a, b) {
  const x = destRootKey(a);
  const y = destRootKey(b);
  if (!x || !y) return false;
  return x === y || y.startsWith(`${x}/`) || x.startsWith(`${y}/`);
}

/** Hold dest_root as a directory inode. O_NOFOLLOW so the pin is not a symlink. */
export function holdDestDir(destRoot) {
  if (process.platform === "win32" || fsConstants.O_DIRECTORY == null || fsConstants.O_NOFOLLOW == null) {
    return null;
  }
  return openSync(String(destRoot), fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW);
}

function sameInode(a, b) {
  return a.dev === b.dev && a.ino === b.ino;
}

/** True if parentFd's directory is childFd's directory or an ancestor.
 *  Walks `/proc/self/fd/<n>/..` so a symlink parent cannot hide nesting.
 *  Exhausting 64 steps is dest_root walk (fail closed), not "unrelated". */
export function heldDirContains(parentFd, childFd) {
  const parent = fstatSync(parentFd);
  let fd = openSync(`/proc/self/fd/${childFd}`, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY);
  try {
    for (let i = 0; i < 64; i++) {
      const st = fstatSync(fd);
      if (sameInode(st, parent)) return true;
      let up;
      try {
        up = openSync(`/proc/self/fd/${fd}/..`, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY);
      } catch {
        return false;
      }
      const upSt = fstatSync(up);
      if (sameInode(upSt, st)) {
        closeSync(up);
        return false;
      }
      closeSync(fd);
      fd = up;
    }
    throw new Error("catalog dest_root walk");
  } finally {
    try {
      closeSync(fd);
    } catch {
      /* closed */
    }
  }
}

function destAudienceRoots(catalog) {
  const out = [];
  for (const row of catalog.rows) {
    for (const item of row.egress || []) {
      if ((item.audience === "file" || item.audience === "sql") && item.dest_root) {
        out.push({ audience: item.audience, dest_root: item.dest_root });
      }
    }
  }
  return out;
}

/** Live dest_root containment: hold each pin, refuse nested inodes.
 *  Two SQL slots may share a dest (seed + approve). A file pin may not
 *  share or nest with any other pin. Missing dests are skipped; load
 *  prepare still fails closed if a SQL dest is absent. */
export function assertHeldCatalogDests(catalog) {
  if (process.platform === "win32") return catalog;
  const held = [];
  try {
    for (const row of destAudienceRoots(catalog)) {
      let fd;
      try {
        fd = holdDestDir(row.dest_root);
      } catch {
        continue;
      }
      if (fd == null) continue;
      held.push({ ...row, fd });
    }
    for (let i = 0; i < held.length; i++) {
      for (let j = i + 1; j < held.length; j++) {
        const a = held[i];
        const b = held[j];
        const same = sameInode(fstatSync(a.fd), fstatSync(b.fd));
        const nested = !same && (heldDirContains(a.fd, b.fd) || heldDirContains(b.fd, a.fd));
        if (nested) throw new Error("catalog dest_root nested");
        if (!same) continue;
        if (a.audience === "sql" && b.audience === "sql") continue;
        throw new Error("catalog dest_root nested");
      }
    }
  } finally {
    for (const row of held) {
      try {
        closeSync(row.fd);
      } catch {
        /* closed */
      }
    }
  }
  return catalog;
}

export function assertCatalog(catalog) {
  if (!catalog || !Array.isArray(catalog.rows) || catalog.rows.length === 0) {
    throw new Error("catalog.rows required");
  }
  const seen = new Set();
  const seenRole = new Set();
  const fileRoots = [];
  const sqlRoots = [];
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
      if (item.audience === "sql" && item.dest_root) sqlRoots.push(item.dest_root);
    }
    try {
      row.axis = normalizeAxis(row.axis);
    } catch (e) {
      throw new Error(`catalog ${row.label}: ${e.message}`);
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
