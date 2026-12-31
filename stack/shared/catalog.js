// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authored catalog. Governance fields stay here. The proposer sees
// label names and descriptions only.

import { createHash } from "node:crypto";
import { closeSync, constants as fsConstants, fstatSync, openSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { normalizeDestinations } from "./destinations.js";
import { isNamedHuman } from "./effect_grant.js";
import { parseSpecifiers, parseVersion } from "./registry/pep440.js";
import { normalizeSession } from "./session_ceiling.js";
import { isValidName, normalizeName } from "./registry/requirements.js";
import { WEB_AUDIENCE, normalizeWebEgress } from "./web_fetch.js";
import { SEARCH_AUDIENCE, normalizeSearchEgress } from "./web_search.js";

/** Numeric GitHub repo id from the catalog row. Same rules as github_app_token. */
export function parseRepositoryId(value) {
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

/** A row's `project`: whether what its leases change in the project's files
 *  may become part of the project (`publish`) or is undone after each call
 *  (`local`). Every row says which; a ReadOnly row cannot publish. A reader
 *  at schema_version 1 or 2 from before the field ignores it, so only a
 *  catalog at STAGING_CATALOG_VERSION may have it enforced. */
export const PROJECT_MODES = Object.freeze(["local", "publish"]);

/** A catalog without schema_version is 1. Version 2 adds `approver`, `limits`,
 *  `tools` and `destinations`, and refuses unknown fields. Version 3 is
 *  version 2 whose rows' `project` is enforced, which a reader from before
 *  refuses. */
export const CATALOG_SCHEMA_VERSIONS = Object.freeze([1, 2, 3]);

/** The catalog version GAS_TURN_STAGING=on needs: a row's `project` decides
 *  whether its changes may reach the work's head. */
export const STAGING_CATALOG_VERSION = 3;

/** Why GAS_TURN_STAGING=on cannot run under `catalog`, or null. */
export function stagingCatalogRefusal(catalog) {
  if (!catalog) return "GAS_TURN_STAGING=on needs a catalog: a row's project decides whether its changes may reach the work's head";
  const v = catalogSchemaVersion(catalog);
  if (v >= STAGING_CATALOG_VERSION) return null;
  return (
    `GAS_TURN_STAGING=on needs a catalog at schema_version ${STAGING_CATALOG_VERSION}, not ${v}: ` +
    `a GAS that reads schema_version ${v} ignores a row's project, which decides whether its changes may reach the work's head`
  );
}
const V2_ROW_FIELDS = new Set(["role_id", "label", "description", "envelope", "approval", "approver", "project", "egress", "axis", "limits", "tools", "destinations"]);

/** The keys of a row's `limits`, as in the platform's lease-limits.yaml. */
export const ROW_LIMIT_KEYS = Object.freeze(["cpus", "memory_mb", "tasks"]);

/** A row's `limits` ({ cpus?, memory_mb?, tasks? }, at least one), checked;
 *  null when the row has none. Throws on any other shape. They only lower
 *  the platform's limits for the row's envelope (gateway/tool_plane/lease_cgroups.js). */
export function normalizeRowLimits(raw) {
  if (raw === undefined) return null;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("limits must be an object of cpus, memory_mb and tasks");
  const keys = Object.keys(raw);
  if (keys.length === 0) throw new Error("limits names none of cpus, memory_mb and tasks");
  const unknown = keys.find((k) => !ROW_LIMIT_KEYS.includes(k));
  if (unknown) throw new Error(`limits ${unknown} is not one of cpus, memory_mb and tasks`);
  const out = {};
  for (const key of ROW_LIMIT_KEYS) {
    if (!Object.hasOwn(raw, key)) continue;
    const v = raw[key];
    // A call's CPU limit goes to the sandbox in thousandths (session_sandbox.js callLimits): less than 0.01 is too near none.
    const ok = key === "cpus" ? typeof v === "number" && Number.isFinite(v) && v >= 0.01 : Number.isInteger(v) && v > 0;
    if (!ok) throw new Error(`limits ${key} must be ${key === "cpus" ? "a number of at least 0.01" : "a positive integer"}`);
    out[key] = v;
  }
  return out;
}

/** A loaded row's limits, or null. */
export function rowLimits(row) {
  try {
    return normalizeRowLimits(row?.limits);
  } catch {
    return null;
  }
}

function assertRowLimits(row, version) {
  if (!Object.hasOwn(row, "limits")) return;
  if (version === 1) throw new Error(`catalog ${row.label} limits needs schema_version 2`);
  try {
    row.limits = normalizeRowLimits(row.limits);
  } catch (e) {
    throw new Error(`catalog ${row.label}: ${e.message}`);
  }
}

/** A row's `approver`: who may approve what the row holds and plans. Absent,
 *  the host's APPROVER_SELF_APPROVE alone decides, as before version 2. */
export const APPROVER_RULES = Object.freeze(["self", "approvers"]);

/** The catalog's `tainted_exits`, by exit, says what decides when a session
 *  read outside content and its work's files would leave the sandbox:
 *  "approver", a person, as before; "auto_check", GAS's own checks
 *  (gateway/exit_check.js) first, and what they do not pass goes to a person.
 *  The operator's choice, signed with the catalog.
 *    release  onto the work's head, which stays in GAS's state root;
 *    pull     into the developer's checkout, which GAS does not hold;
 *    review   into a new or empty directory, never a checkout
 *             (session_door.mjs project review --into DIR).
 *  Absent, each takes its default: only review is checked unattended. */
export const TAINTED_EXIT_RULES = Object.freeze(["approver", "auto_check"]);
export const TAINTED_EXIT_DEFAULTS = Object.freeze({ release: "approver", pull: "approver", review: "auto_check" });

export function taintedExit(catalog, exit) {
  const v = catalog?.tainted_exits?.[exit];
  return TAINTED_EXIT_RULES.includes(v) ? v : TAINTED_EXIT_DEFAULTS[exit];
}

/** Egress whose purpose is an effect outside the host. A row that holds such
 *  work for approval is its requester's to approve only when all of it is a
 *  push to a repository the row names (publishRow, pushesOnlyToNamedRepo). */
const EFFECT_AUDIENCES = new Set(["github", "mail"]);

export function catalogSchemaVersion(catalog) {
  return catalog && Object.hasOwn(catalog, "schema_version") ? catalog.schema_version : 1;
}

/** A row that holds, for a person, work that leaves the host: a push, a mail. */
export function publishRow(row) {
  return row?.approval === "require_approval" && normalizeEgress(row.egress).some((e) => EFFECT_AUDIENCES.has(e.audience));
}

/** Whether `egress` (a request's, as the approver is shown it) makes an effect outside the host. */
export function egressLeavesHost(egress) {
  return Array.isArray(egress) && egress.some((e) => EFFECT_AUDIENCES.has(typeof e === "string" ? e : e?.audience));
}

/** Whether every item of `egress` that leaves the host is a github push, and
 *  there is at least one. */
export function pushesOnly(egress) {
  if (!egressLeavesHost(egress)) return false;
  return egress.filter((e) => EFFECT_AUDIENCES.has(typeof e === "string" ? e : e?.audience)).every((e) => e?.audience === "github");
}

/** Whether every item of `egress` that leaves the host is a github push naming
 *  its repo, remote, ref and repository_id, and there is at least one. */
export function pushesOnlyToNamedRepo(egress) {
  if (!pushesOnly(egress)) return false;
  return egress
    .filter((e) => EFFECT_AUDIENCES.has(typeof e === "string" ? e : e?.audience))
    .every((e) => Boolean(e.repo && e.remote && e.ref) && e.repository_id != null);
}

/** A row's approver rule: "self", "approvers", or null when the row has none. */
export function rowApprover(row) {
  return APPROVER_RULES.includes(row?.approver) ? row.approver : null;
}

const RULE_WIDTH = { approvers: 0, null: 1, self: 2 };

/** The narrower of two approver rules: approvers, then none, then self. */
export function narrowerApprover(a, b) {
  return RULE_WIDTH[a ?? null] <= RULE_WIDTH[b ?? null] ? (a ?? null) : (b ?? null);
}

/**
 * The approver rule for a request that involves `labels` of `catalog`: the
 * narrowest of their rows'. A label the catalog lacks is approvers'; no label
 * at all is no rule.
 */
export function approverRuleFor(catalog, labels) {
  const rows = new Map((catalog?.rows ?? []).map((r) => [r.label, r]));
  const named = [...new Set((labels ?? []).filter(Boolean))];
  if (named.length === 0) return null;
  return named.map((l) => (rows.has(l) ? rowApprover(rows.get(l)) : "approvers")).reduce(narrowerApprover);
}

const ROW_ENVELOPES = ["ReadOnly", "ExecuteLocal", "WriteCapable"];

/**
 * The widest envelope of the rows of `catalog` that `labels` name: what a
 * request on them may need at most. Null with no label, or when one names no
 * row, or a row without a known envelope.
 */
export function rowEnvelopeFor(catalog, labels) {
  const rows = new Map((catalog?.rows ?? []).map((r) => [r.label, r]));
  const named = [...new Set((labels ?? []).filter(Boolean))];
  if (named.length === 0) return null;
  let widest = -1;
  for (const l of named) {
    const at = ROW_ENVELOPES.indexOf(rows.get(l)?.envelope);
    if (at < 0) return null;
    widest = Math.max(widest, at);
  }
  return ROW_ENVELOPES[widest];
}

function assertRowApprover(row, version) {
  if (version === 1) {
    if (Object.hasOwn(row, "approver")) throw new Error(`catalog ${row.label} approver needs schema_version 2`);
    return;
  }
  const unknown = Object.keys(row).find((k) => !V2_ROW_FIELDS.has(k));
  if (unknown) throw new Error(`catalog ${row.label}: ${unknown} is not a row field`);
  if (!Object.hasOwn(row, "approver")) return;
  if (!APPROVER_RULES.includes(row.approver)) throw new Error(`catalog ${row.label} approver must be self|approvers`);
  // A push row may say self before it names its repository (the shipped
  // interactive catalog, which the installer pins); until it does, the
  // approver and the broker keep its push an approver's (pushesOnlyToNamedRepo).
  if (row.approver === "self" && publishRow(row) && !pushesOnly(normalizeEgress(row.egress))) {
    throw new Error(`catalog ${row.label} holds work that leaves the host for approval, and not all of it is a push, so its approver cannot be self`);
  }
}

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

/** The only branches a github item's `refs` pattern may name: under `agent/`,
 *  so no pattern reaches `main` or a person's branch. */
export const PUSH_REFS_PREFIX = "agent/";
const BRANCH_PART = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$/;
const BRANCH_MAX = 200;

function branchPartsOk(name) {
  return name.split("/").every((p) => BRANCH_PART.test(p) && !p.includes("..") && !p.endsWith(".lock"));
}

/** `agent/*`, or a deeper prefix such as `agent/fixes/*`; anything else is not a pattern. */
export function isPushRefsPattern(value) {
  const s = typeof value === "string" ? value : "";
  return s.startsWith(PUSH_REFS_PREFIX) && s.endsWith("/*") && branchPartsOk(s.slice(0, -2));
}

/** Whether `ref`, a plain branch name, is one more path under `pattern`'s prefix. */
export function pushRefsAllow(pattern, ref) {
  if (!isPushRefsPattern(pattern) || typeof ref !== "string" || ref.length > BRANCH_MAX) return false;
  const prefix = pattern.slice(0, -1);
  return ref.startsWith(prefix) && ref.length > prefix.length && branchPartsOk(ref);
}

function githubDestFields(item) {
  const dest = {};
  for (const key of ["repo", "remote", "ref"]) {
    const v = String(item?.[key] || "").trim();
    if (v) dest[key] = v;
  }
  if (item?.refs != null && item.refs !== "") {
    if (!isPushRefsPattern(item.refs)) {
      throw new Error(`catalog github refs must be ${PUSH_REFS_PREFIX}* or a deeper prefix ending /*`);
    }
    dest.refs = item.refs;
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
  // `refs` is a pattern, not a dest: a row may carry it before its repo is pinned.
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

const REGISTRY_FIELDS = new Set([
  "audience",
  "scopes",
  "slot",
  "ecosystem",
  "index",
  "file_hosts",
  "installer",
  "allow",
  "amber",
  "allow_pth",
  "limits",
  "lock_hashes",
  "allow_scripts",
  "prebuilt",
]);
// The Node release an npm row pins comes from here, and the row must name it.
const NODE_HOST = "nodejs.org";
const NODE_PLATFORMS = ["linux-x64", "linux-arm64"];
const NPM_NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const isNpmName = (n) => typeof n === "string" && n.length <= 214 && NPM_NAME.test(n);
const REGISTRY_LIMITS = Object.freeze({ max_bytes: 64 * 1024 * 1024, timeout_ms: 60_000 });
const REGISTRY_HOST = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::\d{1,5})?$/;

function registryHost(value, slot) {
  const host = String(value || "").trim().toLowerCase();
  if (!REGISTRY_HOST.test(host) || /^[0-9.]+(:\d+)?$/.test(host)) {
    throw new Error(`catalog registry hosts are DNS names, not addresses (${slot})`);
  }
  return host;
}

function registryIndex(value, slot) {
  let url;
  try {
    url = new URL(String(value || "").trim());
  } catch {
    throw new Error(`catalog registry index must be an https URL (${slot})`);
  }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error(`catalog registry index must be an https URL, without credentials, query or fragment (${slot})`);
  }
  registryHost(url.host, slot);
  return url.href.endsWith("/") ? url.href : `${url.href}/`;
}

/** The hop's installer is pinned here and nowhere else: never taken from registry metadata. */
function registryInstaller(value, slot) {
  const fields = Object.keys(value && typeof value === "object" ? value : {});
  const version = String(value?.version || "").trim();
  const sha256 = String(value?.sha256 || "").trim().toLowerCase();
  if (
    value?.name !== "pip" ||
    !parseVersion(version) ||
    !/^[0-9a-f]{64}$/.test(sha256) ||
    fields.some((k) => !["name", "version", "sha256"].includes(k))
  ) {
    throw new Error(`catalog registry installer must pin pip by exact version and sha256 (${slot})`);
  }
  return { name: "pip", version, sha256 };
}

/** An npm row's installer: a Node release (its npm with it) by exact version, and the sha256 of its tarball per sandbox platform. */
function nodeInstaller(value, slot) {
  const fields = Object.keys(value && typeof value === "object" ? value : {});
  const version = String(value?.version || "").trim();
  const sha = value?.sha256 && typeof value.sha256 === "object" && !Array.isArray(value.sha256) ? value.sha256 : null;
  const platforms = Object.keys(sha ?? {});
  if (
    value?.name !== "node" ||
    !/^\d+\.\d+\.\d+$/.test(version) ||
    !platforms.length ||
    platforms.some((p) => !NODE_PLATFORMS.includes(p) || !/^[0-9a-f]{64}$/.test(String(sha[p]).trim().toLowerCase())) ||
    fields.some((k) => !["name", "version", "sha256"].includes(k))
  ) {
    throw new Error(`catalog registry installer must pin node by exact version and the sha256 of its ${NODE_PLATFORMS.join(" or ")} tarball (${slot})`);
  }
  return { name: "node", version, sha256: Object.fromEntries(platforms.sort().map((p) => [p, String(sha[p]).trim().toLowerCase()])) };
}

function registryNames(value, slot, field, { valid = isValidName, normalize = normalizeName } = {}) {
  if (value == null) return [];
  if (!Array.isArray(value)) throw new Error(`catalog registry ${field} must be a list (${slot})`);
  for (const n of value) {
    if (!valid(n)) throw new Error(`catalog registry ${field} names something that is not a package (${slot})`);
  }
  return [...new Set(value.map(normalize))];
}

function registryAllow(value, slot) {
  if (value == null) return [];
  if (!Array.isArray(value)) throw new Error(`catalog registry allow must be a list (${slot})`);
  const seen = new Set();
  return value.map((entry) => {
    const named = typeof entry === "string";
    const name = named ? entry.trim() : String(entry?.name || "").trim();
    const versions = named ? "" : String(entry?.versions ?? "").trim();
    if (!isValidName(name)) throw new Error(`catalog registry allow names something that is not a package (${slot})`);
    if (!named && Object.keys(entry || {}).some((k) => !["name", "key", "versions"].includes(k))) {
      throw new Error(`catalog registry allow entries have a name and versions only (${slot})`);
    }
    try {
      parseSpecifiers(versions);
    } catch (e) {
      throw new Error(`catalog registry allow ${name}: ${e.message} (${slot})`);
    }
    const key = normalizeName(name);
    if (seen.has(key)) throw new Error(`catalog registry allow names ${name} twice (${slot})`);
    seen.add(key);
    return { name, key, versions };
  });
}

function registryLimit(value, fallback, what, slot) {
  if (value == null) return fallback;
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`catalog registry ${what} must be a positive integer (${slot})`);
  return value;
}

function registryLimits(value, slot, { valid = isValidName, normalize = normalizeName } = {}) {
  if (value == null) return { ...REGISTRY_LIMITS, packages: {} };
  const only = (obj, keys, what) => {
    if (!obj || typeof obj !== "object" || Array.isArray(obj) || Object.keys(obj).some((k) => !keys.includes(k))) {
      throw new Error(`catalog registry ${what} has ${keys.join(", ")} only (${slot})`);
    }
  };
  only(value, ["max_bytes", "timeout_ms", "packages"], "limits");
  const max_bytes = registryLimit(value.max_bytes, REGISTRY_LIMITS.max_bytes, "limits.max_bytes", slot);
  const timeout_ms = registryLimit(value.timeout_ms, REGISTRY_LIMITS.timeout_ms, "limits.timeout_ms", slot);
  const packages = {};
  for (const [name, limit] of Object.entries(value.packages ?? {})) {
    if (!valid(name)) throw new Error(`catalog registry limits name something that is not a package (${slot})`);
    only(limit, ["max_bytes", "timeout_ms"], `limits.packages.${name}`);
    packages[normalize(name)] = {
      max_bytes: registryLimit(limit.max_bytes, max_bytes, `limits.packages.${name}.max_bytes`, slot),
      timeout_ms: registryLimit(limit.timeout_ms, timeout_ms, `limits.packages.${name}.timeout_ms`, slot),
    };
  }
  return { max_bytes, timeout_ms, packages };
}

function normalizeRegistry(item, scopes) {
  const slot = String(item?.slot || "").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(slot)) throw new Error("catalog registry slot required");
  const unknown = Object.keys(item).find((k) => !REGISTRY_FIELDS.has(k));
  if (unknown) throw new Error(`catalog registry ${unknown} is not a registry field (${slot})`);
  if (item.ecosystem !== "pypi" && item.ecosystem !== "npm") throw new Error(`catalog registry ecosystem must be pypi or npm (${slot})`);
  const index = registryIndex(item.index, slot);
  if (item.file_hosts != null && !Array.isArray(item.file_hosts)) throw new Error(`catalog registry file_hosts must be a list (${slot})`);
  const amber = item.amber ?? "approver";
  if (amber !== "approver" && amber !== "refuse") throw new Error(`catalog registry amber is approver or refuse (${slot})`);
  if (item.ecosystem === "npm") return normalizeNpmRegistry(item, scopes, { slot, index, amber });
  for (const k of ["lock_hashes", "allow_scripts", "prebuilt"]) {
    if (item[k] != null) throw new Error(`catalog registry ${k} is for an npm row (${slot})`);
  }
  return {
    audience: "registry",
    scopes,
    slot,
    ecosystem: "pypi",
    index,
    file_hosts: [...new Set([new URL(index).host, ...(item.file_hosts ?? []).map((h) => registryHost(h, slot))])],
    installer: registryInstaller(item.installer, slot),
    allow: registryAllow(item.allow, slot),
    amber,
    allow_pth: registryNames(item.allow_pth, slot, "allow_pth"),
    limits: registryLimits(item.limits, slot),
  };
}

/**
 * An npm row installs a work's package-lock.json, or packages by name.
 * `allow`: the names that install without asking, by name or as a
 * dependency of one (npm names, no versions: npm picks them, and each is
 * checked against the sha512 the index publishes). `lock_hashes`: strict
 * (every package pinned by the lockfile's sha512) or registry (with none, the
 * sha512 the index publishes). `allow_scripts`: the packages whose install
 * scripts run without asking.
 */
function npmAllowNames(value, slot) {
  if (!Array.isArray(value)) return value;
  return value.map((e) => {
    if (typeof e === "string") return e;
    // A normalized row again.
    if (e && Object.keys(e).every((k) => ["name", "key", "versions"].includes(k)) && !e.versions && (e.key ?? e.name) === e.name) return e.name;
    throw new Error(`catalog registry allow of an npm row names packages, with no versions (${slot})`);
  });
}

// Node's module ABI by major release (node-abi's abi_registry.json): what a
// prebuilt binary for the node runtime is built against.
const NODE_ABI = { 18: 108, 20: 115, 22: 127, 24: 137, 25: 141, 26: 147 };
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * `prebuilt`: binaries that a package's install script fetches with
 * prebuild-install, each pinned by its release URL and sha256, for the
 * platform and the pinned Node's ABI (or a Node-API version) its file name
 * says. The hop fetches one only for a package of that version whose install
 * script runs, and puts it where prebuild-install looks before it downloads.
 */
function npmPrebuilt(value, slot, { file_hosts, node }) {
  if (value == null) return [];
  if (!Array.isArray(value)) throw new Error(`catalog registry prebuilt must be a list (${slot})`);
  const abi = NODE_ABI[Number(node.version.split(".")[0])];
  const seen = new Set();
  return value.map((e) => {
    const fields = Object.keys(e && typeof e === "object" && !Array.isArray(e) ? e : {});
    if (!fields.length || fields.some((k) => !["name", "version", "platform", "url", "sha256"].includes(k))) {
      throw new Error(`catalog registry prebuilt entries have name, version, platform, url and sha256 only (${slot})`);
    }
    const { name, version, platform } = e;
    const sha256 = String(e.sha256 ?? "").trim().toLowerCase();
    if (!isNpmName(name)) throw new Error(`catalog registry prebuilt names something that is not a package (${slot})`);
    if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(String(version))) throw new Error(`catalog registry prebuilt ${name} needs an exact version (${slot})`);
    if (!NODE_PLATFORMS.includes(platform)) throw new Error(`catalog registry prebuilt ${name} platform is ${NODE_PLATFORMS.join(" or ")} (${slot})`);
    if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error(`catalog registry prebuilt ${name} needs the sha256 of its file (${slot})`);
    let url;
    try {
      url = new URL(String(e.url ?? ""));
    } catch {
      throw new Error(`catalog registry prebuilt ${name} url must be an https URL (${slot})`);
    }
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
      throw new Error(`catalog registry prebuilt ${name} url must be an https URL, without credentials, query or fragment (${slot})`);
    }
    if (!file_hosts.includes(url.host)) throw new Error(`catalog registry prebuilt ${name} comes from ${url.host}, which file_hosts does not name (${slot})`);
    const file = decodeURIComponent(url.pathname.split("/").pop() ?? "");
    const arch = platform.slice("linux-".length);
    const m = new RegExp(`^${escapeRe(name.replace(/^@[^/]+\//, ""))}-v${escapeRe(version)}-(node|napi)-v(\\d+)-linux-${arch}\\.tar\\.gz$`).exec(file);
    if (!m) throw new Error(`catalog registry prebuilt ${name}: ${file} is not the file prebuild-install looks for, ${name.replace(/^@[^/]+\//, "")}-v${version}-node-v<abi>-linux-${arch}.tar.gz (${slot})`);
    if (m[1] === "node" && Number(m[2]) !== abi) {
      throw new Error(`catalog registry prebuilt ${name}: ${file} is for Node ABI ${m[2]}, and node ${node.version} is ${abi ?? "an ABI this catalog does not know"} (${slot})`);
    }
    const key = `${name}@${version} ${platform}`;
    if (seen.has(key)) throw new Error(`catalog registry prebuilt names ${key} twice (${slot})`);
    seen.add(key);
    return { name, version, platform, url: url.href, sha256 };
  });
}

function normalizeNpmRegistry(item, scopes, { slot, index, amber }) {
  if (item.allow_pth != null && !(Array.isArray(item.allow_pth) && item.allow_pth.length === 0)) {
    throw new Error(`catalog registry allow_pth is not taken by an npm row (${slot})`);
  }
  const lock_hashes = item.lock_hashes ?? "strict";
  if (lock_hashes !== "strict" && lock_hashes !== "registry") throw new Error(`catalog registry lock_hashes is strict or registry (${slot})`);
  const file_hosts = [...new Set([new URL(index).host, ...(item.file_hosts ?? []).map((h) => registryHost(h, slot))])];
  if (!file_hosts.includes(NODE_HOST)) throw new Error(`catalog registry file_hosts must name ${NODE_HOST}, where the pinned node comes from (${slot})`);
  const names = { valid: isNpmName, normalize: (n) => n };
  const installer = nodeInstaller(item.installer, slot);
  return {
    audience: "registry",
    scopes,
    slot,
    ecosystem: "npm",
    index,
    file_hosts,
    installer,
    allow: registryNames(npmAllowNames(item.allow, slot), slot, "allow", names).map((name) => ({ name, key: name, versions: "" })),
    amber,
    allow_pth: [],
    lock_hashes,
    allow_scripts: registryNames(item.allow_scripts, slot, "allow_scripts", names),
    prebuilt: npmPrebuilt(item.prebuilt, slot, { file_hosts, node: installer }),
    limits: registryLimits(item.limits, slot, names),
  };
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
      if (audience === "registry") throw new Error("catalog registry egress needs slot, index, and installer");
      if (audience === WEB_AUDIENCE) throw new Error("catalog web egress needs sites and pages");
      if (audience === SEARCH_AUDIENCE) throw new Error("catalog search egress needs provider, format, and queries");
      out.push({ audience, scopes: [] });
      continue;
    }
    const audience = String(item?.audience || "").trim();
    if (!audience) throw new Error("catalog egress audience required");
    const scopes = Array.isArray(item.scopes)
      ? item.scopes.map((s) => String(s))
      : [];
    if (scopes.includes("repo.pull_request") && audience !== "github") {
      throw new Error(`catalog repo.pull_request is a github scope, not ${audience}`);
    }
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
    if (audience === "registry") {
      out.push(normalizeRegistry(item, scopes));
      continue;
    }
    if (audience === WEB_AUDIENCE) {
      out.push({ audience, scopes, ...normalizeWebEgress(item) });
      continue;
    }
    if (audience === SEARCH_AUDIENCE) {
      out.push({ audience, scopes, ...normalizeSearchEgress(item) });
      continue;
    }
    // Services: servers the turn leaves running in its sandbox, which only
    // the session's owner reaches. Nothing leaves the sandbox through them.
    if (audience === "services") {
      const unknown = Object.keys(item).find((k) => k !== "audience" && k !== "scopes");
      if (unknown) throw new Error(`catalog services egress takes no ${unknown}`);
      out.push({ audience, scopes });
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

/**
 * What an sql or mail slot stands for: the database, statement and parameters,
 * or the sender and recipient. An applier computes it from what it is about to
 * run or send, the broker from the lease; a slot is only a name, and the two
 * read their own catalogs.
 */
export function egressDestDigest(item) {
  let dest = null;
  if (item?.audience === "sql") {
    const params = item.params.map((p) => [p.name, p.source, p.type]);
    dest = ["sql", item.dest_root, item.db, item.statement, params];
  } else if (item?.audience === "mail") {
    dest = ["mail", item.from, item.to];
  }
  if (!dest) throw new Error(`no destination digest for egress ${item?.audience || "?"}`);
  return `sha256:${createHash("sha256").update(JSON.stringify(dest)).digest("hex")}`;
}

/** Whether the lease's item for this slot has exactly this destination. */
export function destOnLease(egress, audience, slot, digest) {
  try {
    return normalizeEgress(egress).some(
      (item) => item.audience === audience && item.slot === slot && egressDestDigest(item) === digest,
    );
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

// <server>__<tool> as the gateway offers it (gateway/outside_mcp.js), or
// <server>__* for every tool of that server. A server name has no "_".
const ROW_TOOL = /^([a-z][a-z0-9-]{0,31})__(\*|[A-Za-z0-9_-]+)$/;
const OFFERED_MAX = 64;

/** A row's `tools`: the outside MCP tools a turn on that row may call, sorted
 *  and unique; null when the row has none. Throws on any other shape. */
export function normalizeRowTools(raw) {
  if (raw === undefined) return null;
  if (!Array.isArray(raw)) throw new Error("tools must be an array of <server>__<tool> or <server>__* names");
  for (const name of raw) {
    const ok = typeof name === "string" && ROW_TOOL.test(name) && (name.endsWith("__*") || name.length <= OFFERED_MAX);
    if (!ok) throw new Error(`tools entry ${JSON.stringify(name)} is not <server>__<tool> or <server>__*`);
  }
  return [...new Set(raw)].sort();
}

/** Whether `catalog` scopes outside tools by row: once any row names
 *  `tools`, a turn may call only the outside tools its own row names, and a
 *  row without `tools` names none. A catalog where no row does leaves
 *  outside tools to the turn's stamp alone, as before rows had them. */
export function catalogScopesTools(catalog) {
  return catalog?.denyTools === true || (Array.isArray(catalog?.rows) && catalog.rows.some((row) => Object.hasOwn(row ?? {}, "tools")));
}

/** Whether `row` names the offered outside tool `offered`. */
export function rowGrantsTool(row, offered) {
  let names;
  try {
    names = normalizeRowTools(row?.tools) ?? [];
  } catch {
    return false;
  }
  const m = typeof offered === "string" ? ROW_TOOL.exec(offered) : null;
  if (!m || m[2] === "*" || offered.length > OFFERED_MAX) return false;
  return names.includes(offered) || names.includes(`${m[1]}__*`);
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

let authorityBoundaryWarned = false;

/** `authority_boundary` is accepted and ignored: every row a turn needs gets a
 *  lease of its own, so `false` no longer folds a row into its turn's lease.
 *  Said once per process, however many catalogs carry it. */
function warnAuthorityBoundary(row) {
  if (authorityBoundaryWarned) return;
  authorityBoundaryWarned = true;
  console.error(
    `[catalog] DEPRECATED: authority_boundary (first on row ${row.label}) is ignored and will be refused in a later release. ` +
      "Every row a turn needs now gets a lease of its own; a row with authority_boundary: false is no longer folded into its turn's lease. " +
      "Remove the field from the catalog.",
  );
}

export function assertCatalog(catalog) {
  if (!catalog || !Array.isArray(catalog.rows) || catalog.rows.length === 0) {
    throw new Error("catalog.rows required");
  }
  const version = catalogSchemaVersion(catalog);
  if (!CATALOG_SCHEMA_VERSIONS.includes(version)) {
    throw new Error(`catalog schema_version must be ${CATALOG_SCHEMA_VERSIONS.slice(0, -1).join(", ")} or ${CATALOG_SCHEMA_VERSIONS.at(-1)}, not ${JSON.stringify(version)}`);
  }
  if (Object.hasOwn(catalog, "tainted_exits")) {
    const exits = catalog.tainted_exits;
    if (version < STAGING_CATALOG_VERSION) throw new Error(`catalog tainted_exits needs schema_version ${STAGING_CATALOG_VERSION}`);
    if (!exits || typeof exits !== "object" || Array.isArray(exits)) throw new Error("catalog tainted_exits must be an object");
    for (const [exit, rule] of Object.entries(exits)) {
      if (!Object.hasOwn(TAINTED_EXIT_DEFAULTS, exit)) throw new Error(`catalog tainted_exits: ${exit} is not an exit (${Object.keys(TAINTED_EXIT_DEFAULTS).join("|")})`);
      if (!TAINTED_EXIT_RULES.includes(rule)) throw new Error(`catalog tainted_exits ${exit} must be ${TAINTED_EXIT_RULES.join("|")}`);
    }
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
    if (Object.hasOwn(row, "authority_boundary")) {
      warnAuthorityBoundary(row);
      delete row.authority_boundary;
    }
    if (!APPROVALS.has(row.approval)) {
      throw new Error(`catalog ${row.label} approval must be allow|require_approval`);
    }
    if (!PROJECT_MODES.includes(row.project)) {
      throw new Error(`catalog ${row.label} project must be local|publish`);
    }
    if (row.project === "publish" && row.envelope === "ReadOnly") {
      throw new Error(`catalog ${row.label} is ReadOnly, so its project cannot be publish`);
    }
    row.egress = normalizeEgress(row.egress);
    assertRowApprover(row, version);
    assertRowLimits(row, version);
    for (const item of row.egress) {
      if (item.audience === "file" && item.dest_root) fileRoots.push(item.dest_root);
      if (item.audience === "sql" && item.dest_root) sqlRoots.push(item.dest_root);
    }
    try {
      row.axis = normalizeAxis(row.axis);
      if (Object.hasOwn(row, "tools")) {
        if (version === 1) throw new Error("tools needs schema_version 2");
        row.tools = normalizeRowTools(row.tools);
      }
      if (Object.hasOwn(row, "destinations")) {
        if (version === 1) throw new Error("destinations needs schema_version 2");
        row.destinations = normalizeDestinations(row.destinations);
        const off = Object.keys(row.destinations.args).find((t) => !rowGrantsTool(row, t));
        if (off) throw new Error(`destinations names ${off}, which the row's tools do not grant`);
      }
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
  if (Object.hasOwn(catalog, "session")) {
    if (version === 1) throw new Error("catalog session needs schema_version 2");
    try {
      catalog.session = normalizeSession(catalog.session, [...seen]);
    } catch (e) {
      throw new Error(`catalog ${e.message}`);
    }
  }
  return catalog;
}

const ROUTING_ENVELOPES = ["ReadOnly", "ExecuteLocal", "WriteCapable"];

function compareRanks(a, b) {
  if (a < 0 || b < 0) return null;
  return Math.sign(a - b);
}

// -1, 0 or 1 when one set of items holds the other (or they are equal); null
// when neither does. Items are equal when their normalized forms are.
function compareSets(a, b) {
  const x = new Set(a.map((i) => JSON.stringify(i)));
  const y = new Set(b.map((i) => JSON.stringify(i)));
  const xInY = [...x].every((i) => y.has(i));
  const yInX = [...y].every((i) => x.has(i));
  if (xInY && yInX) return 0;
  if (xInY) return -1;
  if (yInX) return 1;
  return null;
}

/**
 * The order an unnamed call is routed by, between two rows' grants: envelope
 * (ReadOnly < ExecuteLocal < WriteCapable), then project (local < publish),
 * then egress, then AXIS capabilities (a set held in the other is smaller).
 * The first dimension that differs decides. -1 when `a` is less privileged,
 * 1 when `b` is, 0 when they grant the same, null when the first dimension
 * that differs is two sets neither of which holds the other, or an envelope
 * the order does not know.
 */
export function compareGrants(a, b) {
  const dims = [
    () => compareRanks(ROUTING_ENVELOPES.indexOf(a?.envelope), ROUTING_ENVELOPES.indexOf(b?.envelope)),
    () => compareRanks(PROJECT_MODES.indexOf(a?.project), PROJECT_MODES.indexOf(b?.project)),
    () => compareSets(normalizeEgress(a?.egress), normalizeEgress(b?.egress)),
    () => compareSets(normalizeAxis(a?.axis), normalizeAxis(b?.axis)),
  ];
  for (const dim of dims) {
    const c = dim();
    if (c !== 0) return c;
  }
  return 0;
}

/** The pairs of a loaded catalog's rows that compareGrants cannot order, as
 *  [label, label] in catalog order. An unnamed call between two such leases
 *  of one turn names a row instead of being routed. */
export function incomparableRows(catalog) {
  const rows = Array.isArray(catalog?.rows) ? catalog.rows : [];
  const out = [];
  for (let i = 0; i < rows.length; i++) {
    for (let j = i + 1; j < rows.length; j++) {
      if (compareGrants(rows[i], rows[j]) === null) out.push([rows[i].label, rows[j].label]);
    }
  }
  return out;
}

/** What Jev may see. No envelope, no project, no approval. */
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

/** Ordinal → row. The model-facing PIP argument is this integer or the row's exact label. */
export function catalogByRoleId(catalog) {
  assertCatalog(catalog);
  return new Map(catalog.rows.map((row) => [row.role_id, row]));
}

/** Gateway-authored commentary for the run tool. Not a grant. */
export function catalogRoleHelp(catalog) {
  if (!catalog?.rows?.length) return "";
  return catalog.rows.map((row) => `${row.role_id}=${row.label}`).join(", ");
}
