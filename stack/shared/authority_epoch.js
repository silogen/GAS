// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a lease was granted under, and whether it still holds. The ledger's
// writer (the broker process, or the gateway when it opens AUDIT_DB itself)
// stamps every lease it mints, and revokes the leases that no longer fit.
//
// The stamp (stampText) names what the grant depends on:
//   kind      turn | child | subagent
//   label     the catalog row the grant came from; null for none (a turn no
//             row matched, which is ReadOnly, or a subagent capped only by
//             the lease it is minted under)
//   row       that row's digest as it was in force at the mint (rowDigest),
//             so a revoke can name the version it was granted under
//   approved  whether it was minted on an approval
//   tools     on a turn's lease, the outside MCP tools the gateway offered,
//             each as name@digest of its description and schema
//
// A lease holds while it fits what is in force now (leaseFits): its row is
// still there, its envelope, egress and AXIS capabilities are within what
// that row grants, and it was approved if the row now needs approval. An
// edit to another row, or one that widens this one, leaves it alone. What
// is in force is the catalog the writer loaded and verified at start,
// narrowed by the file as it is now (authorityCatalog): a narrowing takes
// effect at once, a widening once a writer loads it.
//
// Envelope policies, AXIS capability definitions and lease limits are read
// on every call (envelope_policy.js, lease_cgroups.js), and the admission
// rules judge every call, so none of them is part of a stamp. A row's own
// `limits` are read on every call too, from the catalog in force, so a
// lease's fit does not depend on them; they are in the row's digest.
//
// Three numbers are easy to mix up. `lease_epoch` (leases) is the version of
// a lease's authority since its work started, and fences its receipts. A
// lease that no longer fits is revoked at its epoch, and what replaces it (the
// turn admitted again, a carried or re-admitted child) is a new lease id that
// `succeeds` it at the next epoch: L100 epoch 1, an edit, L200 epoch 2. The stamp lives
// in the `authority_epoch` column, a name the authority log format keeps.
// An approval's `authority_id` (authorityId) is the row and tools it was
// asked under.

import { createHash } from "node:crypto";

import {
  catalogScopesTools,
  loadCatalogFile,
  narrowerApprover,
  normalizeAxis,
  normalizeEgress,
  normalizeRowTools,
  rowApprover,
  rowGrantsTool,
  rowLimits,
} from "./catalog.js";
import { ENVELOPE_RANK, envelopeWithin } from "./catalog_admit.js";
import { normalizeDestinations } from "./destinations.js";
import { egressForTaint } from "./ingress.js";
import { digestFile } from "./policy_digest.js";
import { overlapSession, rowsInForce } from "./session_ceiling.js";

const MAX_TOOLS = 512;
const TOOL_ID = /^[A-Za-z0-9_.:-]{1,220}@[0-9a-f]{16}$/;
// Version 3 is the sibling lease model: a turn's other rows are minted
// beside its lease, not under it. A version 2 stamp is read so that its
// lease is revoked (leaseFits, lease_model_changed), not passed over as
// unstamped.
const STAMP_VERSION = 3;
const PRE_SIBLING_VERSION = 2;
const STAMP_VERSIONS = new Set([PRE_SIBLING_VERSION, STAMP_VERSION]);
const DIGEST = /^sha256:[0-9a-f]{64}$/;

export const STAMP_KIND = Object.freeze({ turn: "turn", child: "child", subagent: "subagent" });
const KINDS = new Set(Object.values(STAMP_KIND));

function sha256(text) {
  return `sha256:${createHash("sha256").update(text).digest("hex")}`;
}

function short(text) {
  return createHash("sha256").update(text).digest("hex").slice(0, 16);
}

// A file that cannot be read is its own value, so a change to it still counts.
function fileDigest(path) {
  try {
    return digestFile(path);
  } catch (e) {
    return `unreadable:${e?.code || "error"}`;
  }
}

/**
 * The tool part as the gateway claims it: sorted, unique, well formed. A set
 * too large to list is one id over all of it, so any change to it still shows
 * as a tool added.
 */
export function normalizeTools(tools) {
  if (!Array.isArray(tools)) return [];
  const out = [...new Set(tools.filter((t) => typeof t === "string" && TOOL_ID.test(t)))].sort();
  return out.length > MAX_TOOLS ? [`_overflow@${short(JSON.stringify(out))}`] : out;
}

/** One offered tool as the stamp names it: name@digest of what the model is told about it. */
export function toolId(name, { description = null, inputSchema = null } = {}) {
  const n = String(name ?? "");
  const shown = /^[A-Za-z0-9_.:-]{1,200}$/.test(n) ? n : `_name.${short(n)}`;
  return `${shown}@${short(JSON.stringify({ name: n, description, inputSchema }))}`;
}

/** The stamp as the lease row keeps it (JSON text). Tools only on a turn's lease. */
export function stampText({ kind, label = null, row = null, approved = false, tools = [] } = {}) {
  if (!KINDS.has(kind)) throw new Error(`authority stamp: unknown kind ${kind}`);
  const named = typeof label === "string" && label ? label : null;
  return JSON.stringify({
    v: STAMP_VERSION,
    kind,
    label: named,
    row: named && typeof row === "string" && DIGEST.test(row) ? row : null,
    approved: approved === true,
    tools: kind === STAMP_KIND.turn ? normalizeTools(tools) : [],
  });
}

/** A lease row's stamp, or null when it has none (a work-root, or minted before stamps). */
export function parseStamp(text) {
  if (typeof text !== "string" || !text) return null;
  try {
    const s = JSON.parse(text);
    if (!STAMP_VERSIONS.has(s?.v) || !KINDS.has(s.kind)) return null;
    const label = typeof s.label === "string" && s.label ? s.label : null;
    return {
      v: s.v,
      kind: s.kind,
      label,
      row: label && typeof s.row === "string" && DIGEST.test(s.row) ? s.row : null,
      approved: s.approved === true,
      tools: s.kind === STAMP_KIND.turn ? normalizeTools(s.tools) : [],
    };
  } catch {
    return null;
  }
}

/** The tools offered now that a turn's stamp does not name. A withdrawn tool is fine. */
export function toolsAdded(stamp, tools) {
  if (stamp?.kind !== STAMP_KIND.turn) return [];
  const had = new Set(stamp.tools);
  return normalizeTools(tools).filter((t) => !had.has(t)).slice(0, 16);
}

// A row's destinations as they bind: unreadable is its own value, never "none".
function safeDestinations(raw) {
  try {
    return normalizeDestinations(raw);
  } catch {
    return "unreadable";
  }
}

function rowsByLabel(catalog) {
  return new Map((Array.isArray(catalog?.rows) ? catalog.rows : []).map((row) => [row.label, row]));
}

function safeList(normalize, raw) {
  try {
    return normalize(raw ?? []);
  } catch {
    return [];
  }
}

/** What a row grants, the fields a lease's fit depends on, and its limits.
 *  A row without an approver rule or limits digests as it did before rows
 *  had them. */
function rowGrant(row) {
  const approver = rowApprover(row);
  const limits = rowLimits(row);
  return {
    envelope: Object.hasOwn(ENVELOPE_RANK, row?.envelope ?? "") ? row.envelope : "ReadOnly",
    egress: safeList(normalizeEgress, row?.egress),
    axis: safeList(normalizeAxis, row?.axis),
    approval: row?.approval === "require_approval" ? "require_approval" : "allow",
    ...(row?.project === "publish" ? { project: "publish" } : {}),
    ...(approver ? { approver } : {}),
    ...(limits ? { limits } : {}),
    ...(Object.hasOwn(row ?? {}, "tools") ? { tools: safeList(normalizeRowTools, row.tools) } : {}),
    ...(Object.hasOwn(row ?? {}, "destinations") ? { destinations: safeDestinations(row.destinations) } : {}),
  };
}

// The outside tools a row grants in `catalog`: its list where the catalog
// scopes tools by row, null (every tool) where it does not.
function toolsOf(catalog, grant) {
  return catalogScopesTools(catalog) ? (grant.tools ?? []) : null;
}

// Tools both grant: a name one grants that the other grants too, by name or
// by its server's "*". null when neither scopes.
function commonTools(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  const covers = (list, name) => list.includes(name) || list.includes(`${name.slice(0, name.indexOf("__"))}__*`);
  return [...new Set([...a.filter((n) => covers(b, n)), ...b.filter((n) => covers(a, n))])].sort();
}

/**
 * Destinations both bind: every argument either checks, and only the own
 * records and pinned values both accept. A side without them binds nothing
 * (undefined); an unreadable side stays unreadable, which holds every call.
 */
export function narrowerDestinations(a, b) {
  if (a === undefined || a === null) return b ?? undefined;
  if (b === undefined || b === null) return a;
  if (a === "unreadable" || b === "unreadable") return { args: "unreadable" };
  const args = { ...a.args };
  for (const [tool, names] of Object.entries(b.args)) args[tool] = [...new Set([...(args[tool] ?? []), ...names])].sort();
  const own_records = {};
  for (const [tool, fields] of Object.entries(a.own_records)) {
    const both = fields.filter((f) => (b.own_records[tool] ?? []).includes(f));
    if (both.length) own_records[tool] = both;
  }
  const pinned = a.pinned.filter((v) => b.pinned.includes(v));
  return { args, own_records, pinned };
}

/** Each limit either sets, at the lower value where both do; null when neither sets any. */
export function lowerLimits(a, b) {
  if (!a) return b ?? null;
  if (!b) return a;
  const out = { ...a };
  for (const [key, v] of Object.entries(b)) out[key] = Object.hasOwn(out, key) ? Math.min(out[key], v) : v;
  return out;
}

/**
 * The rows `catalog` has for `lease_id` and each lease above it, as their
 * stamps name them, nearest first. A lease without a label (a subagent's,
 * or a turn no row matched) adds none; neither does a label `catalog` no
 * longer has, which leaseFits refuses on its own.
 */
export function leaseRows(store, catalog, lease_id) {
  const rows = rowsByLabel(catalog);
  const out = [];
  let lease = lease_id ? (store?.get?.(lease_id) ?? null) : null;
  for (let hops = 0; lease && hops < 64; hops += 1) {
    const label = parseStamp(lease.authority_epoch)?.label;
    if (label && rows.has(label)) out.push(rows.get(label));
    lease = lease.parent_lease_id ? (store.get(lease.parent_lease_id) ?? null) : null;
  }
  return out;
}

/**
 * Whether a lease holding `rows` (leaseRows: its own and those above it) may
 * call the outside tool `offered`. Where `catalog` scopes tools by row
 * (catalogScopesTools), it needs at least one row, and every one names the
 * tool, so a lease calls no tool a lease above it may not. Where it does
 * not, the rows decide nothing.
 */
export function rowsGrantTool(catalog, rows, offered) {
  if (!catalogScopesTools(catalog)) return true;
  return Array.isArray(rows) && rows.length > 0 && rows.every((row) => rowGrantsTool(row, offered));
}

/** A digest of what the row `label` grants in `catalog`, or null when there is no such row. */
export function rowDigest(catalog, label) {
  const row = label ? rowsByLabel(catalog).get(label) : null;
  return row ? sha256(JSON.stringify(rowGrant(row))) : null;
}

/** Bind the primary, each named row's full effective grant, and offered tools.
 *  An absent row cannot be approved. Unrelated catalog edits do not count. */
export function authorityId(catalog, { label = null, labels = [], tools = [] } = {}) {
  const names = [...new Set([label, ...labels].filter(Boolean))].sort();
  const byLabel = rowsByLabel(catalog);
  if (names.some((name) => !byLabel.has(name))) return null;
  const grants = names.map((name) => [name, byLabel.get(name).role_id, rowGrant(byLabel.get(name))]);
  return sha256(JSON.stringify({ label, grants, tools: normalizeTools(tools) }));
}

// An egress item a row grants, or the same item narrowed for a tainted
// session (ingress.js egressForTaint), which is how a tainted child holds it.
function egressWithin(items, granted) {
  const keys = new Set();
  for (const g of granted) {
    keys.add(JSON.stringify(g));
    for (const n of safeList(normalizeEgress, egressForTaint([g]))) keys.add(JSON.stringify(n));
  }
  const held = safeList(normalizeEgress, items);
  return held.length === (Array.isArray(items) ? items.length : 0) && held.every((i) => keys.has(JSON.stringify(i)));
}

/**
 * Does `lease` (a lease row) still fit what `catalog` grants, given its
 * stamp? A lease without a stamp or a row is not checked here: it is held by
 * the lease above it. A lease stamped under the lease model before siblings
 * (version 2) fits nothing. A null catalog (none loaded) checks nothing
 * else. Not ok, `changed` names the field that no longer fits, what the
 * lease holds (`granted`) and what the row grants now (`current`).
 * @returns {{ ok: boolean, reason: null|"lease_model_changed"|"row_removed"|"approval_required"|"envelope_narrowed"|"egress_narrowed"|"axis_narrowed",
 *   changed?: { field: string, granted: unknown, current: unknown } }}
 */
export function leaseFits(lease, stamp, catalog) {
  const unfit = (reason, field, granted, current) => ({ ok: false, reason, changed: { field, granted, current } });
  if (lease && stamp?.v === PRE_SIBLING_VERSION) return unfit("lease_model_changed", "stamp", stamp.v, STAMP_VERSION);
  if (!lease || !stamp?.label || !catalog) return { ok: true, reason: null };
  const row = rowsByLabel(catalog).get(stamp.label);
  if (!row) return unfit("row_removed", "row", stamp.label, null);
  const g = rowGrant(row);
  if (g.approval === "require_approval" && !stamp.approved) return unfit("approval_required", "approval", "allow", g.approval);
  const envelope = lease.envelope ?? "ReadOnly";
  if (!envelopeWithin(g.envelope, envelope)) return unfit("envelope_narrowed", "envelope", envelope, g.envelope);
  // A lease holds the row's egress and capabilities only at the row's own envelope.
  const own = envelope === g.envelope;
  const egress = own ? g.egress : [];
  if (!egressWithin(lease.egress ?? [], egress)) return unfit("egress_narrowed", "egress", lease.egress ?? [], egress);
  const axis = own ? g.axis : [];
  if (!(lease.axis ?? []).every((a) => axis.includes(a))) return unfit("axis_narrowed", "axis", lease.axis ?? [], axis);
  return { ok: true, reason: null };
}

/**
 * leaseFits, and the lease's row is still among those its work may reach
 * (shared/session_ceiling.js), which the writer's GAS_SESSION_CEILING or an
 * edit of the catalog's `session` block may have narrowed since the mint
 * (reason `ceiling_outside`).
 */
export function fitsNow(store, lease, stamp, catalog, env) {
  const fit = leaseFits(lease, stamp, catalog);
  if (!fit.ok || !stamp?.label) return fit;
  const rows = rowsInForce(store, lease.lease_id, catalog, env);
  if (!rows || rows.has(stamp.label)) return fit;
  return { ok: false, reason: "ceiling_outside", changed: { field: "ceiling", granted: stamp.label, current: [...rows].sort() } };
}

function narrower(a, b) {
  return (ENVELOPE_RANK[a] ?? 0) <= (ENVELOPE_RANK[b] ?? 0) ? a : b;
}

function common(a, b) {
  const keys = new Set(b.map((x) => JSON.stringify(x)));
  return a.filter((x) => keys.has(JSON.stringify(x)));
}

/**
 * The catalog that grants no more than either: each row both have, at the
 * narrower envelope, with the egress and capabilities both grant, needing
 * approval if either does, and the outside tools both grant (every row
 * names its tools when either catalog scopes them). A row one lacks is not
 * granted. `b` null (a file that does not read or parse) grants no row.
 */
export function overlapCatalogs(a, b) {
  const theirs = rowsByLabel(b);
  const rows = (Array.isArray(a?.rows) ? a.rows : [])
    .filter((row) => theirs.has(row.label))
    .map((row) => {
      const mine = rowGrant(row);
      const other = rowGrant(theirs.get(row.label));
      const { approver: _approver, limits: _limits, tools: _tools, destinations: _destinations, ...rest } = row;
      const approver = narrowerApprover(mine.approver, other.approver);
      const limits = lowerLimits(mine.limits, other.limits);
      const tools = commonTools(toolsOf(a, mine), toolsOf(b, other));
      const destinations = narrowerDestinations(mine.destinations, other.destinations);
      return {
        ...rest,
        ...(approver ? { approver } : {}),
        ...(limits ? { limits } : {}),
        ...(tools ? { tools } : {}),
        ...(destinations !== undefined ? { destinations } : {}),
        envelope: narrower(mine.envelope, other.envelope),
        egress: common(mine.egress, other.egress),
        axis: common(mine.axis, other.axis),
        approval: mine.approval === "require_approval" || other.approval === "require_approval" ? "require_approval" : row.approval,
        project: mine.project && other.project ? "publish" : "local",
      };
    });
  // No surviving tool rows means deny-all, never the legacy unscoped mode.
  const denyTools = !rows.length && (catalogScopesTools(a) || catalogScopesTools(b));
  const session = overlapSession(a?.session, b?.session, rows.map((r) => r.label));
  return { ...a, rows, ...(session ? { session } : {}), ...(denyTools ? { denyTools: true } : {}) };
}

/**
 * The writer's catalog authority: `loaded` is the catalog it read and
 * verified at start from `path`. `current()` is what is in force now, as
 * { catalog, digest, changed }: the loaded catalog while the file is as it
 * was, else that narrowed by the file now (read once per digest).
 */
export function authorityCatalog(loaded, { path }) {
  const loadedDigest = fileDigest(path);
  let now = { catalog: loaded, digest: loadedDigest, changed: false };
  return {
    loaded,
    path,
    loadedDigest,
    current() {
      const digest = fileDigest(path);
      if (digest === now.digest) return now;
      if (digest === loadedDigest) {
        now = { catalog: loaded, digest, changed: false };
        return now;
      }
      let disk = null;
      try {
        disk = loadCatalogFile(path);
      } catch {
        // A file that does not parse grants nothing until it does.
      }
      now = { catalog: overlapCatalogs(loaded, disk), digest, changed: true };
      return now;
    },
  };
}
