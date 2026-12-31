// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The rows a work may reach at all (the catalog's `session` block):
//
//   "session": {
//     "ceiling": ["Investigation", "Development", "Research", "Publish"],
//     "default": ["Investigation", "Development", "Research"],
//     "developer": "choose",
//     "approval_carry_s": 900
//   }
//
// `ceiling` is the most any work gets; GAS_SESSION_CEILING in the broker's own
// env can only narrow it further (a deployment's value). `default` is what a
// work gets when whoever starts it names nothing. `developer` is how much the
// person starting the work may say: `none` (every work gets the default),
// `narrow` (rows of the default only) or `choose` (any rows of the ceiling).
// The rows a work started with are recorded on its root lease (`ceiling`), so
// a resume and its subagents keep them, and a turn whose row is outside them
// is minted ReadOnly: no approval lifts it. `approval_carry_s` caps how long
// an approval carries to the next turn (GAS_APPROVAL_CARRY_S can only lower it).
//
// A catalog with no block: every row is the ceiling and the default, the
// developer may narrow, and GAS_APPROVAL_CARRY_S alone sets the carry.
// Production refuses a catalog with no block (gas_profile.js).

export const DEVELOPER_MODES = Object.freeze(["none", "narrow", "choose"]);
export const MAX_APPROVAL_CARRY_S = 3600;
const SESSION_FIELDS = new Set(["ceiling", "default", "developer", "approval_carry_s"]);
const LABEL = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

function labelList(raw, what, rows) {
  if (!Array.isArray(raw)) throw new Error(`session ${what} must be a list of row labels`);
  const out = [];
  for (const label of raw) {
    if (typeof label !== "string" || !rows.has(label)) throw new Error(`session ${what} names ${JSON.stringify(label)}, which is not a row`);
    if (out.includes(label)) throw new Error(`session ${what} names ${label} twice`);
    out.push(label);
  }
  return out.sort();
}

/** The catalog's `session` block, checked against its row labels; throws on any other shape. */
export function normalizeSession(raw, labels) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("session must be an object");
  const unknown = Object.keys(raw).find((k) => !SESSION_FIELDS.has(k));
  if (unknown) throw new Error(`session ${unknown} is not one of ${[...SESSION_FIELDS].join(", ")}`);
  const rows = new Set(labels);
  const ceiling = labelList(raw.ceiling, "ceiling", rows);
  const defaults = Object.hasOwn(raw, "default") ? labelList(raw.default, "default", rows) : ceiling;
  const outside = defaults.find((l) => !ceiling.includes(l));
  if (outside) throw new Error(`session default names ${outside}, which is outside the ceiling`);
  if (!DEVELOPER_MODES.includes(raw.developer)) throw new Error(`session developer must be ${DEVELOPER_MODES.join(", ")}`);
  const carry = raw.approval_carry_s;
  if (!Number.isInteger(carry) || carry < 0 || carry > MAX_APPROVAL_CARRY_S) {
    throw new Error(`session approval_carry_s must be an integer from 0 to ${MAX_APPROVAL_CARRY_S}`);
  }
  return { ceiling, default: defaults, developer: raw.developer, approval_carry_s: carry };
}

/** What two catalogs' session blocks both allow, over `labels` (the rows both
 *  have): the rows both ceilings and defaults name, the stricter developer
 *  mode, the shorter carry. A side with no block allows every row. Null when
 *  neither has one. */
export function overlapSession(a, b, labels) {
  if (!a && !b) return null;
  const rows = new Set(labels);
  const within = (list, other) => list.filter((l) => rows.has(l) && (!other || other.includes(l)));
  const [one, two] = a ? [a, b] : [b, a];
  const ceiling = within(one.ceiling, two?.ceiling);
  const developer = DEVELOPER_MODES[Math.min(DEVELOPER_MODES.indexOf(one.developer), two ? DEVELOPER_MODES.indexOf(two.developer) : Infinity)];
  return {
    ceiling,
    default: within(one.default, two?.default).filter((l) => ceiling.includes(l)),
    developer,
    approval_carry_s: Math.min(one.approval_carry_s, two?.approval_carry_s ?? Infinity),
  };
}

/** A comma-separated list of row labels (GAS_SESSION_CEILING, GAS_WORK_CEILING,
 *  --ceiling), sorted; null when unset. Throws on a malformed one. "none" is
 *  the empty list: no row, so every turn is ReadOnly. */
export function parseCeiling(text) {
  if (text == null) return null;
  const s = String(text).trim();
  if (!s) return null;
  if (s === "none") return [];
  const out = [];
  for (const part of s.split(",")) {
    const label = part.trim();
    if (!LABEL.test(label)) throw new Error(`${JSON.stringify(part)} is not a row label`);
    if (!out.includes(label)) out.push(label);
  }
  return out.sort();
}

/**
 * The catalog's session policy with the deployment's narrowing applied:
 * { ceiling, default, developer, approval_carry_s|null, declared }.
 * GAS_SESSION_CEILING (this process's own env) must name rows of the
 * catalog's ceiling; it narrows the default with it. Throws on one that
 * does not, so a typo never leaves the catalog's wider ceiling in force.
 */
export function sessionPolicy(catalog, env = process.env) {
  const rows = (Array.isArray(catalog?.rows) ? catalog.rows : []).map((r) => r.label).sort();
  const block = catalog?.session ?? null;
  let ceiling = block ? [...block.ceiling] : rows;
  let defaults = block ? [...block.default] : rows;
  const narrowed = parseCeiling(env?.GAS_SESSION_CEILING);
  if (narrowed) {
    const outside = narrowed.find((l) => !ceiling.includes(l));
    if (outside) throw new Error(`GAS_SESSION_CEILING names ${outside}, which is outside the catalog's session ceiling`);
    ceiling = narrowed;
    defaults = defaults.filter((l) => ceiling.includes(l));
  }
  return {
    ceiling,
    default: defaults,
    developer: block ? block.developer : "narrow",
    approval_carry_s: block ? block.approval_carry_s : null,
    declared: Boolean(block),
  };
}

/**
 * The rows a new work starts with: the default when `requested` is null,
 * else `requested` as the policy's `developer` allows it. Returns
 * { ok: true, ceiling } or { ok: false, code, error }.
 */
export function startCeiling(policy, requested) {
  if (requested == null) return { ok: true, ceiling: [...policy.default] };
  const same = requested.length === policy.default.length && requested.every((l) => policy.default.includes(l));
  if (policy.developer === "none" && !same) {
    return { ok: false, code: "ceiling_not_chosen", error: "this catalog does not let a work's starter choose its rows" };
  }
  const bound = policy.developer === "choose" ? policy.ceiling : policy.default;
  const outside = requested.find((l) => !bound.includes(l));
  if (outside) {
    return {
      ok: false,
      code: "ceiling_outside",
      error: `${outside} is outside what a work may start with here (${bound.join(", ") || "no row"})`,
    };
  }
  return { ok: true, ceiling: [...requested] };
}

/** The rows a turn of this work may hold now: those it started with, within
 *  the ceiling in force. A work-root from before its ceiling was recorded has
 *  the default. */
export function workRows(policy, rootCeiling) {
  const started = Array.isArray(rootCeiling) ? rootCeiling : policy.default;
  return new Set(started.filter((l) => policy.ceiling.includes(l)));
}

/** The rows the work of lease `id` may reach now, a Set, or null for every
 *  row (no catalog): what its root recorded, within what `catalog` and the
 *  writer's GAS_SESSION_CEILING allow. A policy that does not read allows none. */
export function rowsInForce(store, id, catalog, env) {
  if (!catalog) return null;
  const row = id ? store?.get(id) ?? null : null;
  const root = row?.campaign_id && row.campaign_id !== row.lease_id ? store?.get(row.campaign_id) ?? null : row;
  try {
    return workRows(sessionPolicy(catalog, env), root?.ceiling ?? null);
  } catch {
    return new Set();
  }
}
