// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// PEP 440 versions and specifiers, as far as the registry hop needs them:
// parse, order, and match a version against a specifier set. A version or
// specifier that does not parse is refused, never guessed.

const VERSION_RE =
  /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$/i;
const SPECIFIER_RE = /^\s*(~=|===|==|!=|<=|>=|<|>)\s*([^\s,;]+)\s*$/;
const PRE_RANK = { a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 };

/** { epoch, release, pre, post, dev, local, text }, or null when `text` is not a PEP 440 version. */
export function parseVersion(text) {
  const m = VERSION_RE.exec(String(text ?? ""));
  if (!m) return null;
  return {
    epoch: Number(m[1] ?? 0),
    release: m[2].split(".").map(Number),
    pre: m[3] ? [PRE_RANK[m[3].toLowerCase()], Number(m[4] ?? 0)] : null,
    post: m[5] != null ? Number(m[5]) : m[6] ? Number(m[7] ?? 0) : null,
    dev: m[8] ? Number(m[9] ?? 0) : null,
    local: m[10] ? m[10].toLowerCase().split(/[-_.]/).map((s) => (/^\d+$/.test(s) ? Number(s) : s)) : null,
    text: String(text).trim(),
  };
}

export const isPrerelease = (v) => v.pre !== null || v.dev !== null;

const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

function cmpRelease(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = cmp(a[i] ?? 0, b[i] ?? 0);
    if (d) return d;
  }
  return 0;
}

// A dev release of a final version sorts before its pre-releases, and the
// final version after them.
function preKey(v) {
  if (v.pre) return [0, v.pre[0], v.pre[1]];
  if (v.post === null && v.dev !== null) return [-1, 0, 0];
  return [1, 0, 0];
}

function cmpLocal(a, b) {
  if (!a || !b) return cmp(a ? 1 : 0, b ? 1 : 0);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i];
    const y = b[i];
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    if (typeof x !== typeof y) return typeof x === "number" ? 1 : -1;
    const d = cmp(x, y);
    if (d) return d;
  }
  return 0;
}

/** -1, 0 or 1, in PEP 440 order. */
export function compareVersions(a, b) {
  const [pa, pb] = [preKey(a), preKey(b)];
  return (
    cmp(a.epoch, b.epoch) ||
    cmpRelease(a.release, b.release) ||
    cmp(pa[0], pb[0]) ||
    cmp(pa[1], pb[1]) ||
    cmp(pa[2], pb[2]) ||
    cmp(a.post ?? -1, b.post ?? -1) ||
    cmp(a.dev ?? Infinity, b.dev ?? Infinity) ||
    cmpLocal(a.local, b.local)
  );
}

/** A comma-separated specifier set; "" is no constraint. Throws on anything else. */
export function parseSpecifiers(text) {
  const raw = String(text ?? "").trim();
  if (!raw) return [];
  return raw.split(",").map((part) => {
    const m = SPECIFIER_RE.exec(part);
    if (!m) throw new Error(`not a version specifier: ${part.trim() || raw}`);
    const [, op, value] = m;
    if (op === "===") return { op, value };
    const wildcard = value.endsWith(".*");
    if (wildcard && op !== "==" && op !== "!=") throw new Error(`a wildcard only goes with == or !=: ${op}${value}`);
    const version = parseVersion(wildcard ? value.slice(0, -2) : value);
    if (!version) throw new Error(`not a version: ${value}`);
    if (wildcard && (version.pre || version.post !== null || version.dev !== null || version.local)) {
      throw new Error(`a wildcard only follows release numbers: ${value}`);
    }
    if (op === "~=" && version.release.length < 2) throw new Error(`~= needs two release numbers: ${value}`);
    return { op, value, version, wildcard };
  });
}

const publicOf = (v) => ({ ...v, local: null });
const sameBase = (a, b) => a.epoch === b.epoch && cmpRelease(a.release, b.release) === 0;

function releasePrefix(v, prefix) {
  return v.epoch === prefix.epoch && prefix.release.every((p, i) => (v.release[i] ?? 0) === p);
}

export function matchesSpecifier(v, spec) {
  switch (spec.op) {
    case "===":
      return v.text.toLowerCase() === spec.value.toLowerCase();
    case "==":
      if (spec.wildcard) return releasePrefix(v, spec.version);
      return compareVersions(spec.version.local ? v : publicOf(v), spec.version) === 0;
    case "!=":
      return !matchesSpecifier(v, { ...spec, op: "==" });
    case "~=":
      return (
        compareVersions(publicOf(v), spec.version) >= 0 &&
        releasePrefix(v, { epoch: spec.version.epoch, release: spec.version.release.slice(0, -1) })
      );
    case ">=":
      return compareVersions(publicOf(v), spec.version) >= 0;
    case "<=":
      return compareVersions(publicOf(v), spec.version) <= 0;
    case "<": {
      const p = publicOf(v);
      if (compareVersions(p, spec.version) >= 0) return false;
      return !(!isPrerelease(spec.version) && isPrerelease(p) && sameBase(p, spec.version));
    }
    case ">": {
      const p = publicOf(v);
      if (compareVersions(p, spec.version) <= 0) return false;
      return !(spec.version.post === null && p.post !== null && !p.pre && sameBase(p, spec.version));
    }
    default:
      return false;
  }
}

/**
 * Whether `version` (text or parsed) meets every specifier. Pre-releases
 * match only when a specifier names one, or `prereleases` says so.
 */
export function satisfies(version, specs, { prereleases = null } = {}) {
  const v = typeof version === "string" ? parseVersion(version) : version;
  if (!v) return false;
  const allowPre = prereleases ?? specs.some((s) => s.version && isPrerelease(s.version));
  if (isPrerelease(v) && !allowPre) return false;
  return specs.every((s) => matchesSpecifier(v, s));
}
