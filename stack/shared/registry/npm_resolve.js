// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// npm installs by name. The sandbox's npm resolves the tree, offline, from
// the metadata documents the host fetched; the host never runs npm. What the
// host keeps of the sandbox's answer is its layout and the versions it chose:
// every entry must be a version of a document the host fetched itself, and
// its sha512, install script, platform and dependencies are taken from that
// document. Every entry must also be reached from the request, each inside
// the range that asks for it, so the sandbox cannot swap a version or add a
// package that a name on the row's list would let past the approver. guessTree only spares rounds: a wrong guess means npm asks for
// another document, never that something unchecked is installed.

import { isExactVersion, isValidName, tarballUrl } from "./npm_lockfile.js";
import { refuse } from "./refusal.js";

export const MAX_NAMES = 20;
export const ROOT_NAME = "gas-by-name";
const RANGE_RE = /^[0-9A-Za-z.^~<>=|*+ -]{1,128}$/;
const SHA512_RE = /(?:^|\s)sha512-([A-Za-z0-9+/]{86}==)/;

/** "name", "name@1.2.3", "name@^1.2", "@scope/name@latest": { name, range }, the range "latest" when none. Throws on anything else. */
export function parseNpmSpec(spec) {
  const s = String(spec ?? "").trim();
  const at = s.indexOf("@", 1);
  const name = at < 0 ? s : s.slice(0, at);
  const range = at < 0 ? "latest" : s.slice(at + 1).trim();
  if (!isValidName(name)) throw new Error(`${s || "nothing"} is not an npm package name`);
  if (!RANGE_RE.test(range)) throw new Error(`${s}: only a version, a range or a dist-tag of a package on the catalog's index; not a URL, a path, git or an alias`);
  return { name, range };
}

function parseVersion(text) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(String(text).trim());
  return m ? { n: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ?? null } : null;
}

function compare(a, b) {
  for (let i = 0; i < 3; i++) if (a.n[i] !== b.n[i]) return a.n[i] - b.n[i];
  if (a.pre === b.pre) return 0;
  if (a.pre === null) return 1;
  if (b.pre === null) return -1;
  return a.pre < b.pre ? -1 : 1;
}

/** A partial version ("1", "1.2", "1.x", "*"): its numbers, null where it is a wildcard. */
function partial(text) {
  const m = /^v?(\d+|[xX*])?(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?$/.exec(text);
  if (!m) return null;
  const parts = [m[1], m[2], m[3]].map((p) => (p === undefined || /^[xX*]$/.test(p) ? null : Number(p)));
  for (let i = 1; i < 3; i++) if (parts[i - 1] === null) parts[i] = null;
  return { parts, pre: m[4] ?? null };
}

const v = (a, b, c, pre = null) => ({ n: [a, b, c], pre });
// An upper bound the range implies (<2.0.0-0): below every 2.0.0 prerelease, and no sign the range takes prereleases.
const bound = (a, b, c) => ({ n: [a, b, c], pre: "0", implied: true });
const lower = (p) => v(p.parts[0] ?? 0, p.parts[1] ?? 0, p.parts[2] ?? 0, p.pre);
/** The first version past what a partial names: 1.2 → 1.3.0-0. */
function above(p) {
  const [a, b] = p.parts;
  if (a === null) return null;
  if (b === null) return bound(a + 1, 0, 0);
  if (p.parts[2] === null) return bound(a, b + 1, 0);
  return null;
}

/** One comparator ("^1.2.3", ">=1.2", "1.x"): [{ op, v }], ANDed; null when it is not one. */
function comparators(token) {
  const m = /^(\^|~>?|>=|<=|>|<|=)?\s*(.*)$/.exec(token);
  const op = m[1] ?? "";
  const p = partial(m[2]);
  if (!p) return null;
  const [a, b, c] = p.parts;
  if (op === "" || op === "=") {
    if (a === null) return [];
    const hi = above(p);
    return hi ? [{ op: ">=", v: lower(p) }, { op: "<", v: hi }] : [{ op: "=", v: lower(p) }];
  }
  if (op === "^") {
    if (a === null) return [];
    const hi = a > 0 || b === null ? bound(a + 1, 0, 0) : b > 0 || c === null ? bound(0, b + 1, 0) : bound(0, 0, c + 1);
    return [{ op: ">=", v: lower(p) }, { op: "<", v: hi }];
  }
  if (op.startsWith("~")) {
    if (a === null) return [];
    return [{ op: ">=", v: lower(p) }, { op: "<", v: b === null ? bound(a + 1, 0, 0) : bound(a, b + 1, 0) }];
  }
  if (a === null) return op === "<" || op === ">" ? [{ op: "<", v: bound(0, 0, 0) }] : [];
  if (op === ">=") return [{ op: ">=", v: lower(p) }];
  if (op === "<") return [{ op: "<", v: lower(p) }];
  if (op === ">") return [{ op: ">=", v: above(p) ?? bound(a, b, c + 1) }];
  return [{ op: "<", v: above(p) ?? bound(a, b, c + 1) }];
}

/** A range as sets of comparators, ORed; null when it is not a range this reads. */
function parseRange(range) {
  const sets = [];
  for (const alt of String(range).split("||")) {
    const text = alt.trim().replace(/\s+-\s+/, " - ");
    const hyphen = /^(\S+) - (\S+)$/.exec(text);
    const tokens = hyphen ? [`>=${hyphen[1]}`, `<=${hyphen[2]}`] : text.replace(/(\^|~>?|>=|<=|>|<|=)\s+/g, "$1").split(/\s+/).filter(Boolean);
    const set = [];
    for (const t of tokens.length ? tokens : ["*"]) {
      const c = comparators(t);
      if (!c) return null;
      set.push(...c);
    }
    sets.push(set);
  }
  return sets;
}

const holds = (ver, c) => {
  const d = compare(ver, c.v);
  return c.op === "=" ? d === 0 : c.op === ">=" ? d >= 0 : d < 0;
};

// As npm: a prerelease satisfies a set only when one of its own bounds is a prerelease of the same x.y.z.
const samePre = (ver, c) => c.v.pre !== null && !c.v.implied && c.v.n.every((x, i) => x === ver.n[i]);
const inRange = (ver, sets) => sets.some((set) => (ver.pre === null || set.some((c) => samePre(ver, c))) && set.every((c) => holds(ver, c)));

/** Whether npm takes `version` of a package, whose document is `doc`, for `range`: a dist-tag names exactly one version. */
export function satisfies(doc, version, range) {
  const tags = doc?.["dist-tags"] ?? {};
  if (typeof tags[range] === "string") return tags[range] === version;
  const ver = parseVersion(version);
  const sets = parseRange(range);
  return Boolean(ver && sets && inRange(ver, sets));
}

/** The version npm most likely picks from a document for a range: the latest tag when it satisfies, else the highest that does. A guess. */
export function guessVersion(doc, range) {
  const versions = doc?.versions && typeof doc.versions === "object" ? doc.versions : {};
  const tags = doc?.["dist-tags"] ?? {};
  if (typeof tags[range] === "string" && versions[tags[range]]) return tags[range];
  if (versions[range]) return range;
  const sets = parseRange(range);
  if (!sets) return null;
  const ok = (text) => {
    const ver = parseVersion(text);
    return ver && inRange(ver, sets);
  };
  if (typeof tags.latest === "string" && versions[tags.latest] && ok(tags.latest)) return tags.latest;
  let best = null;
  for (const text of Object.keys(versions)) {
    if (!ok(text)) continue;
    if (!best || compare(parseVersion(text), parseVersion(best)) > 0) best = text;
  }
  return best;
}

/** What a version of a package depends on, as npm installs it: [{ name, range }], aliases and non-registry specs left out. */
export function dependenciesOf(manifest) {
  const out = [];
  const peerOptional = manifest?.peerDependenciesMeta ?? {};
  for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    for (const [name, range] of Object.entries(manifest?.[field] ?? {})) {
      if (field === "peerDependencies" && peerOptional[name]?.optional) continue;
      if (isValidName(name) && RANGE_RE.test(String(range))) out.push({ name, range: String(range) });
    }
  }
  return out;
}

/**
 * The documents npm will most likely read for `roots`, fetched before the
 * sandbox is asked: level by level, each name's guessed version's
 * dependencies. `docs` maps name to a parsed document and grows; `fetchDoc`
 * fetches one. At most `max` documents.
 */
export async function guessTree(roots, { docs, fetchDoc, max, pool }) {
  const seen = new Set();
  let level = roots;
  while (level.length) {
    const fresh = [...new Set(level.map((r) => r.name))].filter((n) => !docs.has(n));
    if (docs.size + fresh.length > max) throw refuse("resolve_too_large", `the tree needs more than ${max} packages' metadata`);
    await pool(fresh, async (name) => docs.set(name, await fetchDoc(name)));
    const next = [];
    for (const { name, range } of level) {
      const key = `${name} ${range}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const version = guessVersion(docs.get(name), range);
      if (version) next.push(...dependenciesOf(docs.get(name).versions[version]));
    }
    level = next.filter((r) => !seen.has(`${r.name} ${r.range}`));
  }
}

/** A package's edges as npm keeps them: name → { range, optional }; an optional dependency's range wins, a peer only when nothing else names it. */
function edgesOf(entry) {
  const out = new Map();
  const peerMeta = entry?.peerDependenciesMeta ?? {};
  const add = (deps, optional) => {
    for (const [name, range] of Object.entries(deps ?? {})) {
      if (isValidName(name) && RANGE_RE.test(String(range))) out.set(name, { range: String(range), optional: optional(name) });
    }
  };
  add(entry?.dependencies, () => false);
  add(entry?.optionalDependencies, () => true);
  for (const [name, range] of Object.entries(entry?.peerDependencies ?? {})) {
    if (!out.has(name)) add({ [name]: range }, () => peerMeta[name]?.optional === true);
  }
  return out;
}

/** Where node finds `name` from the package at `from`: its own node_modules, then each enclosing one. */
function locate(packages, from, name) {
  for (let base = from; ; ) {
    const path = `${base ? `${base}/` : ""}node_modules/${name}`;
    if (packages[path]) return path;
    if (!base) return null;
    const i = base.lastIndexOf("/node_modules/");
    base = i < 0 ? "" : base.slice(0, i);
  }
}

const nameAt = (path) => path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);

/**
 * Every entry the host installs must be what something asks for: walked
 * from the root, each dependency resolves as node would, to a version inside
 * the range that asks for it. A bundled entry is its parent tarball's
 * content, so its range is not npm's to choose, and it may stand only inside
 * a package the walk reached.
 */
function checkTree(packages, docs) {
  const reached = new Set([""]);
  const queue = [""];
  while (queue.length) {
    const from = queue.shift();
    const label = from ? `${nameAt(from)}@${packages[from].version}` : "the request";
    for (const [name, { range, optional }] of edgesOf(packages[from])) {
      const path = locate(packages, from, name);
      if (!path) {
        if (optional) continue;
        throw refuse("resolve_unverified", `${label} needs ${name}@${range}, which the sandbox's lockfile leaves out`);
      }
      const e = packages[path];
      if (!e.inBundle && !satisfies(docs.get(name), e.version, range)) {
        throw refuse("resolve_unverified", `${label} asks for ${name}@${range}; the sandbox chose ${e.version}`);
      }
      if (reached.has(path)) continue;
      reached.add(path);
      if (!e.inBundle) queue.push(path);
    }
  }
  for (const [path, e] of Object.entries(packages)) {
    if (reached.has(path)) continue;
    const inside = e.inBundle && [...reached].some((p) => p && !packages[p].inBundle && path.startsWith(`${p}/node_modules/`));
    if (!inside) throw refuse("resolve_unverified", `nothing the request needs asks for ${path} (${e.version})`);
  }
}

const sha512Of = (manifest) => SHA512_RE.exec(String(manifest?.dist?.integrity ?? ""))?.[1] ?? null;

/**
 * The lockfile the host installs, from the sandbox's resolved one: its
 * paths and versions only. Each entry must be a version of a document in
 * `docs`; its tarball URL is the row's, and its integrity, install script,
 * bin, platform and dependencies are the document's. The root asks for
 * `requested` as the model did, and every entry must be reached from it
 * (checkTree). Returns { text, top: [{ name, version }] }.
 */
export function hostLockfile(sandboxText, { docs, requested, index }) {
  let lock;
  try {
    lock = JSON.parse(String(sandboxText ?? ""));
  } catch {
    throw refuse("resolve_failed", "the sandbox's npm did not give a lockfile");
  }
  const given = lock?.packages;
  if (!given || typeof given !== "object" || Array.isArray(given)) throw refuse("resolve_failed", "the sandbox's lockfile has no packages");
  const packages = { "": { name: ROOT_NAME, version: "0.0.0", dependencies: Object.fromEntries(requested.map((r) => [r.name, r.range])) } };
  for (const [path, e] of Object.entries(given)) {
    if (path === "") continue;
    const i = path.lastIndexOf("node_modules/");
    const name = i < 0 ? null : path.slice(i + "node_modules/".length);
    if (!path.startsWith("node_modules/") || !isValidName(name) || (e?.name != null && e.name !== name) || e?.link) {
      throw refuse("resolve_unverified", `the sandbox's lockfile has ${path}, which is not a registry package by its own name`);
    }
    const version = String(e?.version ?? "");
    // Inside its parent's tarball, which is checked: npm fetches nothing for it.
    if (e.inBundle === true && i > 0 && isExactVersion(version)) {
      packages[path] = { version, inBundle: true };
      continue;
    }
    const manifest = isExactVersion(version) ? docs.get(name)?.versions?.[version] : null;
    if (!manifest) throw refuse("resolve_unverified", `the sandbox chose ${name}@${version || "?"}, which no document the host fetched publishes`);
    const sha512 = sha512Of(manifest);
    if (!sha512) throw refuse("index_hash_missing", `the catalog's index publishes no sha512 for ${name}@${version}`);
    const entry = { version, resolved: tarballUrl(index, name, version), integrity: `sha512-${sha512}` };
    for (const k of ["dev", "optional", "devOptional", "peer"]) if (e[k] === true) entry[k] = true;
    if (manifest.hasInstallScript === true) entry.hasInstallScript = true;
    for (const k of ["dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "bin", "engines", "os", "cpu", "libc"]) {
      if (manifest[k] != null) entry[k] = manifest[k];
    }
    packages[path] = entry;
  }
  const top = requested.map((r) => {
    const e = packages[`node_modules/${r.name}`];
    if (!e) throw refuse("resolve_failed", `the sandbox's npm did not install ${r.name} at the top`);
    return { name: r.name, version: e.version };
  });
  checkTree(packages, docs);
  return { text: `${JSON.stringify({ name: ROOT_NAME, version: "0.0.0", lockfileVersion: 3, requires: true, packages }, null, 2)}\n`, top };
}

/** What required each name, from the host's lockfile: name → the first name@version that depends on it. */
export function requiredBy(text) {
  const out = new Map();
  for (const [path, e] of Object.entries(JSON.parse(text).packages)) {
    if (path === "") continue;
    const parent = `${path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length)}@${e.version}`;
    for (const d of dependenciesOf(e)) if (!out.has(d.name)) out.set(d.name, parent);
  }
  return out;
}
