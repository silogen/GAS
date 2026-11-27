// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a request installs, decided on the host before anything is fetched
// for the sandbox, and each package's class:
//   - green: in the catalog's list, or pinned in the work's lockfile;
//   - amber: anything else from the registry the catalog names, and any
//     package that ships only source (building it runs its own code).
// A request by name is resolved here from the packages' own metadata, for
// the sandbox's interpreter: the newest version that fits, and no
// backtracking, so a conflict is refused with the advice to pin the set. A
// lockfile request is taken as it is, each entry found on the index by its
// hash. Red is a refusal, thrown.

import { evaluateMarker, guestEnvironment } from "./markers.js";
import { compareVersions, parseSpecifiers, parseVersion, satisfies } from "./pep440.js";
import { refuse } from "./refusal.js";
import { normalizeName, parseRequirement } from "./requirements.js";
import { parseWheelFilename, wheelScore } from "./wheel.js";

const SDIST_RE = /^(.+)-([^-]+)\.(tar\.gz|zip)$/;
const SOURCE_ONLY = "ships only source: building it runs its own code";
const specText = (specs) => specs.map((s) => `${s.op}${s.value}`).join(",");
const sameVersion = (a, b) => {
  const [x, y] = [parseVersion(a), parseVersion(b)];
  return Boolean(x && y && compareVersions(x, y) === 0);
};
const fileOf = (f) => ({ filename: f.filename, url: f.url, sha256: f.sha256, size: f.size });

/** The sandbox's interpreter, from the facts a probe run reports there. */
export function guestFrom({ version, machine, glibc, release = "", platformVersion = "" }) {
  return { version, machine, glibc, python: version.join("."), env: guestEnvironment({ version, machine, release, platformVersion }) };
}

/** "names" or "lockfile". A tainted session installs only the work's pinned lockfile, as a whole. */
export function requestKind({ tainted, packages, lockfile }) {
  const names = Array.isArray(packages) && packages.length > 0;
  const lock = typeof lockfile === "string" && lockfile.trim() !== "";
  if (names === lock) throw refuse("bad_request", "ask for packages by name, or for the work's lockfile: one of the two");
  if (tainted && names) {
    throw refuse("tainted_name_request", "this session read outside content, so it installs only the work's pinned lockfile, as a whole");
  }
  return names ? "names" : "lockfile";
}

/** The lockfile's pins that hold for the sandbox: key → { version, hashes }. */
export function lockPinsFrom(entries, guest) {
  const pins = new Map();
  for (const e of entries) if (evaluateMarker(e.marker, guest.env)) pins.set(e.key, { version: e.version, hashes: e.hashes });
  return pins;
}

/**
 * The class of each name the model asked for, before the index is asked
 * about any of them: nothing the model chose reaches the registry until it
 * is green or approved.
 */
export function screenNames(requests, { registry, lockPins = new Map() }) {
  return requests.map((r) => {
    if (lockPins.has(r.key)) return { name: r.name, key: r.key, class: "green", why: "pinned in the work's lockfile" };
    if (registry.allow.some((a) => a.key === r.key)) return { name: r.name, key: r.key, class: "green", why: "in the catalog's list" };
    return { name: r.name, key: r.key, class: "amber", why: "not in the catalog's list" };
  });
}

function requiresPythonHolds(file, guest) {
  if (!file.requiresPython) return true;
  try {
    return satisfies(guest.python, parseSpecifiers(file.requiresPython), { prereleases: true });
  } catch {
    return false;
  }
}

/** The newest version under `specs` with a file for the sandbox: wheels, or (`kind` "sdist") source. */
function pickFile(files, specs, guest, kind) {
  let best = null;
  for (const f of files) {
    if (f.yanked || !requiresPythonHolds(f, guest)) continue;
    let version;
    let score = 0;
    if (kind === "wheel") {
      const w = parseWheelFilename(f.filename);
      if (!w) continue;
      score = wheelScore(w, guest);
      if (!score) continue;
      version = w.version;
    } else {
      const s = SDIST_RE.exec(f.filename);
      if (!s || parseWheelFilename(f.filename)) continue;
      version = s[2];
    }
    const v = parseVersion(version);
    if (!v || !satisfies(v, specs)) continue;
    const c = best ? compareVersions(v, best.v) : 1;
    if (c > 0 || (c === 0 && score > best.score)) best = { file: f, version, v, score, kind };
  }
  return best;
}

function classify(e, registry, lockPins) {
  if (e.kind === "sdist") return { class: "amber", why: SOURCE_ONLY };
  const pin = lockPins.get(e.key);
  if (pin && sameVersion(pin.version, e.version) && pin.hashes.includes(e.file.sha256)) {
    return { class: "green", why: "pinned in the work's lockfile" };
  }
  const allow = registry.allow.find((a) => a.key === e.key);
  if (allow && satisfies(e.v, parseSpecifiers(allow.versions), { prereleases: true })) {
    return { class: "green", why: allow.versions ? `in the catalog's list (${allow.versions})` : "in the catalog's list" };
  }
  if (allow) return { class: "amber", why: `not a version the catalog's list allows (${allow.versions})` };
  return { class: "amber", why: "not in the catalog's list" };
}

/**
 * The whole set a request by name installs: the packages asked for (parsed
 * requirements) and every dependency, from each wheel's metadata
 * (`metadataOf(file)`), for the sandbox. `exact` (key → { version, sha256 })
 * is a rebuild's: each package is the file the work installed, and the set
 * is exactly those, or it is refused. Returns
 * [{ name, key, version, kind, file, requiredBy, requiresDist, class, why }].
 */
export async function resolveNames(requests, { registry, guest, index, metadataOf, lockPins = new Map(), exact = null, maxPackages = 500 }) {
  const chosen = new Map();
  const queue = requests.map((req) => ({ req, by: null, extras: req.extras.map(normalizeName) }));
  while (queue.length) {
    const { req, by, extras } = queue.shift();
    if (!evaluateMarker(req.marker, guest.env, { extras })) continue;
    const was = exact?.get(req.key);
    if (exact && !was) {
      throw refuse("restore_changed", `${req.name}${by ? ` (for ${by})` : ""} is not among what the work installed, so the rebuild installs nothing`);
    }
    const pin = lockPins.get(req.key);
    const specs = [...req.specs, ...(pin ? parseSpecifiers(`==${pin.version}`) : []), ...(was ? parseSpecifiers(`==${was.version}`) : [])];
    const have = chosen.get(req.key);
    if (have) {
      if (!satisfies(have.v, specs, { prereleases: true })) {
        throw refuse(
          "conflict",
          `${req.name}${specText(specs)}${by ? ` (for ${by})` : ""} conflicts with ${have.name}==${have.version}` +
            `${have.requiredBy ? ` (for ${have.requiredBy})` : ""}; pin the set in the work's lockfile`,
        );
      }
      const added = req.extras.map(normalizeName).filter((x) => !have.extras.includes(x));
      if (added.length) {
        have.extras.push(...added);
        for (const d of have.requires) queue.push({ req: d, by: `${have.name}==${have.version}`, extras: added });
      }
      continue;
    }
    if (chosen.size >= maxPackages) throw refuse("too_many_packages", `more than ${maxPackages} packages in one request`);
    const files = (await index.files(req.key)).filter((f) => !was || f.sha256 === was.sha256);
    const pick = pickFile(files, specs, guest, "wheel") ?? pickFile(files, specs, guest, "sdist");
    if (!pick && was) {
      throw refuse(
        "restore_file_gone",
        `${registry.index} no longer serves the file of ${req.name}==${was.version} the work installed (sha256 ${was.sha256.slice(0, 12)}…) for this sandbox, so the rebuild installs nothing`,
      );
    }
    if (!pick) {
      throw refuse("no_compatible_file", `no file of ${req.name}${specText(specs)} installs on the sandbox's Python ${guest.python} (${guest.machine})`);
    }
    const entry = {
      name: req.name,
      key: req.key,
      version: pick.version,
      v: pick.v,
      kind: pick.kind,
      file: fileOf(pick.file),
      requiredBy: by,
      extras: req.extras.map(normalizeName),
      requires: [],
      requiresDist: [],
    };
    chosen.set(req.key, entry);
    if (pick.kind !== "wheel") continue;
    const md = await metadataOf(pick.file);
    const mv = parseVersion(md.version ?? "");
    if (normalizeName(md.name ?? "") !== req.key || !mv || compareVersions(mv, pick.v) !== 0) {
      throw refuse("metadata_mismatch", `${pick.file.filename}'s metadata names ${md.name} ${md.version}`);
    }
    entry.requiresDist = md.requiresDist;
    for (const line of md.requiresDist) {
      let dep;
      try {
        dep = parseRequirement(line);
      } catch {
        throw refuse("bad_dependency", `${req.name}==${pick.version} depends on something the hop does not take: ${line}`);
      }
      entry.requires.push(dep);
      queue.push({ req: dep, by: `${req.name}==${pick.version}`, extras: entry.extras });
    }
  }
  const left = [...(exact?.keys() ?? [])].filter((k) => !chosen.has(k));
  if (left.length) throw refuse("restore_changed", `the work installed ${left.join(", ")}, which nothing here requires now, so the rebuild installs nothing`);
  return [...chosen.values()].map((e) => ({
    name: e.name,
    key: e.key,
    version: e.version,
    kind: e.kind,
    file: e.file,
    requiredBy: e.requiredBy,
    requiresDist: e.requiresDist,
    ...classify(e, registry, lockPins),
  }));
}

/**
 * The work's pinned lockfile, as a whole: each entry that holds for the
 * sandbox, found on the index by one of its hashes. Green; amber when the
 * only file with that hash is source.
 */
export async function resolveLockfile(entries, { registry, guest, index }) {
  const out = [];
  const lines = new Map();
  for (const e of entries) {
    if (!evaluateMarker(e.marker, guest.env)) continue;
    if (lines.has(e.key)) throw refuse("lockfile_duplicate", `the lockfile pins ${e.name} twice for this sandbox (lines ${lines.get(e.key)} and ${e.line})`);
    lines.set(e.key, e.line);
    const byHash = (await index.files(e.key)).filter((f) => e.hashes.includes(f.sha256));
    const wheel = byHash
      .map((f) => ({ f, w: parseWheelFilename(f.filename) }))
      .filter(({ w }) => w && w.key === e.key && sameVersion(w.version, e.version) && wheelScore(w, guest) > 0)
      .sort((a, b) => wheelScore(b.w, guest) - wheelScore(a.w, guest))[0];
    const base = { name: e.name, key: e.key, version: e.version, requiredBy: null, requiresDist: null };
    if (wheel) {
      out.push({ ...base, kind: "wheel", file: fileOf(wheel.f), class: "green", why: "pinned in the work's lockfile" });
      continue;
    }
    const sdist = byHash.find((f) => {
      const s = SDIST_RE.exec(f.filename);
      return s && !parseWheelFilename(f.filename) && normalizeName(s[1]) === e.key && sameVersion(s[2], e.version);
    });
    if (sdist) {
      out.push({ ...base, kind: "sdist", file: fileOf(sdist), class: "amber", why: SOURCE_ONLY });
      continue;
    }
    throw refuse(
      "lockfile_hash_not_found",
      `no file of ${e.name}==${e.version} on ${registry.index} has a sha256 the lockfile gives and installs on the sandbox`,
    );
  }
  return out;
}

/** The catalog's installer: pip's wheel at the pinned version, found by the catalog's sha256, never the index's choice. */
export async function resolveInstaller({ registry, guest, index }) {
  const { version, sha256 } = registry.installer;
  const file = (await index.files("pip")).find((f) => f.sha256 === sha256);
  const w = file && parseWheelFilename(file.filename);
  if (!w || w.key !== "pip" || !sameVersion(w.version, version) || !wheelScore(w, guest)) {
    throw refuse("installer_not_found", `${registry.index} has no pip ${version} wheel with the sha256 the catalog pins`);
  }
  return { name: "pip", key: "pip", version, kind: "wheel", file: fileOf(file), requiredBy: null, requiresDist: null, class: "green", why: "the catalog's installer" };
}
