// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The work's package-lock.json, read on the host without running npm: what
// the sandbox's `npm ci --ignore-scripts --offline` needs in its cache, where
// each tarball may be fetched from, and what pins it. The lockfile's own
// sha512 pins a registry package; with none, the row's `lock_hashes` decides
// (`strict` refuses, `registry` takes the sha512 the row's index publishes
// and says so). git and URL dependencies are amber; local paths outside the
// project's own workspaces, and registries that need a credential, are
// refused. Optional packages for another platform are left out.

import { refuse } from "./refusal.js";

export const SANDBOX_PLATFORM = Object.freeze({ os: "linux", cpu: "x64", libc: "glibc" });

const MAX_ENTRIES = 20_000;
const NAME_RE = /^(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*\/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$/;
const VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SHA512_RE = /^sha512-([A-Za-z0-9+/]{86}==)$/;
const SHA1_RE = /^sha1-([A-Za-z0-9+/]{27}=)$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;
const PROJECT_PATH = /^(?!\/)(?!.*(?:^|\/)\.\.?(?:\/|$))[A-Za-z0-9@._/~-]{1,400}$/;
// Hosts that serve packages only with a token; the hop carries none.
const CREDENTIALED_HOSTS = new Set(["npm.pkg.github.com"]);

export const isValidName = (name) => NAME_RE.test(String(name ?? "")) && String(name).length <= 214;
export const isExactVersion = (version) => VERSION_RE.test(String(version ?? ""));
const shortName = (name) => name.slice(name.lastIndexOf("/") + 1);

/** The package a `packages` key installs: the last name after node_modules/. */
function nameFromPath(path) {
  const i = path.lastIndexOf("node_modules/");
  return i < 0 ? null : path.slice(i + "node_modules/".length);
}

/** npm's os/cpu/libc rule: "!x" excludes x; a list with any plain value needs one of them. */
function platformHolds(list, value) {
  if (!Array.isArray(list) || list.length === 0) return true;
  let positive = false;
  for (const raw of list) {
    const item = String(raw);
    if (item.startsWith("!")) {
      if (item.slice(1) === value) return false;
    } else {
      positive = true;
      if (item === value) return true;
    }
  }
  return !positive;
}

const forPlatform = (e, p) => platformHolds(e.os, p.os) && platformHolds(e.cpu, p.cpu) && platformHolds(e.libc, p.libc);

/** { sha512, sha1 } from an SRI string, as the base64 the lockfile carries. */
function integrityOf(text) {
  const out = { sha512: null, sha1: null };
  for (const part of String(text ?? "").trim().split(/\s+/).filter(Boolean)) {
    const s512 = SHA512_RE.exec(part);
    if (s512) out.sha512 ??= s512[1];
    const s1 = SHA1_RE.exec(part);
    if (s1) out.sha1 ??= s1[1];
  }
  return out;
}

/** Where `resolved` says a package comes from. */
function sourceOf(resolved, name, version) {
  if (resolved == null || resolved === "") return { kind: "registry", host: null };
  const text = String(resolved);
  if (/^(?:git\+|git:|github:|gitlab:|bitbucket:)/.test(text)) {
    const hash = text.lastIndexOf("#");
    return { kind: "git", url: hash < 0 ? text : text.slice(0, hash), commit: hash < 0 ? "" : text.slice(hash + 1) };
  }
  if (/^(?:file|link):/.test(text)) return { kind: "path", path: text.replace(/^(?:file|link):/, "") };
  let url;
  try {
    url = new URL(text);
  } catch {
    return { kind: "path", path: text };
  }
  if (url.protocol !== "https:" || url.username || url.password) return { kind: "insecure", url: text };
  const tarball = `/${name}/-/${shortName(name)}-${version}.tgz`;
  if (decodeURIComponent(url.pathname).endsWith(tarball) && !url.search && !url.hash) {
    return { kind: "registry", host: url.host.toLowerCase() };
  }
  return { kind: "url", host: url.host.toLowerCase(), url: text };
}

/**
 * A package-lock.json, version 2 or 3. Returns its `packages` as
 * [{ path, name, version, resolved, integrity, link, workspace, bundled,
 * optional, dev, scripts, os, cpu, libc }], the root left out. Throws on
 * anything that is not such a lockfile.
 */
export function parseNpmLockfile(text) {
  let lock;
  try {
    lock = JSON.parse(String(text ?? ""));
  } catch (e) {
    throw new Error(`not JSON: ${e.message}`);
  }
  if (!lock || typeof lock !== "object" || Array.isArray(lock)) throw new Error("not a package-lock.json");
  if (lock.lockfileVersion !== 2 && lock.lockfileVersion !== 3) {
    throw new Error(`lockfileVersion ${lock.lockfileVersion ?? "missing"}: only versions 2 and 3 record every package; run npm 7 or later once`);
  }
  const packages = lock.packages;
  if (!packages || typeof packages !== "object" || Array.isArray(packages)) throw new Error("no packages section");
  const keys = Object.keys(packages);
  if (keys.length > MAX_ENTRIES) throw new Error(`more than ${MAX_ENTRIES} packages`);
  const workspaces = new Set(keys.filter((k) => k !== "" && !k.includes("node_modules/")));
  const entries = [];
  for (const path of keys) {
    if (path === "") continue;
    const e = packages[path];
    if (!e || typeof e !== "object" || Array.isArray(e)) throw new Error(`${path}: not a package entry`);
    if (!PROJECT_PATH.test(path)) throw new Error(`${path}: not a path inside the project`);
    const workspace = workspaces.has(path);
    const name = workspace ? (e.name ?? path) : (e.name ?? nameFromPath(path));
    if (!workspace && !isValidName(name)) throw new Error(`${path}: ${name} is not a package name`);
    entries.push({
      path,
      name: String(name),
      version: e.version == null ? null : String(e.version),
      resolved: e.resolved == null ? null : String(e.resolved),
      integrity: e.integrity == null ? null : String(e.integrity),
      link: e.link === true,
      workspace,
      bundled: e.inBundle === true,
      optional: e.optional === true || e.devOptional === true,
      dev: e.dev === true,
      scripts: e.hasInstallScript === true,
      os: e.os ?? null,
      cpu: e.cpu ?? null,
      libc: e.libc ?? null,
    });
  }
  return { entries, workspaces };
}

/**
 * What the lockfile needs fetched for the sandbox, one row per distinct
 * tarball: [{ name, version, paths, source, url, host, commit, sha512, sha1,
 * pin, class, why, scripts, dev }]. `pin` says what the fetched file will be
 * checked against: "lockfile" (its sha512), "index" (the sha512 the row's
 * index publishes, under `lock_hashes: registry`) or "approval" (git and
 * URL: the sha512 of what is fetched, once approved). `scripts` is "none",
 * "allowed" (the row's allow_scripts) or "ask". `skipped` lists what is
 * left out and why. Red is a refusal, thrown.
 */
export function planNpmLockfile(parsed, { registry, platform = SANDBOX_PLATFORM }) {
  const lockHashes = registry.lock_hashes ?? "strict";
  const rowHosts = new Set([new URL(registry.index).host, ...(registry.file_hosts ?? [])]);
  const allowScripts = new Set(registry.allow_scripts ?? []);
  const plan = new Map();
  const skipped = [];

  for (const e of parsed.entries) {
    if (e.workspace) continue;
    if (e.link) {
      const target = String(e.resolved ?? "").replace(/^(?:file|link):/, "");
      if (!parsed.workspaces.has(target)) {
        throw refuse("lockfile_local_path", `${e.path} links to ${e.resolved || "nothing"}, which is not one of the project's workspaces`);
      }
      continue;
    }
    if (e.bundled) {
      skipped.push({ path: e.path, why: "bundled inside its parent's tarball" });
      continue;
    }
    if (!forPlatform(e, platform)) {
      if (e.optional) {
        skipped.push({ path: e.path, why: `optional, for another platform (${[e.os, e.cpu, e.libc].filter(Boolean).flat().join(", ")})` });
        continue;
      }
      throw refuse("lockfile_platform", `${e.path} is not optional and does not install on the sandbox (${platform.os}, ${platform.cpu}, ${platform.libc})`);
    }
    const label = `${e.name}@${e.version ?? "?"}`;
    const source = sourceOf(e.resolved, e.name, e.version);
    const hashes = integrityOf(e.integrity);
    let row;

    if (source.host && CREDENTIALED_HOSTS.has(source.host)) {
      throw refuse("lockfile_credentialed_registry", `${label} comes from ${source.host}, which needs a credential; the hop carries none`);
    } else if (source.kind === "path") {
      throw refuse("lockfile_local_path", `${e.path} comes from a local path (${e.resolved}); only the project's own workspaces are taken`);
    } else if (source.kind === "insecure") {
      throw refuse("lockfile_insecure_url", `${e.path} comes from ${e.resolved}: only https, without credentials`);
    } else if (source.kind === "git") {
      if (!COMMIT_RE.test(source.commit)) {
        throw refuse("lockfile_git_unpinned", `${e.path} comes from git (${source.url}) without a full commit`);
      }
      row = { source: "git", url: source.url, host: null, commit: source.commit, pin: "approval", class: "amber", why: `from git (${source.url} at ${source.commit.slice(0, 12)})` };
    } else if (source.kind === "url") {
      if (!rowHosts.has(source.host)) {
        throw refuse("lockfile_url_host", `${e.path} comes from ${source.host}, which the catalog's registry row does not name`);
      }
      row = { source: "url", url: source.url, host: source.host, commit: null, pin: hashes.sha512 ? "lockfile" : "approval", class: "amber", why: `a tarball by URL (${source.url})` };
    } else {
      if (!VERSION_RE.test(e.version ?? "")) throw refuse("lockfile_unpinned", `${e.path} has no exact version`);
      const elsewhere = source.host != null && !rowHosts.has(source.host);
      if (hashes.sha512) {
        row = {
          source: "registry",
          url: null,
          host: null,
          commit: null,
          pin: "lockfile",
          class: "green",
          why: elsewhere ? `pinned in the work's lockfile (recorded from ${source.host}; the same sha512 from the catalog's index)` : "pinned in the work's lockfile",
        };
      } else if (lockHashes === "registry") {
        const missing = hashes.sha1 ? "only a sha1" : elsewhere ? `recorded from ${source.host} with no hash` : "no hash";
        row = { source: "registry", url: null, host: null, commit: null, pin: "index", class: "green", why: `the lockfile gives ${missing}; pinned to the sha512 the catalog's index publishes` };
      } else {
        const missing = hashes.sha1 ? "only a sha1" : "no sha512";
        throw refuse("lockfile_hash_missing", `${label} has ${missing} in the work's lockfile, and the catalog's registry row takes only sha512 pins (lock_hashes: strict)`);
      }
    }

    const key = `${e.name}@${e.version} ${row.source} ${row.url ?? ""}${row.commit ?? ""} ${hashes.sha512 ?? ""}`;
    const have = plan.get(key);
    if (have) {
      have.paths.push(e.path);
      have.dev &&= e.dev;
      continue;
    }
    plan.set(key, {
      name: e.name,
      version: e.version,
      paths: [e.path],
      ...row,
      sha512: hashes.sha512,
      sha1: hashes.sha1,
      scripts: !e.scripts ? "none" : allowScripts.has(e.name) ? "allowed" : "ask",
      dev: e.dev,
    });
  }
  return { packages: [...plan.values()], skipped };
}

/** A registry package's tarball on the row's index (which ends in /). */
export const tarballUrl = (index, name, version) => `${index}${name}/-/${shortName(name)}-${version}.tgz`;

/** A package's metadata document on the row's index. */
export const documentUrl = (index, name) => `${index}${name.replace("/", "%2f")}`;

/**
 * The lockfile the sandbox's npm ci reads: the work's own, with every planned
 * path given the tarball URL it was fetched from and the sha512 it was checked
 * against, so npm finds each one in its cache by that digest. `got` maps a
 * planned package to { url, sha512 }.
 */
export function pinnedLockfile(text, packages, got) {
  const lock = JSON.parse(text);
  let changed = 0;
  for (const p of packages) {
    const g = got(p);
    for (const path of p.paths) {
      const e = lock.packages[path];
      const integrity = `sha512-${g.sha512}`;
      if (e.resolved !== g.url || e.integrity !== integrity) changed++;
      e.resolved = g.url;
      e.integrity = integrity;
    }
  }
  return { text: `${JSON.stringify(lock, null, 2)}\n`, changed };
}

/**
 * What an offline npm ci stopped on, from its output: { documents, other },
 * documents being the row index's metadata documents (by package name), other
 * every URL that is not one (a tarball means the plan was not enough).
 */
export function wantedFrom(output, index) {
  const urls = [...new Set([...String(output ?? "").matchAll(/request to (\S+) failed: cache mode is 'only-if-cached'/g)].map((m) => m[1]))];
  const documents = [];
  const other = [];
  for (const url of urls) {
    const rest = url.startsWith(index) ? url.slice(index.length) : null;
    let name = null;
    try {
      name = rest == null ? null : decodeURIComponent(rest);
    } catch {
      // not a document
    }
    if (name && isValidName(name) && documentUrl(index, name) === url.replace(/%2F/g, "%2f")) documents.push({ name, url });
    else other.push(url);
  }
  return { documents, other };
}
