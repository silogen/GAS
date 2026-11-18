// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Which harness releases may run, whatever the harness. A harness is known by
// an adapter: how its version reads (`claude --version`) and how its model
// calls name it (the User-Agent), each as its captures show
// (stack/harness/captures). stack/harness/releases.json, pinned by its
// sibling releases.digest, says per harness which release is pinned and which
// others a qualification record passed (stack/scripts/qualify_harness_release.sh).
// The gateway places every model call by its User-Agent:
//
//   pinned        the release the launch flags were measured on: as before.
//   qualified     a release whose record passed. It runs only while the gateway
//                 refuses ungoverned tools (GAS_UNGOVERNED_TOOLS=refuse): then
//                 the model is offered nothing but the gateway's tools and the
//                 harness's bookkeeping, whatever the release adds, and a call
//                 to anything else stops the session's model calls.
//   unqualified   a known harness at a release no record passed.
//   other_harness a User-Agent an adapter knows, for a harness other than the
//                 one the operator named (GAS_HARNESS).
//   unidentified  a User-Agent no adapter knows. Copilot CLI's model calls
//                 carry its SDK's (Anthropic/JS, OpenAI/JS), not its own, so
//                 it has no adapter and is always this.
//
// GAS_HARNESS_QUALIFICATION=record (the default outside production) places and
// records each call; enforce (the default in production) also refuses a call
// that is neither the pinned release nor a qualified one behind refuse. The
// User-Agent is the harness's own word: this catches a release nobody
// qualified, not a harness that lies about itself, which is what refuse is for.

import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { harnessProfile } from "./harness_profile.js";
import { digestBytes, pinnedDigest, productionAbortIfDigestMismatch } from "./policy_digest.js";

/** Per harness: its version as its CLI prints it, and its model calls' User-Agent. */
export const HARNESS_ADAPTERS = Object.freeze({
  "claude-code": Object.freeze({
    versionOutput: /^(\d+\.\d+\.\d+) \(Claude Code\)/,
    userAgent: /^claude-cli\/(\d+\.\d+\.\d+)(?=[\s(]|$)/,
  }),
  // codex exec's (codex-0.166.0.json), the one GAS launches.
  codex: Object.freeze({
    versionOutput: /^codex-cli (\d+\.\d+\.\d+)$/,
    userAgent: /^codex_exec\/(\d+\.\d+\.\d+)(?=[\s(]|$)/,
  }),
  opencode: Object.freeze({
    versionOutput: /^(\d+\.\d+\.\d+)$/,
    userAgent: /^opencode\/(\d+\.\d+\.\d+)(?=[\s(]|$)/,
  }),
});

export const RELEASE_MODES = Object.freeze(["record", "enforce"]);
export const RELEASE_STATUSES = Object.freeze(["pinned", "qualified", "unqualified", "other_harness", "unidentified"]);

const VERSION = /^\d+\.\d+\.\d+$/;
const SHA256 = /^sha256:[0-9a-f]{64}$/;
const DEFAULT_RELEASES = resolve(dirname(fileURLToPath(import.meta.url)), "../harness/releases.json");

/** The harness and release a User-Agent names, or null. */
export function identifyHarness(userAgent) {
  const ua = String(userAgent ?? "").trim();
  for (const [name, adapter] of Object.entries(HARNESS_ADAPTERS)) {
    const m = adapter.userAgent.exec(ua);
    if (m) return { name, version: m[1] };
  }
  return null;
}

/** The release in a harness CLI's version output, or null. */
export function harnessVersion(name, output) {
  const m = HARNESS_ADAPTERS[name]?.versionOutput.exec(String(output ?? "").trim());
  return m ? m[1] : null;
}

/** GAS_HARNESS_QUALIFICATION: record or enforce; enforce by default in production. */
export function releaseMode(env = {}, { production = false } = {}) {
  const mode = String(env.GAS_HARNESS_QUALIFICATION ?? "").trim() || (production ? "enforce" : "record");
  if (!RELEASE_MODES.includes(mode)) throw new Error(`GAS_HARNESS_QUALIFICATION must be record or enforce, got ${mode}`);
  return mode;
}

/** GAS_HARNESS_QUALIFICATION_FILE, else stack/harness/releases.json. */
export function releasesPath(env = {}) {
  const p = String(env.GAS_HARNESS_QUALIFICATION_FILE ?? "").trim();
  return p ? resolve(p) : DEFAULT_RELEASES;
}

/** Validate a parsed releases.json: name -> { pinned, qualified[] }. Throws. */
export function releaseDefinitions(doc) {
  if (doc?.version !== 1 || !doc.harnesses || typeof doc.harnesses !== "object" || Array.isArray(doc.harnesses)) {
    throw new Error("harness releases: version 1 and a harnesses map are required");
  }
  const out = new Map();
  for (const [name, h] of Object.entries(doc.harnesses)) {
    if (!HARNESS_ADAPTERS[name]) throw new Error(`harness releases: no adapter for ${name}`);
    if (!h || typeof h !== "object" || Array.isArray(h)) throw new Error(`harness releases ${name}: must be a map`);
    if (h.pinned !== null && !VERSION.test(String(h.pinned))) throw new Error(`harness releases ${name}: pinned must be a release or null`);
    const qualified = h.qualified ?? [];
    if (!Array.isArray(qualified)) throw new Error(`harness releases ${name}: qualified must be a list`);
    const seen = new Set();
    for (const q of qualified) {
      if (!VERSION.test(String(q?.version))) throw new Error(`harness releases ${name}: a qualified entry needs a release`);
      if (seen.has(q.version)) throw new Error(`harness releases ${name}: ${q.version} is listed twice`);
      seen.add(q.version);
      const record = String(q.record ?? "");
      if (!record || isAbsolute(record) || normalize(record).split(/[\\/]/).includes("..")) {
        throw new Error(`harness releases ${name}@${q.version}: record must be a path inside the releases folder`);
      }
      if (!SHA256.test(String(q.sha256))) throw new Error(`harness releases ${name}@${q.version}: sha256 must be sha256:<hex>`);
    }
    out.set(name, { pinned: h.pinned, qualified: qualified.map((q) => ({ version: q.version, record: q.record, sha256: q.sha256 })) });
  }
  return out;
}

/** A qualification record's bytes say it passed, for this harness at this release. */
function recordPasses(bytes, name, version) {
  try {
    const r = JSON.parse(bytes.toString("utf8"));
    return r?.harness === name && r?.release === version && r?.result === "pass";
  } catch {
    return false;
  }
}

/**
 * A file read once, through one descriptor, so the bytes checked against a pin
 * are the bytes parsed: { bytes }, { missing }, or { error }. A link at the
 * path is refused where the platform can (O_NOFOLLOW); only a regular file is read.
 */
export function readOnce(path) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  } catch (e) {
    return e.code === "ENOENT" ? { missing: true } : { error: e.code || String(e.message) };
  }
  try {
    if (!fstatSync(fd).isFile()) return { error: "not a regular file" };
    return { bytes: readFileSync(fd) };
  } catch (e) {
    return { error: e.code || String(e.message) };
  } finally {
    closeSync(fd);
  }
}

/**
 * The releases at `path`, checked against their pin (releases.digest beside
 * it; required when `required`), each qualified entry against its record's
 * digest. Each file is read once (`read`), and what is parsed is what was
 * checked. An entry whose record is missing, changed or did not pass is
 * dropped. { ok, reason, harnesses, digest, dropped }.
 */
export function loadReleases(path, { required = false, read = readOnce } = {}) {
  const none = { harnesses: new Map(), dropped: [] };
  const file = read(path);
  if (file.missing) return { ok: false, reason: "releases_missing", digest: null, ...none };
  if (!file.bytes) return { ok: false, reason: "releases_unreadable", error: file.error, digest: null, ...none };
  const digest = digestBytes(file.bytes);
  const pin = productionAbortIfDigestMismatch({
    actualDigest: digest,
    expectedDigest: pinnedDigest(path.replace(/\.json$/, ".digest")),
    required,
  });
  if (pin.abort) return { ok: false, reason: `releases_${pin.reason}`, digest, ...none };
  let harnesses;
  try {
    harnesses = releaseDefinitions(JSON.parse(file.bytes.toString("utf8")));
  } catch (e) {
    return { ok: false, reason: "releases_invalid", error: e.message, digest, ...none };
  }
  const dropped = [];
  for (const [name, h] of harnesses) {
    h.qualified = h.qualified.filter((q) => {
      const record = read(join(dirname(path), q.record));
      const ok = Boolean(record.bytes) && digestBytes(record.bytes) === q.sha256 && recordPasses(record.bytes, name, q.version);
      if (!ok) dropped.push(`${name}@${q.version}`);
      return ok;
    });
  }
  return { ok: true, reason: "ok", harnesses, digest, dropped };
}

/** Where a harness at a release stands in `registry`, for the harness the
 *  operator named (`expected`; any, when null). */
export function classifyRelease(registry, who, expected = null) {
  if (!who) return { status: "unidentified", harness: null, version: null, pinned: null };
  const h = registry?.harnesses?.get(who.name);
  const base = { harness: who.name, version: who.version, pinned: h?.pinned ?? null };
  if (expected && who.name !== expected) return { ...base, pinned: registry?.harnesses?.get(expected)?.pinned ?? null, status: "other_harness" };
  if (h && h.pinned === who.version) return { ...base, status: "pinned" };
  if (h?.qualified.some((q) => q.version === who.version)) return { ...base, status: "qualified" };
  return { ...base, status: "unqualified" };
}

/** Whether a call from `release` goes on. `refuse`: GAS_UNGOVERNED_TOOLS=refuse is in force. */
export function releaseDecision(release, { mode, refuse }) {
  if (mode !== "enforce" || release.status === "pinned") return { allow: true, reason: null };
  if (release.status === "qualified") return refuse ? { allow: true, reason: null } : { allow: false, reason: "qualified_needs_refuse" };
  return { allow: false, reason: release.status };
}

const clip = (s, n) => (String(s).length > n ? `${String(s).slice(0, n)}…` : String(s));

/** What the harness is told when GAS refuses its call. `expected`: the
 *  harness the operator named. */
export function refusalMessage(release, reason, expected = null) {
  const who = release.harness ? `${release.harness} ${release.version}` : "this harness";
  const pinned = release.pinned ? ` (${release.pinned})` : "";
  if (reason === "qualified_needs_refuse") {
    return `GAS refused this model call: ${who} is not the pinned release${pinned}, and a qualified release runs only while the gateway refuses ungoverned tools (GAS_UNGOVERNED_TOOLS=refuse).`;
  }
  if (reason === "unqualified") {
    return `GAS refused this model call: ${who} is neither the pinned release${pinned} nor qualified (stack/harness/releases.json).`;
  }
  if (reason === "other_harness") {
    return `GAS refused this model call: its User-Agent names ${who}, and this gateway runs ${expected ?? "another harness"} (GAS_HARNESS).`;
  }
  if (reason === "unidentified" && expected && !HARNESS_ADAPTERS[expected]) {
    return `GAS refused this model call: GAS cannot tell ${expected}'s release from its model calls, and GAS_HARNESS_QUALIFICATION=enforce runs only a known harness's pinned or qualified release.`;
  }
  if (reason === "unidentified") {
    return "GAS refused this model call: its User-Agent names no harness GAS knows, and GAS_HARNESS_QUALIFICATION=enforce runs only a known harness's pinned or qualified release.";
  }
  return `GAS refused this model call: the harness releases file cannot be used (${clip(reason, 64)}).`;
}

/**
 * The gateway's check, made once per User-Agent: { mode, digest, reason,
 * harness, check(userAgent) -> { release, allow, reason } }, for the harness
 * GAS_HARNESS names. Under enforce a registry that cannot be used (missing,
 * unpinned, changed, invalid) refuses every call.
 */
export function createReleaseGate(env = {}, { production = false, refuse = false } = {}) {
  const mode = releaseMode(env, { production });
  const harness = harnessProfile(env).id;
  const registry = loadReleases(releasesPath(env), { required: mode === "enforce" });
  const seen = new Map();
  return {
    mode,
    digest: registry.digest,
    reason: registry.reason,
    dropped: registry.dropped,
    harness,
    check(userAgent) {
      const key = String(userAgent ?? "");
      if (!seen.has(key)) {
        const release = classifyRelease(registry, identifyHarness(key), harness);
        const decision =
          registry.ok || mode !== "enforce" ? releaseDecision(release, { mode, refuse }) : { allow: false, reason: registry.reason };
        if (seen.size >= 64) seen.clear();
        seen.set(key, { release, ...decision });
      }
      return seen.get(key);
    },
  };
}
