// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Containment of outside MCP servers (GAS_MCP_SERVERS). A stdio server runs
// under the launcher (mcp_launcher/launcherd.mjs) as its own account,
// gas-mcp-<name>, under its own AXIS policy and in its own cgroup: read-only
// the system directories and its install and runtime (`read`), writable only
// its state folder, no network unless the entry names `hosts`, which it then
// reaches only through AXIS's proxy. This is what the gateway, the installer
// and the launcher agree on: the entry's containment fields, what a server
// may not overlap, its limits and the entry's digest.
//
// Paths are POSIX: only Linux contains a stdio server.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, posix } from "node:path";
import { parse as parseYaml } from "yaml";

import { defaultCatalogPath } from "./catalog.js";
import { policyDir } from "./envelope_policy.js";
import { digestFile, pinnedDigest, productionAbortIfDigestMismatch } from "./policy_digest.js";

export const ACCOUNT_PREFIX = "gas-mcp-";
/** Linux account names stop at 32 characters; the prefix takes 8. */
export const MAX_CONTAINED_NAME = 24;
export const STATE_ROOT = "/var/lib/gas-mcp";
export const RUN_ROOT = "/run/gas-mcp";
export const BASE_POLICY = "axis-policy-outside-mcp";
export const LIMITS_FILE = "outside-mcp-limits";
/** What the base policy grants read-only; a command must live under these or `read`. */
export const SYSTEM_DIRS = ["/usr", "/lib", "/lib64", "/bin"];

const MAX_READ = 32;
const MAX_HOSTS = 16;
const LIMIT_KEYS = ["tasks", "memory_mb", "cpus"];
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
/** Set by the launcher (HOME, TMPDIR, USER) or by AXIS's proxy (the proxy variables). */
const RESERVED_ENV = new Set(["HOME", "TMPDIR", "USER", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"]);

/** GAS's own directories on an installed host, and what no server may read. */
export const SYSTEM_PROTECTED = [
  "/etc/gas",
  "/etc/gas-mcp",
  "/var/lib/gas",
  "/var/lib/gas-broker",
  "/var/lib/gas-sandbox",
  "/var/lib/gas-audit",
  "/var/lib/gas-policy",
  STATE_ROOT,
  "/run/gas-broker",
  "/run/gas-approver",
  "/run/gas-sandbox",
  "/run/gas-cred",
  RUN_ROOT,
  "/proc",
  "/sys",
  "/dev",
  "/boot",
  "/root",
];

export const accountFor = (name) => `${ACCOUNT_PREFIX}${name}`;

const clean = (p) => {
  const n = posix.normalize(p);
  return n.length > 1 ? n.replace(/\/+$/, "") : n;
};

/** Whether two absolute POSIX paths are the same, or one holds the other. */
export function overlaps(a, b) {
  const x = clean(a);
  const y = clean(b);
  if (x === "/" || y === "/") return true;
  return x === y || x.startsWith(`${y}/`) || y.startsWith(`${x}/`);
}

/**
 * The paths a server's grants may not overlap, from this gateway's settings:
 * the ledger's folder (the ledger, its wallet, fallback, log, composed
 * policies and, by default, the state tree), the state root, the workspace,
 * the catalog, every setting that names a file, socket or folder, the
 * server list itself when it is a file, the user's home, and GAS's system
 * directories.
 */
export function protectedPaths(env = process.env, { home = homedir(), cwd = process.cwd() } = {}) {
  const out = new Set(SYSTEM_PROTECTED);
  const add = (p) => {
    const s = String(p ?? "").trim();
    if (s && !s.includes(":") && !s.includes("\0")) out.add(clean(posix.resolve(cwd, s)));
  };
  add(posix.dirname(posix.resolve(cwd, String(env.AUDIT_DB || "./audit.db"))));
  const catalog = String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath();
  add(catalog);
  add(catalog.replace(/\.json$/i, ".digest"));
  for (const [key, value] of Object.entries(env)) {
    if (/(_FILE|_SOCK|_SOCKET|_DB|_DIR|_ROOT|_HOME|_WORKSPACE|_WALLET|_FALLBACK|_CATALOG)$/.test(key)) add(value);
  }
  if (env.GATEWAY_LOG && String(env.GATEWAY_LOG).trim() !== "off") add(env.GATEWAY_LOG);
  const servers = String(env.GAS_MCP_SERVERS ?? "").trim();
  if (servers && !servers.startsWith("[")) add(servers);
  if (home) add(home);
  return [...out];
}

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const DNS_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;

function refusedIpv4(octets) {
  const [a, b] = octets;
  if (a === 0 || a === 127) return "a loopback or unspecified address";
  if (a === 169 && b === 254) return "a link-local address";
  if (a >= 224) return "a multicast or reserved address";
  return null;
}

function refusedIpv6(addr) {
  const a = addr.toLowerCase();
  if (a === "::" || a === "::1") return "a loopback or unspecified address";
  if (/^fe[89ab]/.test(a)) return "a link-local address";
  if (a.startsWith("ff")) return "a multicast address";
  const mapped = a.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) {
    const m = mapped[1].match(IPV4_RE);
    return m ? refusedIpv4(m.slice(1, 5).map(Number)) : null;
  }
  return null;
}

/**
 * One `hosts` item, "host:port" or "[v6]:port": { host, port } or { problem }.
 * A name AXIS's proxy resolves itself, and refuses when it resolves to a
 * private address; an address literal is taken as given, so loopback and
 * link-local ones (this machine's services, the metadata address) are refused
 * here.
 */
export function parseHost(item) {
  const s = String(item ?? "").trim();
  const m = s.match(/^\[([0-9a-fA-F:.]+)\]:(\d{1,5})$/) || s.match(/^([^:[\]]+):(\d{1,5})$/);
  if (!m) return { problem: `${JSON.stringify(s)} is not host:port` };
  const port = Number(m[2]);
  if (!(port >= 1 && port <= 65535)) return { problem: `${s}: port must be 1 to 65535` };
  const host = m[1].toLowerCase();
  if (s.startsWith("[")) {
    const why = refusedIpv6(host);
    return why ? { problem: `${s} is ${why}` } : { host, port };
  }
  const v4 = host.match(IPV4_RE);
  if (v4) {
    const octets = v4.slice(1, 5).map(Number);
    if (octets.some((o) => o > 255)) return { problem: `${s} is not an address` };
    const why = refusedIpv4(octets);
    return why ? { problem: `${s} is ${why}` } : { host, port };
  }
  if (!DNS_RE.test(host)) return { problem: `${s}: not a host name` };
  if (host === "localhost" || host.endsWith(".localhost")) return { problem: `${s} is this machine` };
  return { host, port };
}

/**
 * The containment fields of a raw GAS_MCP_SERVERS entry, checked for shape:
 * throws on a type error, as for the other fields. HTTP servers take none.
 */
export function containmentFields(s, i, name) {
  const where = `GAS_MCP_SERVERS[${i}] (${name})`;
  const listOf = (key) => {
    const v = s?.[key];
    if (v === undefined) return [];
    if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new Error(`${where}: ${key} must be a list of strings`);
    return [...v];
  };
  if (s.url) {
    for (const key of ["contain", "read", "hosts", "limits", "env", "cwd", "args"]) {
      if (s[key] !== undefined) throw new Error(`${where}: ${key} is for stdio servers only`);
    }
    return null;
  }
  for (const key of ["auth", "oauth"]) {
    if (s[key] !== undefined) throw new Error(`${where}: ${key} is for HTTP servers only`);
  }
  if (s.contain !== undefined && typeof s.contain !== "boolean") throw new Error(`${where}: contain must be true or false`);
  const limits = s.limits ?? null;
  if (limits !== null) {
    if (typeof limits !== "object" || Array.isArray(limits)) throw new Error(`${where}: limits must be an object`);
    for (const [k, v] of Object.entries(limits)) {
      if (!LIMIT_KEYS.includes(k)) throw new Error(`${where}: limits has no ${k} (only ${LIMIT_KEYS.join(", ")})`);
      if (typeof v !== "number") throw new Error(`${where}: limits.${k} must be a number`);
    }
  }
  return { contain: s.contain !== false, read: listOf("read"), hosts: listOf("hosts"), limits };
}

/**
 * A raw stdio entry as the gateway, the production check and the installer
 * all read it, so each computes the same entryDigest. Throws on a shape error.
 */
export function stdioEntryOf(s, i = 0) {
  const name = String(s?.name ?? "");
  const held = containmentFields(s, i, name);
  return {
    name,
    command: s.command ? String(s.command) : null,
    args: Array.isArray(s.args) ? s.args.map(String) : [],
    env: s.env && typeof s.env === "object" ? s.env : null,
    cwd: s.cwd ? String(s.cwd) : null,
    contain: held.contain,
    read: held.read,
    hosts: held.hosts,
    limits: held.limits,
  };
}

/** GAS_MCP_SERVERS as a list: its JSON, or the file it names. Throws. */
export function readServerList(env = process.env) {
  const raw = String(env.GAS_MCP_SERVERS ?? "").trim();
  if (!raw) return [];
  const list = JSON.parse(raw.startsWith("[") ? raw : readFileSync(raw, "utf8"));
  if (!Array.isArray(list)) throw new Error("GAS_MCP_SERVERS must be a JSON list");
  return list;
}

/** For the production profile: why GAS_MCP_SERVERS's stdio entries cannot all run contained here. */
export function productionOutsideReasons(env = process.env, { platform = process.platform, home, cwd } = {}) {
  let list;
  try {
    list = readServerList(env);
  } catch (e) {
    return [`GAS_MCP_SERVERS: ${e.message}`];
  }
  const reasons = [];
  list.forEach((s, i) => {
    if (!s || typeof s !== "object" || !s.command || s.url) return;
    let entry;
    try {
      entry = stdioEntryOf(s, i);
    } catch (e) {
      reasons.push(e.message);
      return;
    }
    if (!entry.contain) {
      reasons.push(`GAS_MCP_SERVERS ${entry.name}: contain is false; production runs every stdio server contained`);
      return;
    }
    const how = stdioContainment(entry, env, { platform, home, cwd });
    if (how.mode === "refused") reasons.push(`GAS_MCP_SERVERS ${entry.name} cannot be contained: ${how.problems.join("; ")}`);
  });
  return reasons;
}

/**
 * Resource limits for outside servers (outside-mcp-limits.yaml beside the
 * envelope policies), checked against its pin (the sibling .digest,
 * required). { ok, reason, defaults, max, digest }.
 */
export function loadOutsideLimits(dir) {
  const path = join(dir, `${LIMITS_FILE}.yaml`);
  if (!existsSync(path)) return { ok: false, reason: "outside_limits_missing", defaults: null, max: null, digest: null };
  const actual = digestFile(path);
  const pin = productionAbortIfDigestMismatch({
    actualDigest: actual,
    expectedDigest: pinnedDigest(join(dir, `${LIMITS_FILE}.digest`)),
    required: true,
  });
  if (pin.abort) return { ok: false, reason: `outside_limits_${pin.reason}`, defaults: null, max: null, digest: actual };
  try {
    const doc = parseYaml(readFileSync(path, "utf8"));
    if (doc?.version !== 1) throw new Error("version 1 is required");
    const set = (name) => {
      const v = doc[name];
      if (!v || typeof v !== "object" || Object.keys(v).sort().join() !== [...LIMIT_KEYS].sort().join()) {
        throw new Error(`${name} needs exactly ${LIMIT_KEYS.join(", ")}`);
      }
      if (!Number.isInteger(v.tasks) || v.tasks < 1) throw new Error(`${name}.tasks must be a positive integer`);
      if (!Number.isInteger(v.memory_mb) || v.memory_mb < 1) throw new Error(`${name}.memory_mb must be a positive integer`);
      if (typeof v.cpus !== "number" || !(v.cpus > 0)) throw new Error(`${name}.cpus must be positive`);
      return { tasks: v.tasks, memory_mb: v.memory_mb, cpus: v.cpus };
    };
    const defaults = set("default");
    const max = set("max");
    for (const k of LIMIT_KEYS) {
      if (defaults[k] > max[k]) throw new Error(`default.${k} is above max.${k}`);
    }
    return { ok: true, reason: "ok", defaults, max, digest: actual };
  } catch (e) {
    return { ok: false, reason: "outside_limits_invalid", error: e.message, defaults: null, max: null, digest: actual };
  }
}

/** The entry's limits over the defaults: { limits } or { problems }. */
export function effectiveLimits(entryLimits, loaded) {
  if (!loaded?.ok) return { problems: [`the limits file: ${loaded?.reason ?? "missing"}${loaded?.error ? ` (${loaded.error})` : ""}`] };
  const limits = { ...loaded.defaults };
  const problems = [];
  for (const [k, v] of Object.entries(entryLimits ?? {})) {
    const whole = k === "cpus" ? v > 0 : Number.isInteger(v) && v >= 1;
    if (!whole) problems.push(`limits.${k} must be ${k === "cpus" ? "positive" : "a positive integer"}`);
    else if (v > loaded.max[k]) problems.push(`limits.${k} ${v} is above the maximum, ${loaded.max[k]}`);
    else limits[k] = v;
  }
  return problems.length ? { problems } : { limits };
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value ?? null);
}

/** What runs, and how it is held: the gateway sends it, the launcher must have been installed with it. */
export function entryDigest(entry) {
  const env = Object.fromEntries(Object.entries(entry.env ?? {}).map(([k, v]) => [k, String(v)]));
  const text = canonical({
    name: entry.name,
    command: entry.command,
    args: entry.args ?? [],
    env,
    read: entry.read ?? [],
    hosts: entry.hosts ?? [],
    limits: entry.limits ?? null,
  });
  return `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
}

/**
 * Why a stdio entry cannot be contained here, as plain sentences (none when
 * it can): the shape AXIS and the launcher need, and no grant over `protect`.
 * `limits` is the loaded limits file.
 */
export function containmentProblems(entry, { protect = [], limits = null, platform = process.platform } = {}) {
  const problems = [];
  if (platform !== "linux") problems.push("only Linux contains a stdio server");
  if (entry.name.length > MAX_CONTAINED_NAME) {
    problems.push(`its name is longer than ${MAX_CONTAINED_NAME} characters (its account is ${ACCOUNT_PREFIX}<name>)`);
  }
  if (entry.cwd) problems.push("cwd: a contained server runs in its state folder");
  const grants = [];
  for (const p of entry.read ?? []) {
    if (!p.startsWith("/") || p.includes("\0") || clean(p) !== p) {
      problems.push(`read: ${JSON.stringify(p)} must be an absolute, normalized path`);
      continue;
    }
    grants.push(p);
  }
  if ((entry.read ?? []).length > MAX_READ) problems.push(`read: at most ${MAX_READ} paths`);
  const command = String(entry.command ?? "");
  if (!command.startsWith("/") || clean(command) !== command) {
    problems.push("command must be an absolute, normalized path");
  } else if (![...SYSTEM_DIRS, ...grants].some((d) => command === d || command.startsWith(`${clean(d)}/`))) {
    problems.push("its command is not under its read paths or the system directories");
  }
  for (const g of grants) {
    const hit = protect.find((p) => overlaps(g, p));
    if (hit) problems.push(`read: ${g} overlaps ${hit}, which a server may not see`);
  }
  for (const key of Object.keys(entry.env ?? {})) {
    if (!ENV_KEY_RE.test(key)) problems.push(`env: ${JSON.stringify(key)} is not a variable name`);
    else if (RESERVED_ENV.has(key.toUpperCase())) problems.push(`env: ${key} is set by GAS, not the entry`);
  }
  if ((entry.hosts ?? []).length > MAX_HOSTS) problems.push(`hosts: at most ${MAX_HOSTS}`);
  for (const h of entry.hosts ?? []) {
    const p = parseHost(h);
    if (p.problem) problems.push(`hosts: ${p.problem}`);
  }
  const lim = effectiveLimits(entry.limits, limits);
  if (lim.problems) problems.push(...lim.problems);
  return problems;
}

/** Normalized hosts for AXIS's endpoints: [{ host, port }]. */
export function endpointsOf(entry) {
  return (entry.hosts ?? []).map(parseHost).filter((h) => !h.problem);
}

/**
 * How a stdio entry runs here: { mode: "launcher", limits, digest } when it
 * is contained, { mode: "none" } when it says contain: false, or
 * { mode: "refused", problems } when it cannot be contained.
 */
export function stdioContainment(entry, env = process.env, { platform = process.platform, home, cwd, limits } = {}) {
  if (entry.contain === false) return { mode: "none" };
  const loaded = limits ?? loadOutsideLimits(policyDir(env));
  const problems = containmentProblems(entry, {
    protect: protectedPaths(env, { home, cwd }),
    limits: loaded,
    platform,
  });
  if (!String(env.GAS_MCP_LAUNCHER_SOCKET ?? "").trim()) problems.push("no launcher: GAS_MCP_LAUNCHER_SOCKET is not set");
  else if (!String(env.GAS_MCP_LAUNCHER_TOKEN_FILE ?? "").trim()) problems.push("no launcher token: GAS_MCP_LAUNCHER_TOKEN_FILE is not set");
  if (problems.length) return { mode: "refused", problems };
  return { mode: "launcher", limits: effectiveLimits(entry.limits, loaded).limits, digest: entryDigest(entry) };
}
