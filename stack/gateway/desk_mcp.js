// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A desk user's own outside MCP servers (P2-2, issue 117).
//
// The installed list, GAS_MCP_SERVERS, is root's: /etc/gas/mcp-servers.json,
// and a gateway restart, which is what used to reload it, ends the session.
// A desk user adds an HTTPS server through the session door instead, and the
// running gateway offers it on its tool list as <name>__<tool>. It is not a
// catalog row and grants no envelope.
//
// What a desk server is:
//   - the uid that started the session adds it, never root or another account;
//   - https only, and not this machine: no loopback, link-local, unspecified,
//     multicast or reserved address, and none of this host's own interface
//     addresses. A private address (10/8, 172.16/12, 192.168/16, 100.64/10,
//     fc00::/7) only for an origin on the operator's allowlist. Every address
//     a name resolves to is checked, IPv4 inside IPv6 too, when it is added
//     and again on every connection, which goes to the address checked;
//   - untrusted: never marked trusted, never a person's sign-in, never a
//     command (containing one needs an account and a policy, which root
//     writes). Its results are outside content, and a tainted session cannot
//     call it (gateway/outside_mcp.js);
//   - its headers are names here. The values are in the credential proxy
//     (shared/desk_secrets.js), and the gateway gets them one request at a
//     time;
//   - at most MAX_DESK per uid, names unique against that uid's list and the
//     operator's. A change is a remove and an add.
//
// Before the session starts, an added server waits and is connected with the
// operator's when it starts, its tools screened as theirs are. An add during
// the session (mid-session) is allowed only while all of these hold, checked
// when it is asked and again just before its tools are offered:
//   - the session was never tainted (a cleared taint counts: "ever tainted in
//     this session"), so no tool result from outside, nor one a check flagged
//     or could not read, has reached the model;
//   - no network egress has occurred in this session: no lease it bound named
//     egress;
//   - GAS_DESK_MCP_ORIGINS, the operator's allowlist, is set and the origin is
//     on it;
//   - DefenseClaw answered for the entry (its name, host and header names)
//     and for each tool's name, description and schema, and found nothing. No
//     answer, a fail-open "unavailable", or no consult at all refuses it.
// The same in both profiles: a dev gateway without DefenseClaw or an
// allowlist takes desk servers for the next start, not mid-session.
//
// GAS_DESK_MCP_ORIGINS: comma- or space-separated entries, each `host`,
// `host:port` or `*.domain[:port]`. The scheme is always https; the port is
// 443 unless the entry names one. `*.example.com` matches one or more labels
// under example.com, on label boundaries, and not example.com itself. Hosts
// are compared lowercased, as punycode, without a trailing dot. An IP address
// matches only when listed exactly.
//
// Every add, remove and refusal is an axis.desk_mcp row.

import { lookup as dnsLookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import { chmodSync, closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { BlockList, isIP } from "node:net";
import { networkInterfaces } from "node:os";
import { dirname } from "node:path";
import { Readable } from "node:stream";

import { headerNamesOf } from "../shared/desk_secrets.js";
import { WITHHOLD_CLASSES, ingressDigest } from "../shared/ingress.js";
import { SERVER_NAME_RE } from "../shared/person_auth.js";

export const MAX_DESK = 16;
const MAX_URL = 2048;
const LOOKUP_MS = 5_000;
const OPERATOR_FIELDS = {
  command: "a command is an operator install: containing it needs an account and a policy, which root writes. A desk adds an https server",
  args: "args is for a contained command, which is an operator install",
  env: "env is for a contained command, which is an operator install",
  cwd: "cwd is for a contained command, which is an operator install",
  read: "read is for a contained command, which is an operator install",
  hosts: "hosts is for a contained command, which is an operator install",
  limits: "limits is for a contained command, which is an operator install",
  contain: "contain is for a contained command, which is an operator install",
  auth: "a person's sign-in is an operator install",
  oauth: "a person's sign-in is an operator install",
};

const HERE4 = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["127.0.0.0", 8], ["169.254.0.0", 16], ["224.0.0.0", 4], ["240.0.0.0", 4]]) HERE4.addSubnet(net, bits, "ipv4");
const HERE6 = new BlockList();
HERE6.addAddress("::", "ipv6");
HERE6.addAddress("::1", "ipv6");
HERE6.addSubnet("fe80::", 10, "ipv6");
HERE6.addSubnet("ff00::", 8, "ipv6");
const PRIVATE4 = new BlockList();
for (const [net, bits] of [["10.0.0.0", 8], ["172.16.0.0", 12], ["192.168.0.0", 16], ["100.64.0.0", 10], ["198.18.0.0", 15]]) PRIVATE4.addSubnet(net, bits, "ipv4");
const PRIVATE6 = new BlockList();
PRIVATE6.addSubnet("fc00::", 7, "ipv6");

export function deskError(code, message, status = 400) {
  const err = new Error(message);
  err.code = code;
  err.status = status;
  return err;
}

/** An IPv6 address's eight groups, or null. */
function groups6(addr) {
  let a = String(addr).toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const dotted = a.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const o = dotted[1].split(".").map(Number);
    if (o.some((x) => x > 255)) return null;
    a = `${a.slice(0, -dotted[1].length)}${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const halves = a.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  const all = [...head, ...Array(Math.max(0, fill)).fill("0"), ...tail];
  if (all.length !== 8 || all.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return all.map((g) => parseInt(g, 16));
}

/** The IPv4 address an IPv6 one carries (mapped, compatible or NAT64), or null. */
function embedded4(addr) {
  const g = groups6(addr);
  if (!g) return null;
  const v4 = () => `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) return g[5] === 0 && g[6] === 0 ? null : v4();
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4();
  return null;
}

function normalIp(addr) {
  const a = String(addr).replace(/^\[|\]$/g, "");
  const kind = isIP(a);
  if (kind === 4) return { v: 4, a };
  if (kind === 6) {
    const inner = embedded4(a);
    return inner ? { v: 4, a: inner } : { v: 6, a: a.toLowerCase() };
  }
  return null;
}

/** This host's own interface addresses, normalized. */
export function hostAddresses(read = networkInterfaces) {
  const out = new Set();
  for (const list of Object.values(read() ?? {})) {
    for (const i of list ?? []) {
      const n = normalIp(i.address);
      if (n) out.add(`${n.v}:${n.a}`);
    }
  }
  return out;
}

/**
 * Where an address is: "here" (this machine, or not a host: loopback,
 * unspecified, link-local, multicast, reserved, or one of this host's own
 * interface addresses), "private", "public", or "invalid".
 */
export function addressClass(addr, { interfaces = hostAddresses() } = {}) {
  const n = normalIp(addr);
  if (!n) return "invalid";
  if (interfaces.has(`${n.v}:${n.a}`)) return "here";
  if (n.v === 4) {
    if (HERE4.check(n.a, "ipv4")) return "here";
    return PRIVATE4.check(n.a, "ipv4") ? "private" : "public";
  }
  if (HERE6.check(n.a, "ipv6")) return "here";
  return PRIVATE6.check(n.a, "ipv6") ? "private" : "public";
}

/** Why the gateway may not connect to `addr` for a desk server, or null. */
export function addressProblem(addr, { allowPrivate = false, interfaces = hostAddresses() } = {}) {
  const c = addressClass(addr, { interfaces });
  if (c === "here" || c === "invalid") return "this_machine";
  if (c === "private" && !allowPrivate) return "private_not_allowed";
  return null;
}

function normalHost(host) {
  return String(host).toLowerCase().replace(/\.$/, "");
}

/** GAS_DESK_MCP_ORIGINS as entries. Throws on one that is not a host. */
export function parseOrigins(text) {
  const items = String(text ?? "").split(/[\s,]+/).filter(Boolean);
  return items.map((raw) => {
    const wildcard = raw.startsWith("*.");
    const rest = wildcard ? raw.slice(2) : raw;
    let u;
    try {
      u = new URL(`https://${rest}`);
    } catch {
      throw new Error(`GAS_DESK_MCP_ORIGINS: ${raw} is not a host`);
    }
    if (u.username || u.password || u.pathname !== "/" || u.search || u.hash) throw new Error(`GAS_DESK_MCP_ORIGINS: ${raw} is a host, not a URL`);
    const host = normalHost(u.hostname);
    if (!host || host.includes("*")) throw new Error(`GAS_DESK_MCP_ORIGINS: ${raw} is not a host`);
    if (wildcard && (isIP(host.replace(/^\[|\]$/g, "")) || !host.includes("."))) throw new Error(`GAS_DESK_MCP_ORIGINS: ${raw}: a wildcard is for a domain with at least two labels`);
    return { raw, wildcard, host, port: u.port || "443" };
  });
}

/** Whether `url` (a URL) is on the allowlist `origins` (parseOrigins). */
export function originAllowed(origins, url) {
  if (url.protocol !== "https:") return false;
  const host = normalHost(url.hostname);
  const port = url.port || "443";
  return origins.some((o) => o.port === port && (o.wildcard ? host.endsWith(`.${o.host}`) && host.length > o.host.length + 1 : host === o.host));
}

async function addressesOf(host, lookupAll, timeoutMs) {
  let timer;
  try {
    const rows = await Promise.race([
      lookupAll(host),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(deskError("unresolved", `${host} did not resolve within ${timeoutMs} ms`)), timeoutMs);
      }),
    ]);
    if (!Array.isArray(rows) || rows.length === 0) throw deskError("unresolved", `${host} did not resolve`);
    return rows.map((r) => r.address);
  } catch (e) {
    if (e?.code === "unresolved") throw e;
    throw deskError("unresolved", `${host} did not resolve`);
  } finally {
    clearTimeout(timer);
  }
}

export function dnsLookupAll(host) {
  return dnsLookup(host, { all: true, verbatim: true });
}

/** The entry's digest: its name, URL and header names. */
export function deskEntryDigest(entry) {
  return ingressDigest(JSON.stringify({ name: entry.name, url: entry.url, headers: entry.headerNames ?? [] }));
}

/** What DefenseClaw reads of an entry: never a header value. */
export function deskEntryText(entry) {
  return `MCP server ${entry.name}\nurl ${entry.url}\nheaders ${(entry.headerNames ?? []).join(" ") || "none"}`;
}

/**
 * One desk server, as the gateway's outside client takes it. Throws a
 * deskError. `lookupAll` resolves a name to [{ address, family }]; an address
 * literal is checked as given. `origins` is the operator's allowlist: when set,
 * the origin must be on it; a private address needs it.
 */
export async function checkDeskServer(
  raw,
  { operatorNames = new Set(), lookupAll = dnsLookupAll, origins = [], interfaces = hostAddresses(), lookupTimeoutMs = LOOKUP_MS } = {},
) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw deskError("bad_body", "a desk server is a JSON object with a name and an https url");
  for (const key of Object.keys(raw)) {
    if (key === "trusted") {
      throw deskError("cannot_be_trusted", "a desk server cannot be marked trusted: its results stay outside content, and a tainted session cannot call it");
    }
    if (OPERATOR_FIELDS[key]) throw deskError("operator_only", OPERATOR_FIELDS[key]);
    if (key !== "name" && key !== "url" && key !== "headers") throw deskError("unknown_field", `${key} is not a field of a desk server`);
  }
  const name = String(raw.name ?? "");
  if (!SERVER_NAME_RE.test(name)) throw deskError("bad_name", `name must match ${SERVER_NAME_RE}`);
  if (operatorNames instanceof Set ? operatorNames.has(name) : [...operatorNames].includes(name)) {
    throw deskError("operator_server", `${name} is an operator server; a desk user does not replace it`, 403);
  }
  const where = `desk server ${name}`;
  let headerNames;
  try {
    headerNames = headerNamesOf(raw.headers);
  } catch (e) {
    throw deskError(e.code ?? "bad_headers", `${where}: ${e.message}`);
  }
  const url = typeof raw.url === "string" ? raw.url : "";
  if (!url || url.length > MAX_URL) throw deskError("bad_url", `${where}: url must be an https URL`);
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw deskError("bad_url", `${where}: url is not a URL`);
  }
  if (parsed.username || parsed.password) throw deskError("bad_url", `${where}: url carries credentials; a header's value goes to the credential proxy`);
  if (parsed.protocol !== "https:") throw deskError("bad_url", `${where}: url must be https. A server on this machine is an operator install`);
  const host = normalHost(parsed.hostname);
  if (!host) throw deskError("bad_url", `${where}: url has no host`);
  if (host === "localhost" || host.endsWith(".localhost")) throw deskError("this_machine", `${where}: ${host} is this machine. A server here is an operator install`);
  const listed = origins.length ? originAllowed(origins, parsed) : false;
  if (origins.length && !listed) throw deskError("origin_not_allowed", `${where}: ${parsed.origin} is not on the operator's allowlist (GAS_DESK_MCP_ORIGINS)`, 403);
  const literal = normalIp(host);
  const found = literal ? [host.replace(/^\[|\]$/g, "")] : await addressesOf(host, lookupAll, lookupTimeoutMs);
  for (const a of found) {
    const problem = addressProblem(a, { allowPrivate: listed, interfaces });
    if (problem === "this_machine") throw deskError("this_machine", `${where}: ${host} is ${a}, which is this machine or not a host. A server here is an operator install`);
    if (problem) throw deskError("private_not_allowed", `${where}: ${host} is ${a}, a private address; only an origin on the operator's allowlist may be (GAS_DESK_MCP_ORIGINS)`, 403);
  }
  return {
    name,
    url: parsed.href,
    desk: true,
    headerNames,
    allowPrivate: listed,
    headers: null,
    trusted: false,
    auth: null,
    oauth: null,
    command: null,
    args: [],
    env: null,
    cwd: null,
    contain: null,
    read: [],
    hosts: [],
    limits: null,
  };
}

/**
 * fetch for a desk server's transport, over node:https: every address the
 * host resolves to is checked when the connection is made (addressProblem),
 * and the connection goes to one of those, so a name that changes its answer
 * after the add reaches nothing it should not. A redirect is an error when
 * the caller asks (guardedFetch does).
 */
export function pinnedFetch({ allowPrivate = false, lookupAll = dnsLookupAll, interfaces = () => hostAddresses(), request = httpsRequest } = {}) {
  return (input, init = {}) =>
    new Promise((resolve, reject) => {
      let u;
      try {
        u = new URL(typeof input === "string" ? input : input.url ?? String(input));
      } catch {
        reject(new Error("not a URL"));
        return;
      }
      if (u.protocol !== "https:") {
        reject(new Error(`${u.origin}: a desk server is https only`));
        return;
      }
      const host = u.hostname.replace(/^\[|\]$/g, "");
      const here = interfaces();
      if (isIP(host)) {
        const problem = addressProblem(host, { allowPrivate, interfaces: here });
        if (problem) {
          reject(new Error(`${host}: ${problem}`));
          return;
        }
      }
      const lookup = (hostname, opts, cb) => {
        lookupAll(hostname)
          .then((rows) => {
            if (!rows?.length) return cb(Object.assign(new Error(`${hostname} did not resolve`), { code: "ENOTFOUND" }));
            for (const r of rows) {
              const problem = addressProblem(r.address, { allowPrivate, interfaces: here });
              if (problem) return cb(Object.assign(new Error(`${hostname} is ${r.address}: ${problem}`), { code: "EDESKADDR" }));
            }
            if (opts?.all) return cb(null, rows.map((r) => ({ address: r.address, family: r.family })));
            return cb(null, rows[0].address, rows[0].family);
          })
          .catch((e) => cb(e));
      };
      const headers = {};
      new Headers(init.headers ?? {}).forEach((v, k) => {
        headers[k] = v;
      });
      const body = init.body;
      if (body != null && typeof body !== "string" && !(body instanceof Uint8Array)) {
        reject(new Error("a desk server's request body must be a string"));
        return;
      }
      if (body != null) headers["content-length"] = String(Buffer.byteLength(body));
      const req = request({
        protocol: "https:",
        hostname: host,
        port: u.port || 443,
        path: `${u.pathname}${u.search}`,
        method: init.method ?? "GET",
        headers,
        agent: false,
        lookup,
        ...(isIP(host) ? {} : { servername: host }),
      });
      const abort = () => req.destroy(Object.assign(new Error("aborted"), { name: "AbortError" }));
      if (init.signal) {
        if (init.signal.aborted) {
          abort();
        } else {
          init.signal.addEventListener("abort", abort, { once: true });
        }
      }
      req.on("error", reject);
      req.on("response", (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400 && init.redirect === "error") {
          res.resume();
          reject(new Error(`${u.origin} answered a redirect (${status}), which a desk server's client does not follow`));
          return;
        }
        const out = new Headers();
        for (let i = 0; i + 1 < res.rawHeaders.length; i += 2) out.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
        const empty = [204, 205, 304].includes(status) || (init.method ?? "GET").toUpperCase() === "HEAD";
        if (empty) res.resume();
        try {
          resolve(new Response(empty ? null : Readable.toWeb(res), { status, statusText: res.statusMessage ?? "", headers: out }));
        } catch (e) {
          res.resume();
          reject(e);
        }
      });
      req.end(body ?? undefined);
    });
}

/** A request to a desk server that went without its header values: `reason` is the credential proxy's. */
export class DeskSecretRefused extends Error {
  constructor(server, reason) {
    super(`${server}: its header values are not available (${reason})`);
    this.server = server;
    this.reason = reason;
  }
}

/**
 * fetch for a desk server with header names: each request asks
 * `headersFor({ server, url })` for the values and sets only the names the
 * entry declares, last. The values are held for that request only.
 */
export function deskFetch(entry, headersFor, base) {
  if (!entry.headerNames?.length) return base;
  return async (url, init = {}) => {
    const got = typeof headersFor === "function" ? await headersFor({ server: entry.name, url: entry.url }) : { ok: false, reason: "no_credential_proxy" };
    if (!got?.ok) throw new DeskSecretRefused(entry.name, got?.reason || "no_secret");
    const headers = new Headers(init.headers);
    for (const n of entry.headerNames) {
      const v = got.headers?.[n];
      if (typeof v !== "string" || !v) throw new DeskSecretRefused(entry.name, `secret_missing: ${n}`);
      headers.set(n, v);
    }
    return base(url, { ...init, headers });
  };
}

function uidKey(uid) {
  if (!Number.isInteger(uid) || uid < 0) throw deskError("bad_body", "the desk user's uid is missing");
  return String(uid);
}

function readRows(data, uid) {
  const raw = data?.byUid?.[uid];
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) throw deskError("desk_list_unreadable", "the desk server list is not a list", 500);
  return raw;
}

/** The gateway's per-uid list of names, URLs and header names. Missing is empty; broken is refused, not overwritten. */
export function createDeskStore({ file, max = MAX_DESK } = {}) {
  function load() {
    let text;
    try {
      text = readFileSync(file, "utf8");
    } catch (e) {
      if (e.code === "ENOENT") return { version: 2, byUid: {} };
      throw deskError("desk_list_unreadable", "the desk server list could not be read", 500);
    }
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      throw deskError("desk_list_unreadable", "the desk server list is not JSON", 500);
    }
    if (!data || typeof data !== "object" || Array.isArray(data) || data.version !== 2 || !data.byUid || typeof data.byUid !== "object" || Array.isArray(data.byUid)) {
      throw deskError("desk_list_unreadable", "the desk server list is not the gateway's file", 500);
    }
    return data;
  }

  // The list on disk is always a whole one, the old or the new: the new one is
  // written and synced beside it, then renamed over it, which replaces it in
  // one step. It is never unlinked first.
  function save(data) {
    const dir = dirname(file);
    mkdirSync(dir, { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    const fd = openSync(tmp, "w", 0o600);
    try {
      writeSync(fd, `${JSON.stringify(data, null, 2)}\n`);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      chmodSync(tmp, 0o600);
    } catch {
      /* mode is a Unix check */
    }
    try {
      renameSync(tmp, file);
    } catch (e) {
      try {
        unlinkSync(tmp);
      } catch {
        /* already gone */
      }
      throw e;
    }
    let dfd = null;
    try {
      dfd = openSync(dir, "r");
      fsyncSync(dfd);
    } catch {
      /* a directory is not opened or synced on Windows */
    } finally {
      if (dfd !== null) closeSync(dfd);
    }
  }

  const rowOf = (r) => (r && typeof r === "object" ? { name: r.name, url: r.url, headers: Array.isArray(r.headers) ? [...r.headers] : [] } : null);

  return {
    list(uid) {
      return readRows(load(), uidKey(uid)).map(rowOf).filter(Boolean);
    },
    add(uid, entry) {
      const key = uidKey(uid);
      const data = load();
      const rows = readRows(data, key);
      if (rows.some((r) => r?.name === entry.name)) throw deskError("already_listed", `${entry.name} is already on your list; remove it first`, 409);
      if (rows.length >= max) throw deskError("too_many", `a desk lists at most ${max} servers`, 409);
      data.byUid[key] = [...rows, { name: entry.name, url: entry.url, headers: [...(entry.headerNames ?? [])] }];
      save(data);
    },
    remove(uid, name) {
      const key = uidKey(uid);
      const data = load();
      const rows = readRows(data, key);
      if (!rows.some((r) => r?.name === name)) throw deskError("not_listed", `${name} is not on your list`, 404);
      data.byUid[key] = rows.filter((r) => r?.name !== name);
      save(data);
    },
  };
}

export function operatorPublic(servers) {
  return servers.map((s) => ({ name: s.name, kind: s.url ? "https" : "stdio" }));
}

/** Desk rows for the door's answer. */
export function deskPublic(rows) {
  return rows.map((r) => ({ name: r.name, url: r.url, ...(r.headers?.length ? { headers: [...r.headers] } : {}) }));
}

/** How DefenseClaw's answer on an entry reads for the add: "clean", "finding" or "no_answer". */
export function entryVerdict(v) {
  if (!v || v.class === "unavailable" || v.class === "unreachable") return "no_answer";
  if (WITHHOLD_CLASSES.has(v.class) || v.class === "confirm") return "finding";
  return "clean";
}

const deskLocks = new WeakMap();

/**
 * The door's desk MCP ask, after it has checked the caller's uid.
 * ctx: { store, outside (add, remove, screen), servers (the operator's list),
 *   origins, lookupAll, interfaces, midSession() → boolean,
 *   gate() → null | "session_tainted" | "session_had_egress",
 *   record(row) → void, the axis.desk_mcp row }.
 *
 * An add and a remove of one name run one after the other: a remove asked
 * while an add is connecting waits for it, so it never answers before an add
 * that then offers the server anyway.
 */
export function deskRequest(ask, ctx) {
  const name = ask?.op === "add" || ask?.op === "remove" ? ask.body?.name : null;
  if (typeof name !== "string" || !name) return deskRequestNow(ask, ctx);
  let byName = deskLocks.get(ctx.store);
  if (!byName) deskLocks.set(ctx.store, (byName = new Map()));
  const run = () => deskRequestNow(ask, ctx);
  const next = (byName.get(name) ?? Promise.resolve()).then(run, run);
  const tail = next.then(
    () => {},
    () => {},
  );
  byName.set(name, tail);
  tail.then(() => {
    if (byName.get(name) === tail) byName.delete(name);
  });
  return next;
}

async function deskRequestNow({ op, uid, user = null, body }, ctx) {
  const { store, outside, servers = [], origins = [], record = () => {} } = ctx;
  const operatorNames = new Set(servers.map((s) => s.name));
  const mid = typeof ctx.midSession === "function" ? Boolean(ctx.midSession()) : false;
  const base = { action: op, uid, user, mid_session: mid };
  const refuse = (code, message, status = 400, extra = {}) => {
    if (op !== "list") record({ ...base, decision: "refused", reason: code, ...extra });
    return { status, body: { error: code, detail: message } };
  };
  try {
    if (op === "list") {
      return { status: 200, body: { operator: operatorPublic(servers), desk: deskPublic(store.list(uid)), mid_session_adds: Boolean(origins.length) } };
    }
    if (op === "remove") {
      const name = String(body?.name ?? "");
      if (!SERVER_NAME_RE.test(name)) return refuse("bad_name", `name must match ${SERVER_NAME_RE}`);
      if (operatorNames.has(name)) return refuse("operator_server", `${name} is an operator server; it stays until an operator changes the installed list`, 403, { server: name });
      store.remove(uid, name);
      await outside.remove(name);
      record({ ...base, decision: "removed", reason: null, server: name });
      return { status: 200, body: { removed: name } };
    }
    if (op !== "add") return refuse("bad_body", "unknown desk MCP request");

    const named = typeof body?.name === "string" ? body.name : null;
    let entry;
    try {
      entry = await checkDeskServer(body, { operatorNames, lookupAll: ctx.lookupAll, origins, interfaces: ctx.interfaces ?? hostAddresses() });
    } catch (e) {
      if (!e?.code) throw e;
      return refuse(e.code, e.message, e.status, named ? { server: named } : {});
    }
    const about = {
      server: entry.name,
      origin: new URL(entry.url).origin,
      header_names: entry.headerNames,
      entry_digest: deskEntryDigest(entry),
    };
    const gateNow = () => (typeof ctx.gate === "function" ? ctx.gate() : null);
    if (mid) {
      if (!origins.length) {
        return refuse("no_allowlist", "a mid-session add needs the operator's allowlist (GAS_DESK_MCP_ORIGINS); without one, add it before the session starts", 403, about);
      }
      const closed = gateNow();
      if (closed) {
        const why =
          closed === "session_tainted"
            ? "this session has been tainted, and a cleared taint still counts; add it before the next session starts"
            : "network egress has occurred in this session; add it before the next session starts";
        return refuse(closed, why, 403, about);
      }
    }
    const verdict = entryVerdict(await outside.screen(deskEntryText(entry)));
    if (verdict === "finding") return refuse("defenseclaw_refused", "DefenseClaw found a rule match in the entry", 403, about);
    if (verdict === "no_answer" && mid) {
      return refuse("defenseclaw_no_answer", "DefenseClaw did not answer for the entry, and a mid-session add needs its answer", 503, about);
    }
    store.add(uid, entry);
    let result;
    try {
      result = await outside.add(entry, mid ? { strict: true, gate: gateNow } : {});
    } catch (e) {
      store.remove(uid, entry.name);
      if (e?.code) return refuse(e.code, e.message, e.status, about);
      throw e;
    }
    if (result.refused) {
      store.remove(uid, entry.name);
      return refuse(result.refused, `refused when its tools were about to be offered: ${result.refused}`, 403, about);
    }
    const tools = {
      offered: result.offered ?? [],
      ...(result.refusedTools?.length ? { refused_tools: result.refusedTools } : {}),
    };
    record({
      ...base,
      ...about,
      decision: result.pending ? "saved" : result.error ? "saved_not_offered" : "added",
      reason: result.error ?? null,
      entry_verdict: verdict,
      ...tools,
    });
    return {
      status: 200,
      body: { name: entry.name, url: entry.url, headers: entry.headerNames, pending: Boolean(result.pending), ...tools, ...(result.error ? { error: result.error } : {}) },
    };
  } catch (e) {
    if (e?.code) return refuse(e.code, e.message, e.status || 400);
    return refuse("desk_mcp_failed", String(e?.message || e), 500);
  }
}
