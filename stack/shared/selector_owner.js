// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The LLM selector's endpoint is on loopback and takes no key, so any local
// process holding its port would read every prompt and choose each turn's row.
// With AXIS_SELECTOR_UID set (the installer sets it to the account serving the
// port, and production requires it) a call to that port goes over a connection
// of its own, closed after the one request, and nothing is sent on it until the
// kernel's TCP tables show that account owns its other end. A connection kept
// from an earlier holder of the port is never used. Another account's end, one
// this cannot find, or tables it cannot read, fail the call before any byte of
// it is sent; the selector's caller then runs the turn ReadOnly. The gateway's
// model calls and health probe to the same loopback port go the same way.

import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { connect as netConnect, isIPv4, isIPv6 } from "node:net";
import { Readable } from "node:stream";

const TABLES = ["/proc/net/tcp", "/proc/net/tcp6"];
const LISTEN = "0A";
const V4_MAPPED = "00000000000000000000ffff";
const NULL_BODY = new Set([204, 205, 304]);
const REDIRECT = new Set([301, 302, 303, 307, 308]);
const readTable = (f) => readFileSync(f, "utf8");

// Linux's uid_t is unsigned 32-bit and reserves (uid_t)-1.
const validUid = (uid) => Number.isInteger(uid) && uid >= 0 && uid < 0xffffffff;

/** The expected uid, null when unset; throws on a value that is not one. */
export function selectorUid(env = {}) {
  const raw = String(env.AXIS_SELECTOR_UID ?? "").trim();
  if (raw === "") return null;
  const uid = Number(raw);
  if (!/^\d+$/.test(raw) || !validUid(uid)) throw new Error(`AXIS_SELECTOR_UID=${JSON.stringify(raw)} is not a uid`);
  return uid;
}

function portOf(url) {
  const u = new URL(url);
  if (u.port) return Number(u.port);
  return u.protocol === "https:" ? 443 : 80;
}

function isLoopback(hostname) {
  const h = hostname.replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "localhost." || h === "::1" || (isIPv4(h) && h.startsWith("127."))
    || (isIPv6(h) && ipKey(h).startsWith(`${V4_MAPPED}7f`));
}

/** An address as /proc/net/tcp* keys it, 16 bytes in hex, IPv4 as v4-mapped. */
function ipKey(ip) {
  if (isIPv4(ip)) return V4_MAPPED + ip.split(".").map((n) => Number(n).toString(16).padStart(2, "0")).join("");
  let s = ip.split("%")[0].toLowerCase();
  const v4 = s.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number);
    s = `${s.slice(0, -v4[0].length)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = s.includes("::") ? s.split("::") : [s, null];
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = tail === null ? h : [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  return groups.map((g) => g.padStart(4, "0")).join("");
}

/** "0100007F:33F9" → "<ipKey>:13305": each 32-bit word of the address is in host (little-endian) order. */
function procEndpoint(field) {
  const [hex, port] = field.split(":");
  let bytes = "";
  for (let i = 0; i < hex.length; i += 8) {
    const word = hex.slice(i, i + 8);
    for (let j = 6; j >= 0; j -= 2) bytes += word.slice(j, j + 2);
  }
  bytes = bytes.toLowerCase();
  return `${bytes.length === 8 ? V4_MAPPED + bytes : bytes}:${Number.parseInt(port, 16)}`;
}

/** Every socket in the kernel's TCP tables. Only a missing tcp6 (IPv6 off) is
 *  skipped: any other table that cannot be read throws. */
function sockets(read) {
  const out = [];
  for (const table of TABLES) {
    let text;
    try {
      text = read(table);
    } catch (e) {
      if (table === "/proc/net/tcp6" && e?.code === "ENOENT") continue;
      throw new Error(`cannot read ${table} to see who serves the selector: ${e?.code || e?.message || e}`);
    }
    for (const line of text.split("\n").slice(1)) {
      const cols = line.trim().split(/\s+/);
      if (cols.length < 8) continue;
      out.push({ local: procEndpoint(cols[1]), remote: procEndpoint(cols[2]), state: cols[3], uid: Number(cols[7]) });
    }
  }
  return out;
}

/** The uids owning a socket listening on `port`. The installer asks this too
 *  (service_env.sh listener_uids): ss prints no uid for root's sockets. */
export function listenerUids(port, { read = readTable } = {}) {
  const uids = new Set();
  for (const s of sockets(read)) {
    if (s.state === LISTEN && Number(s.local.split(":").pop()) === port) uids.add(s.uid);
  }
  return uids;
}

/** The uid owning the other end of a connected socket: the one socket whose
 *  local end is this one's remote end and the other way round. */
export function peerUid(conn, { read = readTable } = {}) {
  const local = `${ipKey(conn.remoteAddress)}:${conn.remotePort}`;
  const remote = `${ipKey(conn.localAddress)}:${conn.localPort}`;
  const matchingEnds = () => sockets(read).filter((s) => s.local === local && s.remote === remote);
  let ends = matchingEnds();
  // The TCP tables aren't an atomic snapshot. Retry an ambiguous read once,
  // on the same connection, without sending anything until the result is unique.
  if (ends.length > 1) ends = matchingEnds();
  if (ends.length !== 1) throw new Error(`the other end of the connection to port ${conn.remotePort} is ${ends.length ? "more than one socket" : "not in the TCP tables"}`);
  return ends[0].uid;
}

function ownerError(message) {
  return Object.assign(new Error(message), { code: "selector_owner" });
}

function requestHeaders(init, url, body) {
  const headers = {};
  new Headers(init.headers ?? {}).forEach((v, k) => {
    if (!["host", "connection", "content-length", "transfer-encoding", "accept-encoding", "keep-alive"].includes(k)) headers[k] = v;
  });
  headers.host = url.host;
  headers.connection = "close";
  headers["accept-encoding"] = "identity";
  if (body != null) headers["content-length"] = String(Buffer.byteLength(body));
  return headers;
}

/** fetch(url, init) over a connection of its own to an http URL, closed after
 *  this request, on which nothing is sent unless `uid` owns its other end.
 *  Resolves to a Response; a refusal rejects with code "selector_owner". */
export function ownedFetch(url, init = {}, { uid, read = readTable, connect = netConnect, timeoutMs = 300_000 } = {}) {
  const u = new URL(url);
  if (u.protocol !== "http:") return Promise.reject(ownerError(`the selector's owner is checked over http only, not ${u.protocol}`));
  if (!validUid(uid)) return Promise.reject(ownerError("no uid to check the selector's port against"));
  const port = portOf(url);
  const method = String(init.method || "GET").toUpperCase();
  const body = init.body == null ? null : typeof init.body === "string" ? init.body : Buffer.from(init.body);
  const signal = init.signal;
  if (signal?.aborted) return Promise.reject(signal.reason);
  return new Promise((resolve, reject) => {
    const sock = connect({ host: u.hostname.replace(/^\[|\]$/g, ""), port });
    let req;
    let responded = false;
    const fail = (e) => {
      reject(e);
      if (req) req.destroy(e);
      else sock.destroy();
    };
    const abort = () => fail(signal.reason ?? new Error("aborted"));
    signal?.addEventListener("abort", abort, { once: true });
    sock.on("error", fail);
    sock.once("close", () => {
      signal?.removeEventListener("abort", abort);
      if (!responded) reject(new Error("selector socket closed before response"));
    });
    // Match inference fetch's default idle bound; 0 leaves it disabled.
    if (timeoutMs > 0) {
      sock.setTimeout(timeoutMs);
      sock.on("timeout", () => fail(new Error(`selector upstream idle timeout after ${timeoutMs} ms`)));
    }
    sock.once("connect", () => {
      try {
        const owner = peerUid(sock, { read });
        if (owner !== uid) return fail(ownerError(`the selector's port ${port} is answered by uid ${owner}, not AXIS_SELECTOR_UID=${uid}`));
      } catch (e) {
        return fail(ownerError(e.message));
      }
      try {
        req = httpRequest(
          { createConnection: () => sock, method, path: `${u.pathname}${u.search}`, headers: requestHeaders(init, u, body) },
          (res) => {
            try {
              const { statusCode: status, statusMessage: statusText } = res;
              if (REDIRECT.has(status) && res.headers.location && init.redirect !== "manual") {
                return fail(ownerError("redirect refused while AXIS_SELECTOR_UID is set"));
              }
              const encoding = res.headers["content-encoding"];
              if (encoding && encoding.toLowerCase() !== "identity") {
                return fail(new Error(`selector returned unsupported content encoding: ${encoding}`));
              }
              const headers = new Headers();
              for (let i = 0; i < res.rawHeaders.length; i += 2) headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
              const empty = method === "HEAD" || NULL_BODY.has(status);
              if (empty) res.resume();
              else if (timeoutMs > 0) {
                // The web stream pauses its source when the consumer is backed
                // up. Time only stalls while the source is able to deliver.
                res.on("pause", () => sock.setTimeout(0));
                res.on("resume", () => { if (!sock.destroyed) sock.setTimeout(timeoutMs); });
              }
              const response = new Response(empty ? null : Readable.toWeb(res, {
                strategy: { highWaterMark: res.readableHighWaterMark, size: (chunk) => chunk.byteLength },
              }), { status, statusText, headers });
              responded = true;
              resolve(response);
            } catch (e) {
              fail(e);
            }
          },
        );
        req.on("error", fail);
        req.end(body ?? undefined);
      } catch (e) {
        fail(e);
      }
    });
  });
}

/** fetch for the gateway's own calls: one to `selectorUrl`'s port on loopback
 *  goes through ownedFetch while AXIS_SELECTOR_UID is set; any other through
 *  `fallback`. While pinned, neither transport may follow an unchecked
 *  redirect. AXIS_SELECTOR_UID is read on each call. */
export function selectorPortFetch(env, selectorUrl, fallback = (url, init) => fetch(url, init), { timeoutMs } = {}) {
  const port = portOf(selectorUrl);
  return (url, init) => {
    let uid;
    try {
      uid = selectorUid(env);
    } catch (e) {
      return Promise.reject(ownerError(e.message));
    }
    if (uid === null) return fallback(url, init);
    const target = new URL(url);
    if (!isLoopback(target.hostname) || portOf(target) !== port) {
      return fallback(url, { ...init, redirect: init?.redirect === "manual" ? "manual" : "error" });
    }
    return ownedFetch(url, init, { uid, timeoutMs });
  };
}
