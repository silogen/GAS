// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Installation-token material lives here, not in the gateway Node env. The
// grant names a handle; apply issues a short-lived synthetic ticket; git uses
// that ticket. This process swaps ticket -> current vault secret on the HTTP
// hop. Returning the secret to the caller is not an API. Same-uid extra
// process is not Q3 isolation and not "no standing credential" — the App
// private key is still standing.
//
// Fetch and push share one installation token (contents:write on the read
// leg is a choice). Ticketed 401 remints once per hop; a second 401 refuses
// (no spin). Anonymous 401 is git's first Basic probe and does not remint.
// 403/404 is out of scope and does not remint. A mint failure refuses the
// in-flight request; it does not forward anonymously or with a stale secret.
//
// /ticket, /revoke, and /invalidate-installation-token are unix-socket
// (mode 0600) only. The git hop is TCP loopback /tls/github.com. A ticket is
// a bearer for its TTL; redeem reads the current handle secret so remint
// updates in-flight hops. Exit-revoke is best-effort; TTL is the bound.

import http from "node:http";
import https from "node:https";
import { randomBytes } from "node:crypto";
import { chmodSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { GITHUB_CREDENTIAL_HANDLE } from "./effect_grant.js";

export const TEST_TICKET = "tkt_test";
const TICKET_TTL_MS = 60 * 1000;

/** Compile-time. Not env, not a grant dest, not an allowlist. */
export const PROXY_TLS_HOST = "github.com";

export function isProxyTlsHost(host) {
  return String(host || "").toLowerCase() === PROXY_TLS_HOST;
}

export function credentialProxyUrl(env = process.env) {
  return String(env?.GATEWAY_CREDENTIAL_PROXY || "").trim();
}

export function credentialTicketSock(env = process.env) {
  return String(env?.GATEWAY_CREDENTIAL_TICKET_SOCK || "").trim();
}

export class CredentialVault {
  #secrets = new Map();
  #tickets = new Map();
  #ttlMs;

  constructor({ ttlMs = TICKET_TTL_MS } = {}) {
    this.#ttlMs = ttlMs;
  }

  put(handle, secret) {
    const h = String(handle || "").trim();
    const s = String(secret || "").trim();
    if (!h.startsWith("cred://") || !s) return { ok: false, reason: "invalid_handle" };
    if (h === s || s.startsWith("cred://") || s.startsWith("tkt_")) {
      return { ok: false, reason: "secret_is_handle" };
    }
    this.#secrets.set(h, s);
    return { ok: true, reason: null };
  }

  issueTicket(handle) {
    const h = String(handle || "").trim();
    const secret = this.#secrets.get(h);
    if (!secret) return { ok: false, reason: "unknown_handle", ticket: null };
    this.#gc();
    let ticket = `tkt_${randomBytes(24).toString("hex")}`;
    if (ticket === secret) ticket = `tkt_${randomBytes(24).toString("hex")}`;
    this.#tickets.set(ticket, { handle: h, exp: Date.now() + this.#ttlMs });
    return { ok: true, reason: null, ticket, handle: h };
  }

  redeem(ticket) {
    const t = String(ticket || "").trim();
    if (!t) return { ok: false, reason: "unknown_ticket", secret: null };
    const row = this.#tickets.get(t);
    if (!row) return { ok: false, reason: "unknown_ticket", secret: null };
    if (Date.now() > row.exp) {
      this.#tickets.delete(t);
      return { ok: false, reason: "expired_ticket", secret: null };
    }
    const secret = this.#secrets.get(row.handle);
    if (!secret) return { ok: false, reason: "unknown_handle", secret: null };
    return { ok: true, reason: null, secret, handle: row.handle };
  }

  revoke(ticket) {
    const t = String(ticket || "").trim();
    if (!t) return false;
    return this.#tickets.delete(t);
  }

  #gc() {
    const now = Date.now();
    for (const [k, v] of this.#tickets) {
      if (now > v.exp) this.#tickets.delete(k);
    }
  }
}

/** Rewrite Authorization so the outbound hop carries the current vault secret. */
export function swapAuthHeader(authorization, vault) {
  if (!authorization || !vault) return null;
  const raw = String(authorization);
  const space = raw.indexOf(" ");
  if (space <= 0) return null;
  const scheme = raw.slice(0, space);
  const rest = raw.slice(space + 1).trim();
  if (/^basic$/i.test(scheme)) {
    let decoded = "";
    try {
      decoded = Buffer.from(rest, "base64").toString("utf8");
    } catch {
      return null;
    }
    const idx = decoded.indexOf(":");
    const user = idx === -1 ? decoded : decoded.slice(0, idx);
    const pass = idx === -1 ? "" : decoded.slice(idx + 1);
    const ticket = user.startsWith("tkt_") ? user : pass;
    const redeemed = vault.redeem(ticket);
    if (!redeemed.ok) return null;
    return `Basic ${Buffer.from(`x-access-token:${redeemed.secret}`).toString("base64")}`;
  }
  if (/^bearer$/i.test(scheme)) {
    const redeemed = vault.redeem(rest);
    if (!redeemed.ok) return null;
    return `Bearer ${redeemed.secret}`;
  }
  return null;
}

function hopSafeHeaders(reqHeaders, { host, authorization }) {
  const out = {};
  for (const [key, value] of Object.entries(reqHeaders || {})) {
    const k = key.toLowerCase();
    if (
      k === "host" ||
      k === "connection" ||
      k === "proxy-connection" ||
      k === "keep-alive" ||
      k === "transfer-encoding" ||
      k === "upgrade" ||
      k === "proxy-authorization"
    ) {
      continue;
    }
    if (k === "authorization") continue;
    out[key] = value;
  }
  if (host) out.host = host;
  if (authorization) out.authorization = authorization;
  return out;
}

const MAX_HOP_BODY = 32 * 1024 * 1024;
export const HOP_TIMEOUT_MS = 120_000;
export const INVALIDATE_INSTALLATION_TOKEN_PATH = "/invalidate-installation-token";
const MINT_REFUSE_STATUS = 502;

function readHopBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > MAX_HOP_BODY) {
        reject(new Error("body_too_large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export function gitHttpsUpstream(spec) {
  return new Promise((resolve) => {
    const payload = spec.body && spec.body.length ? spec.body : null;
    const streamTo = spec.streamTo;
    const req = https.request(
      {
        protocol: spec.protocol || "https:",
        hostname: spec.hostname,
        port: spec.port || 443,
        path: spec.path,
        method: spec.method || "GET",
        headers: spec.headers,
      },
      (res) => {
        const headers = { ...res.headers };
        delete headers.connection;
        const status = res.statusCode || 0;
        // 401 is buffered: hopWithRemint may remint and replay. Anything else
        // streams so a pack fetch does not sit in the proxy heap.
        if (status !== 401 && streamTo && !streamTo.headersSent) {
          delete headers["transfer-encoding"];
          streamTo.writeHead(status, headers);
          res.pipe(streamTo);
          res.on("end", () => resolve({ status, headers, body: Buffer.alloc(0), streamed: true }));
          res.on("error", () => resolve({ status: 502, headers: {}, body: Buffer.alloc(0) }));
          return;
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({ status, headers, body: Buffer.concat(chunks) });
        });
      },
    );
    req.on("error", () => resolve({ status: 502, headers: {}, body: Buffer.alloc(0) }));
    req.setTimeout(HOP_TIMEOUT_MS, () => req.destroy(new Error("timeout")));
    req.end(payload);
  });
}

function writeHop(res, out) {
  const headers = { ...(out?.headers || {}) };
  delete headers.connection;
  delete headers["transfer-encoding"];
  const body = out?.body || Buffer.alloc(0);
  headers["content-length"] = body.length;
  res.writeHead(out?.status || 502, headers);
  res.end(body);
}

function mintRefuse(reason) {
  const text = `${String(reason || "github_app_mint")}\n`;
  return {
    status: MINT_REFUSE_STATUS,
    headers: { "content-type": "text/plain", "content-length": Buffer.byteLength(text) },
    body: Buffer.from(text),
  };
}

/** Ticketed 401 remints once, then refuse. Anonymous 401 does not remint. */
export async function hopWithRemint({
  vault,
  handle,
  minter,
  requestUpstream,
  spec,
  body,
  authorizationHeader,
  streamTo,
} = {}) {
  let authorization = swapAuthHeader(authorizationHeader, vault);
  if (authorizationHeader && !authorization) {
    return { status: 401, headers: {}, body: Buffer.alloc(0) };
  }
  const upstream = requestUpstream || gitHttpsUpstream;
  let reminted = false;
  for (;;) {
    const headers = hopSafeHeaders(spec.headers, { host: spec.hostname, authorization });
    const out = await upstream({ ...spec, headers, body, method: spec.method, streamTo });
    if (out?.streamed) return out;
    const status = out?.status || 0;
    if (status !== 401 || reminted || !minter || !authorization) return out;
    reminted = true;
    const minted = await minter.mint({ force: true });
    if (!minted?.ok || !minted.token) return mintRefuse(minted?.reason);
    vault.put(handle, minted.token);
    authorization = swapAuthHeader(authorizationHeader, vault);
    if (!authorization) return mintRefuse("github_app_mint");
  }
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(data) });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function pipeUpstream(req, res, spec) {
  const lib = spec.protocol === "https:" ? https : http;
  const up = lib.request(
    {
      protocol: spec.protocol,
      hostname: spec.hostname,
      port: spec.port,
      path: spec.path,
      method: req.method,
      headers: spec.headers,
    },
    (upRes) => {
      const headers = { ...upRes.headers };
      delete headers.connection;
      res.writeHead(upRes.statusCode || 502, headers);
      upRes.pipe(res);
    },
  );
  up.on("error", () => {
    if (!res.headersSent) res.writeHead(502);
    res.end();
  });
  req.pipe(up);
}

function peerUid(socket) {
  if (typeof socket?.getPeerCredentials === "function") {
    try {
      const cred = socket.getPeerCredentials();
      if (cred && Number.isInteger(cred.uid)) return cred.uid;
    } catch {
      /* no SO_PEERCRED on this platform */
    }
  }
  return null;
}

function ticketCallerAllowed(socket) {
  const self = process.getuid?.();
  if (typeof self !== "number") return true;
  const peer = peerUid(socket);
  if (peer == null) return true;
  return peer === self;
}

async function handleTicket(req, res, vault) {
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  let handle = "";
  try {
    const json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
    handle = String(json.handle || "");
  } catch {
    sendJson(res, 400, { ok: false, reason: "invalid_handle" });
    return;
  }
  const issued = vault.issueTicket(handle);
  if (!issued.ok) {
    sendJson(res, 403, { ok: false, reason: issued.reason });
    return;
  }
  sendJson(res, 200, { ok: true, ticket: issued.ticket, handle: issued.handle });
}

async function handleRevoke(req, res, vault) {
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  let ticket = "";
  try {
    const json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
    ticket = String(json.ticket || "");
  } catch {
    sendJson(res, 400, { ok: false, reason: "invalid_ticket" });
    return;
  }
  vault.revoke(ticket);
  sendJson(res, 200, { ok: true });
}

function handleProxy(req, res, vault, pipeUpstreamFn, hop = {}) {
  const tls = String(req.url || "").match(/^\/tls\/([^/]+)(\/.*)?$/);
  if (!tls) {
    res.writeHead(404);
    res.end();
    return null;
  }
  const host = tls[1];
  if (!isProxyTlsHost(host)) {
    res.writeHead(403);
    res.end();
    return null;
  }
  const rest = tls[2] || "/";
  const spec = {
    protocol: "https:",
    hostname: PROXY_TLS_HOST,
    port: 443,
    path: rest,
    method: req.method,
    headers: req.headers,
  };
  if (hop.minter || hop.requestUpstream) {
    if (!req.headers.authorization) {
      // Git's first Basic probe has no ticket. No remint, nothing to replay.
      pipeUpstreamFn(req, res, {
        ...spec,
        headers: hopSafeHeaders(req.headers, { host: PROXY_TLS_HOST, authorization: null }),
      });
      return null;
    }
    const swapped = swapAuthHeader(req.headers.authorization, vault);
    if (!swapped) {
      res.writeHead(401);
      res.end();
      return null;
    }
    return (async () => {
      let body = Buffer.alloc(0);
      try {
        body = await readHopBody(req);
      } catch {
        if (!res.headersSent) {
          res.writeHead(413, { "content-type": "text/plain" });
          res.end("body_too_large\n");
        }
        return;
      }
      const out = await hopWithRemint({
        vault,
        handle: hop.handle,
        minter: hop.minter,
        requestUpstream: hop.requestUpstream,
        spec,
        body,
        authorizationHeader: req.headers.authorization,
        streamTo: hop.requestUpstream ? null : res,
      });
      if (out?.streamed) return;
      writeHop(res, out);
    })();
  }
  const swapped = swapAuthHeader(req.headers.authorization, vault);
  if (req.headers.authorization && !swapped) {
    res.writeHead(401);
    res.end();
    return null;
  }
  pipeUpstreamFn(req, res, {
    ...spec,
    headers: hopSafeHeaders(req.headers, { host: PROXY_TLS_HOST, authorization: swapped }),
  });
  return null;
}

function ticketSockPath() {
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\gas-cred-${randomBytes(8).toString("hex")}`;
  }
  return join(tmpdir(), `gas-cred-${randomBytes(8).toString("hex")}.sock`);
}

function listenTicket(vault, { minter } = {}) {
  const path = ticketSockPath();
  if (process.platform !== "win32") {
    try {
      unlinkSync(path);
    } catch {
      /* fresh */
    }
  }
  const server = http.createServer((req, res) => {
    if (!ticketCallerAllowed(req.socket)) {
      sendJson(res, 403, { ok: false, reason: "peer_uid" });
      return;
    }
    const url = String(req.url || "");
    if (
      url === INVALIDATE_INSTALLATION_TOKEN_PATH ||
      url.startsWith(`${INVALIDATE_INSTALLATION_TOKEN_PATH}?`)
    ) {
      if (req.method !== "POST") {
        sendJson(res, 405, { ok: false, reason: "method" });
        return;
      }
      if (!minter) {
        sendJson(res, 404, { ok: false, reason: "not_found" });
        return;
      }
      Promise.resolve(minter.invalidate())
        .then((out) => sendJson(res, out?.ok ? 200 : 403, { ok: Boolean(out?.ok), reason: out?.reason || null }))
        .catch(() => {
          if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
        });
      return;
    }
    const route = url === "/revoke" || url.startsWith("/revoke?") ? handleRevoke : handleTicket;
    if (url === "/ticket" || url.startsWith("/ticket?") || url === "/revoke" || url.startsWith("/revoke?")) {
      route(req, res, vault).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
      });
      return;
    }
    sendJson(res, 404, { ok: false, reason: "not_found" });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, () => {
      try {
        chmodSync(path, 0o600);
      } catch {
        /* win32 named pipe */
      }
      resolve({ server, path });
    });
  });
}

export function startCredentialProxy({
  secret,
  handle = GITHUB_CREDENTIAL_HANDLE,
  host = "127.0.0.1",
  port = 0,
  ttlMs = TICKET_TTL_MS,
  pipeUpstream: pipeUpstreamFn = pipeUpstream,
  minter = null,
  requestUpstream = null,
} = {}) {
  const vault = new CredentialVault({ ttlMs });
  const put = vault.put(handle, secret);
  if (!put.ok) {
    return Promise.reject(new Error(put.reason || "invalid_handle"));
  }
  const hop = { minter, handle, requestUpstream };
  const gitServer = http.createServer((req, res) => {
    if (req.method === "CONNECT") {
      res.writeHead(405);
      res.end();
      return;
    }
    const url = String(req.url || "");
    if (url === "/ticket" || url.startsWith("/ticket?") || url === "/revoke" || url.startsWith("/revoke?")) {
      sendJson(res, 403, { ok: false, reason: "gateway_only" });
      return;
    }
    const pending = handleProxy(req, res, vault, pipeUpstreamFn, hop);
    if (pending && typeof pending.then === "function") {
      pending.catch(() => {
        if (!res.headersSent) {
          res.writeHead(500);
          res.end();
        }
      });
    }
  });
  return new Promise((resolve, reject) => {
    gitServer.once("error", reject);
    gitServer.listen(port, host, () => {
      listenTicket(vault, { minter }).then(
        (ticket) => {
          const addr = gitServer.address();
          const url = `http://${host}:${addr.port}`;
          resolve({
            url,
            ticketSock: ticket.path,
            handle,
            close: () =>
              new Promise((done) => {
                ticket.server.close(() => {
                  if (process.platform !== "win32") {
                    try {
                      unlinkSync(ticket.path);
                    } catch {
                      /* already gone */
                    }
                  }
                  gitServer.close(() => done());
                });
              }),
          });
        },
        (err) => {
          gitServer.close(() => reject(err));
        },
      );
    });
  });
}

function ticketRequest(ticketSock, path, payload) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (sock.startsWith("http://") || sock.startsWith("https://")) {
      resolve({ ok: false, reason: "gateway_only", ticket: null });
      return;
    }
    if (!sock) {
      resolve({ ok: false, reason: "no_proxy", ticket: null });
      return;
    }
    const body = JSON.stringify(payload);
    const req = http.request(
      {
        socketPath: sock,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
        },
        timeout: 5000,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            const json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
            if (path === "/revoke" || path === INVALIDATE_INSTALLATION_TOKEN_PATH) {
              resolve({ ok: res.statusCode === 200, reason: json.reason || null });
              return;
            }
            const ticket = String(json.ticket || "");
            if (res.statusCode === 200 && ticket.startsWith("tkt_")) {
              resolve({ ok: true, reason: null, ticket, handle: json.handle || payload.handle });
              return;
            }
            resolve({ ok: false, reason: json.reason || "unwrap_empty", ticket: null });
          } catch {
            resolve({ ok: false, reason: "unwrap_empty", ticket: null });
          }
        });
      },
    );
    req.on("error", () => resolve({ ok: false, reason: "no_proxy", ticket: null }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_proxy", ticket: null });
    });
    req.end(body);
  });
}

export function issueTicketHttp(ticketSock, handle) {
  return ticketRequest(ticketSock, "/ticket", { handle: String(handle || "") });
}

export function revokeTicketHttp(ticketSock, ticket) {
  return ticketRequest(ticketSock, "/revoke", { ticket: String(ticket || "") });
}

export function invalidateInstallationTokenHttp(ticketSock) {
  return ticketRequest(ticketSock, INVALIDATE_INSTALLATION_TOKEN_PATH, {});
}

export async function resolveApplyTicket(handle, env, { issueTicket, testSeam = false } = {}) {
  if (typeof issueTicket === "function") {
    const out = await issueTicket(handle);
    const ticket = String(out?.ticket || "");
    if (out?.ok && ticket.startsWith("tkt_")) {
      return { ok: true, reason: null, ticket, handle };
    }
    return { ok: false, reason: out?.reason || "unwrap_empty", ticket: null };
  }
  const sock = credentialTicketSock(env);
  if (sock) return issueTicketHttp(sock, handle);
  if (credentialProxyUrl(env)) return { ok: false, reason: "no_ticket_sock", ticket: null };
  if (testSeam) return { ok: true, reason: "test_seam", ticket: TEST_TICKET };
  return { ok: false, reason: "no_proxy", ticket: null };
}
