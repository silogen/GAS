// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Standing secrets live here, not in the gateway Node env. The grant names a
// handle; apply issues a short-lived synthetic ticket; git uses that ticket.
// This process swaps ticket -> secret on the HTTP hop. Returning the secret
// to the caller is not an API. Same-uid extra process is not Q3 isolation.

import http from "node:http";
import https from "node:https";
import { randomBytes } from "node:crypto";

import { GITHUB_CREDENTIAL_HANDLE } from "./effect_grant.js";

export const TEST_TICKET = "tkt_test";
const TICKET_TTL_MS = 60 * 1000;

export function credentialProxyUrl(env = process.env) {
  return String(env?.GATEWAY_CREDENTIAL_PROXY || "").trim();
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
    this.#tickets.set(ticket, { handle: h, secret, exp: Date.now() + this.#ttlMs });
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
    return { ok: true, reason: null, secret: row.secret, handle: row.handle };
  }

  #gc() {
    const now = Date.now();
    for (const [k, v] of this.#tickets) {
      if (now > v.exp) this.#tickets.delete(k);
    }
  }
}

/** Rewrite Authorization so the outbound hop carries the standing secret. */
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

function handleProxy(req, res, vault) {
  const swapped = swapAuthHeader(req.headers.authorization, vault);
  if (req.headers.authorization && !swapped) {
    res.writeHead(401);
    res.end();
    return;
  }
  if (req.url.startsWith("http://") || req.url.startsWith("https://")) {
    let target;
    try {
      target = new URL(req.url);
    } catch {
      res.writeHead(400);
      res.end();
      return;
    }
    if (target.protocol !== "http:") {
      res.writeHead(405);
      res.end();
      return;
    }
    pipeUpstream(req, res, {
      protocol: "http:",
      hostname: target.hostname,
      port: target.port || 80,
      path: `${target.pathname}${target.search}`,
      headers: hopSafeHeaders(req.headers, { host: target.host, authorization: swapped }),
    });
    return;
  }
  const tls = req.url.match(/^\/tls\/([^/]+)(\/.*)?$/);
  if (tls) {
    const host = tls[1];
    const rest = tls[2] || "/";
    pipeUpstream(req, res, {
      protocol: "https:",
      hostname: host,
      port: 443,
      path: rest,
      headers: hopSafeHeaders(req.headers, { host, authorization: swapped }),
    });
    return;
  }
  res.writeHead(404);
  res.end();
}

export function startCredentialProxy({
  secret,
  handle = GITHUB_CREDENTIAL_HANDLE,
  host = "127.0.0.1",
  port = 0,
  ttlMs = TICKET_TTL_MS,
} = {}) {
  const vault = new CredentialVault({ ttlMs });
  const put = vault.put(handle, secret);
  if (!put.ok) {
    return Promise.reject(new Error(put.reason || "invalid_handle"));
  }
  const server = http.createServer((req, res) => {
    if (req.method === "CONNECT") {
      res.writeHead(405);
      res.end();
      return;
    }
    const url = String(req.url || "");
    if (url === "/ticket" || url.startsWith("/ticket?")) {
      handleTicket(req, res, vault).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
      });
      return;
    }
    handleProxy(req, res, vault);
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const url = `http://${host}:${addr.port}`;
      resolve({
        url,
        handle,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

export function issueTicketHttp(proxyUrl, handle) {
  return new Promise((resolve) => {
    let target;
    try {
      const base = String(proxyUrl || "");
      target = new URL("/ticket", base.endsWith("/") ? base : `${base}/`);
    } catch {
      resolve({ ok: false, reason: "no_proxy", ticket: null });
      return;
    }
    const body = JSON.stringify({ handle: String(handle || "") });
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port || 80,
        path: `${target.pathname}${target.search}`,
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
            const json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
            const ticket = String(json.ticket || "");
            if (res.statusCode === 200 && ticket.startsWith("tkt_")) {
              resolve({ ok: true, reason: null, ticket, handle: json.handle || handle });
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

export async function resolveApplyTicket(handle, env, { issueTicket, testSeam = false } = {}) {
  if (typeof issueTicket === "function") {
    const out = await issueTicket(handle);
    const ticket = String(out?.ticket || "");
    if (out?.ok && ticket.startsWith("tkt_")) {
      return { ok: true, reason: null, ticket, handle };
    }
    return { ok: false, reason: out?.reason || "unwrap_empty", ticket: null };
  }
  const url = credentialProxyUrl(env);
  if (url) return issueTicketHttp(url, handle);
  if (testSeam) return { ok: true, reason: "test_seam", ticket: TEST_TICKET };
  return { ok: false, reason: "no_proxy", ticket: null };
}
