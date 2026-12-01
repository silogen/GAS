// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One service's port on the host (gateway/service_tool.js): the session's
// owner's browser reaches a server running in the session sandbox here, and
// nothing else does.
//
// It listens on 127.0.0.1, on a port of its own, so each service is a browser
// origin apart from the gateway's. Every request needs the service's token:
// the link GAS gives the owner carries it once, and the answer to that visit
// sets it as a cookie and sends the browser on without it, so it stays out of
// the address bar, history and Referer. A request whose Host is not this port
// on 127.0.0.1 or localhost is refused, so a page elsewhere cannot rebind a
// name of its own to it.
//
// Each request goes to the service on a connection of its own
// (`connect`, the sandbox helper's connect_service), as HTTP/1.1 with a
// Content-Length, and comes back the same way: plain request and response.
// An upgrade (websockets) is refused. GAS's cookies are taken out of what
// the service is sent, and a cookie it sets under GAS's name is dropped. What
// is counted is requests, bytes each way and status classes, never a path,
// a header or a body.
//
// The service's pages are the model's to write and run in the owner's
// browser, which has the network the sandbox lacks. Every answer carries
// SERVICE_PAGE_POLICY, which limits where a page may send anything to this
// port; scripts and styles of its own, inline ones too, stay allowed, since
// the service is already their origin. The service's own policies and
// reporting headers are dropped: a report goes to any host it names. A
// service worker is refused, as it would outlive the service and answer for
// whatever opens on this port next. A top-level navigation and WebRTC are
// outside what a header can hold (THREAT_MODEL.md).

import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";

export const SERVICE_TOKEN_PARAM = "gas_service_token";
export const SERVICE_COOKIE_PREFIX = "gas_service_";
export const SERVICE_PORT_LIMITS = Object.freeze({
  request_bytes: 10 * 1024 * 1024,
  response_bytes: 10 * 1024 * 1024,
  connections: 32,
  timeout_ms: 60_000,
});

export const SERVICE_PAGE_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "form-action 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
].join("; ");

const FROM_SERVICE_DROPPED = [
  "content-security-policy",
  "content-security-policy-report-only",
  "report-to",
  "reporting-endpoints",
  "nel",
  "link",
  "x-dns-prefetch-control",
  "referrer-policy",
];

const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

/** `headers` without hop-by-hop ones, those `Connection` names included. */
function endToEnd(headers) {
  const named = new Set(
    String(headers.connection ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const key = k.toLowerCase();
    if (!HOP_BY_HOP.has(key) && !named.has(key)) out[key] = v;
  }
  return out;
}

/** A Cookie header without GAS's cookies; null when nothing else is left. */
export function withoutGasCookies(header) {
  if (header == null) return null;
  const kept = String(header)
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith(SERVICE_COOKIE_PREFIX));
  return kept.length ? kept.join("; ") : null;
}

/** The value of cookie `name` in a Cookie header, or null. */
function cookieValue(header, name) {
  for (const part of String(header ?? "").split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}

const same = (a, b) => {
  const x = Buffer.from(String(a ?? ""));
  const y = Buffer.from(String(b ?? ""));
  return x.length === y.length && timingSafeEqual(x, y);
};

const statusClass = (code) => `${Math.floor(code / 100)}xx`;

/**
 * @param {{
 *   connect: () => Promise<import("node:net").Socket>, // one connection to the service
 *   limits?: typeof SERVICE_PORT_LIMITS,
 *   log?: (...args: unknown[]) => void,
 *   token?: string, // tests pin it
 * }} opts
 */
export function createServicePort({ connect, limits = SERVICE_PORT_LIMITS, log = () => {}, token = randomBytes(32).toString("base64url") }) {
  const counts = { requests: 0, refused: 0, failed: 0, bytes_in: 0, bytes_out: 0, status: {} };
  let port = null;
  let cookie = null;
  let lastActivity = Date.now();
  const server = createServer();
  server.maxConnections = limits.connections;
  server.requestTimeout = limits.timeout_ms;
  server.headersTimeout = Math.min(limits.timeout_ms, 30_000);

  const plain = (res, code, text, headers = {}) => {
    res.writeHead(code, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...headers });
    res.end(`${text}\n`);
  };
  const refuse = (res, code, text) => {
    counts.refused += 1;
    plain(res, code, text);
  };

  function hostOk(host) {
    return host === `127.0.0.1:${port}` || host === `localhost:${port}`;
  }

  // Not `for await`: it destroys the request when done, and with it the answer.
  function readBody(req) {
    const declared = Number(req.headers["content-length"] ?? 0);
    if (declared > limits.request_bytes) return Promise.resolve(null);
    return new Promise((resolve) => {
      const parts = [];
      let size = 0;
      let over = false;
      req.on("data", (chunk) => {
        if (over) return;
        size += chunk.length;
        if (size > limits.request_bytes) {
          over = true;
          resolve(null);
          return;
        }
        parts.push(chunk);
      });
      req.on("end", () => !over && resolve(Buffer.concat(parts)));
      req.on("error", () => !over && resolve(null));
    });
  }

  async function forward(req, res) {
    const body = await readBody(req);
    if (body === null) return refuse(res, 413, `a request to a service is at most ${limits.request_bytes} bytes`);
    let socket;
    try {
      socket = await connect();
    } catch (e) {
      counts.failed += 1;
      log(`service port ${port}: no connection to the service: ${e.message || e}`);
      return plain(res, 502, "the service is not answering");
    }
    counts.requests += 1;
    counts.bytes_in += body.length;
    lastActivity = Date.now();
    const headers = endToEnd(req.headers);
    const kept = withoutGasCookies(headers.cookie);
    if (kept === null) delete headers.cookie;
    else headers.cookie = kept;
    headers["content-length"] = String(body.length);
    headers.connection = "close";
    await new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        socket.destroy();
        resolve();
      };
      const up = httpRequest(
        // The helper's connection comes paused; the server says nothing before the request.
        // No `agent`, not even false: an agent dials its own connection and ignores createConnection.
        { createConnection: () => socket.resume(), method: req.method, path: req.url, headers, timeout: limits.timeout_ms },
        (answer) => {
          const out = endToEnd(answer.headers);
          const cookies = [].concat(out["set-cookie"] ?? []).filter((c) => !String(c).trim().startsWith(SERVICE_COOKIE_PREFIX));
          if (cookies.length) out["set-cookie"] = cookies;
          else delete out["set-cookie"];
          delete out["content-length"];
          for (const name of FROM_SERVICE_DROPPED) delete out[name];
          out["content-security-policy"] = SERVICE_PAGE_POLICY;
          out["x-dns-prefetch-control"] = "off";
          out["referrer-policy"] = "no-referrer";
          const code = answer.statusCode ?? 502;
          counts.status[statusClass(code)] = (counts.status[statusClass(code)] ?? 0) + 1;
          res.writeHead(code, out);
          let sent = 0;
          answer.on("data", (chunk) => {
            sent += chunk.length;
            if (sent > limits.response_bytes) {
              log(`service port ${port}: an answer passed ${limits.response_bytes} bytes and was cut off`);
              counts.failed += 1;
              res.destroy();
              finish();
              return;
            }
            counts.bytes_out += chunk.length;
            res.write(chunk);
          });
          answer.on("end", () => {
            res.end();
            finish();
          });
          answer.on("error", () => {
            res.destroy();
            finish();
          });
        },
      );
      up.on("timeout", () => up.destroy(new Error("the service did not answer in time")));
      up.on("error", (e) => {
        if (!res.headersSent) {
          counts.failed += 1;
          plain(res, 502, "the service did not answer");
        } else res.destroy();
        log(`service port ${port}: ${e.message || e}`);
        finish();
      });
      res.on("close", () => {
        if (res.writableFinished) return;
        up.destroy();
        finish();
      });
      up.end(body);
    });
  }

  server.on("request", (req, res) => {
    if (!hostOk(req.headers.host)) return refuse(res, 421, "this port answers only as 127.0.0.1 or localhost");
    const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
    const given = url.searchParams.get(SERVICE_TOKEN_PARAM);
    if (given !== null) {
      if (!same(given, token)) return refuse(res, 403, "this link is not this service's");
      url.searchParams.delete(SERVICE_TOKEN_PARAM);
      res.writeHead(303, {
        location: `${url.pathname}${url.search}`,
        "set-cookie": `${cookie}=${token}; HttpOnly; SameSite=Strict; Path=/`,
        "referrer-policy": "no-referrer",
        "cache-control": "no-store",
      });
      res.end();
      return;
    }
    if (!same(cookieValue(req.headers.cookie, cookie), token)) {
      return refuse(res, 403, "this service opens only from the link GAS gave the session's owner");
    }
    if (req.headers["service-worker"] !== undefined) return refuse(res, 403, "a service cannot install a service worker");
    forward(req, res).catch((e) => {
      log(`service port ${port}: ${e.message || e}`);
      if (!res.headersSent) plain(res, 502, "the service did not answer");
      else res.destroy();
    });
  });
  server.on("upgrade", (req, socket) => {
    counts.refused += 1;
    socket.end("HTTP/1.1 501 Not Implemented\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nwebsockets are not supported yet\n");
  });
  server.on("clientError", (_e, socket) => socket.destroy());

  return {
    /** Listens on 127.0.0.1 on a free port. Resolves { port, url }: the url is the owner's link, with the token. */
    listen() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server.off("error", reject);
          port = server.address().port;
          cookie = `${SERVICE_COOKIE_PREFIX}${port}`;
          resolve({ port, url: `http://127.0.0.1:${port}/?${SERVICE_TOKEN_PARAM}=${token}` });
        });
      });
    },
    /** Stops listening and drops every connection. */
    close() {
      return new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      });
    },
    /** What was counted so far: requests, refused, failed, bytes_in, bytes_out, status classes. */
    counts: () => ({ ...counts, status: { ...counts.status } }),
    /** When an admitted request last came. */
    lastActivity: () => lastActivity,
  };
}
