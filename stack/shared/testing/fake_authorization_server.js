// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Test fixture: an OAuth authorization server on loopback, for per-person
// sign-in (shared/person_signin.js). RFC 8414 metadata at the issuer's
// well-known path, the device flow (RFC 8628), the authorization code with
// PKCE S256, refresh with rotation, dynamic registration (RFC 7591), and the
// resource indicator (RFC 8707) recorded on every token. The test plays the
// person: approve(), or opening the verification URI with &login=<subject>,
// enters a device code; /authorize?login=<subject> stands in for a browser
// that signs in and is sent back to the redirect URI.

import { createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";

export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const s256 = (v) => createHash("sha256").update(v).digest("base64url");

export async function startFakeAuthorizationServer({
  path = "/oauth",
  device = true,
  registration = true,
  accessTtlS = 3600,
  issuer: claimedIssuer = null,
  deviceError = null,
} = {}) {
  const clients = new Set(["gas-test"]);
  const devices = new Map();
  const codes = new Map();
  const access = new Map();
  const refresh = new Map();
  const everIssued = [];
  const requests = [];
  let base = "";
  const issuer = () => claimedIssuer ?? `${base}${path}`;
  const metadata = () => ({
    issuer: issuer(),
    authorization_endpoint: `${base}${path}/authorize`,
    token_endpoint: `${base}${path}/token`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token", ...(device ? [DEVICE_GRANT] : [])],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    ...(device ? { device_authorization_endpoint: `${base}${path}/device` } : {}),
    ...(registration ? { registration_endpoint: `${base}${path}/register` } : {}),
  });
  const issue = ({ subject, resource, client_id, scope }) => {
    const at = `at_${randomBytes(16).toString("hex")}`;
    const rt = `rt_${randomBytes(16).toString("hex")}`;
    access.set(at, { subject, resource, client_id, scope, exp: Date.now() / 1000 + accessTtlS });
    refresh.set(rt, { subject, resource, client_id, scope });
    everIssued.push(at, rt);
    return { access_token: at, token_type: "Bearer", expires_in: accessTtlS, refresh_token: rt, scope };
  };

  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const url = new URL(req.url, base);
      const text = Buffer.concat(chunks).toString("utf8");
      const form = new URLSearchParams(String(req.headers["content-type"] || "").includes("x-www-form-urlencoded") ? text : "");
      const send = (status, json, headers = {}) => {
        res.writeHead(status, { "content-type": "application/json", ...headers });
        res.end(JSON.stringify(json));
      };
      const at = url.pathname.startsWith(path) ? url.pathname.slice(path.length) : null;
      if (req.method === "GET" && url.pathname === `/.well-known/oauth-authorization-server${path}`) return send(200, metadata());
      if (at === "/device" && req.method === "POST") {
        requests.push({ endpoint: "device", ...Object.fromEntries(form) });
        if (deviceError) return send(400, { error: deviceError });
        if (!clients.has(form.get("client_id"))) return send(401, { error: "invalid_client" });
        const deviceCode = `dc_${randomBytes(12).toString("hex")}`;
        const userCode = randomBytes(4).toString("hex").toUpperCase();
        devices.set(deviceCode, { user_code: userCode, client_id: form.get("client_id"), scope: form.get("scope") ?? "", resource: form.get("resource"), subject: null, denied: false });
        return send(200, {
          device_code: deviceCode,
          user_code: userCode,
          verification_uri: `${base}${path}/activate`,
          verification_uri_complete: `${base}${path}/activate?user_code=${userCode}`,
          expires_in: 600,
          interval: 0,
        });
      }
      if (at === "/activate" && req.method === "GET") {
        const code = url.searchParams.get("user_code");
        const login = url.searchParams.get("login");
        const d = [...devices.values()].find((x) => x.user_code === code);
        if (!d || !login) return send(400, { error: "invalid_request" });
        d.subject = login;
        return send(200, { signed_in: login });
      }
      if (at === "/authorize" && req.method === "GET") {
        const q = url.searchParams;
        const login = q.get("login");
        if (!login || !clients.has(q.get("client_id")) || q.get("code_challenge_method") !== "S256") return send(400, { error: "invalid_request" });
        const code = `code_${randomBytes(12).toString("hex")}`;
        codes.set(code, { client_id: q.get("client_id"), redirect_uri: q.get("redirect_uri"), challenge: q.get("code_challenge"), scope: q.get("scope") ?? "", resource: q.get("resource"), subject: login });
        const back = new URL(q.get("redirect_uri"));
        back.searchParams.set("code", code);
        back.searchParams.set("state", q.get("state") ?? "");
        back.searchParams.set("iss", issuer());
        res.writeHead(302, { location: back.href });
        return res.end();
      }
      if (at === "/token" && req.method === "POST") {
        const grant = form.get("grant_type");
        requests.push({ endpoint: "token", ...Object.fromEntries(form) });
        if (!clients.has(form.get("client_id"))) return send(401, { error: "invalid_client" });
        if (grant === DEVICE_GRANT) {
          const d = devices.get(form.get("device_code"));
          if (!d) return send(400, { error: "invalid_grant" });
          if (d.denied) return send(400, { error: "access_denied" });
          if (!d.subject) return send(400, { error: "authorization_pending" });
          devices.delete(form.get("device_code"));
          return send(200, issue({ subject: d.subject, resource: form.get("resource") ?? d.resource, client_id: d.client_id, scope: d.scope }));
        }
        if (grant === "authorization_code") {
          const c = codes.get(form.get("code"));
          codes.delete(form.get("code"));
          if (!c || c.client_id !== form.get("client_id") || c.redirect_uri !== form.get("redirect_uri") || s256(form.get("code_verifier") ?? "") !== c.challenge) {
            return send(400, { error: "invalid_grant" });
          }
          return send(200, issue({ subject: c.subject, resource: form.get("resource") ?? c.resource, client_id: c.client_id, scope: c.scope }));
        }
        if (grant === "refresh_token") {
          const r = refresh.get(form.get("refresh_token"));
          if (!r || r.client_id !== form.get("client_id")) return send(400, { error: "invalid_grant" });
          refresh.delete(form.get("refresh_token"));
          return send(200, issue({ ...r, resource: form.get("resource") ?? r.resource }));
        }
        return send(400, { error: "unsupported_grant_type" });
      }
      if (at === "/register" && req.method === "POST") {
        const meta = JSON.parse(text || "{}");
        const id = `dyn_${randomBytes(8).toString("hex")}`;
        clients.add(id);
        requests.push({ endpoint: "register", ...meta });
        return send(201, { ...meta, client_id: id, client_id_issued_at: Math.floor(Date.now() / 1000) });
      }
      return send(404, { error: "not_found" });
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${server.address().port}`;

  return {
    issuer: issuer(),
    base,
    requests,
    /** The person enters `userCode` at the verification URI as `subject`. */
    approve(userCode, subject) {
      for (const d of devices.values()) if (d.user_code === userCode) d.subject = subject;
    },
    deny(userCode) {
      for (const d of devices.values()) if (d.user_code === userCode) d.denied = true;
    },
    /** The token's subject and resource while it is live, else null. */
    introspect(token) {
      const a = access.get(token);
      return a && a.exp > Date.now() / 1000 ? a : null;
    },
    revokeAccess(token) {
      access.delete(token);
    },
    /** Every token of `subject`, access and refresh: they must sign in again. */
    revokeAllFor(subject) {
      for (const [k, v] of access) if (v.subject === subject) access.delete(k);
      for (const [k, v] of refresh) if (v.subject === subject) refresh.delete(k);
    },
    accessTokens: () => [...access.keys()],
    refreshTokens: () => [...refresh.keys()],
    /** Every token it ever issued, revoked ones included. */
    issuedTokens: () => [...everIssued],
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}
