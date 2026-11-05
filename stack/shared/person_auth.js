// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-person sign-in to an outside MCP server (GAS_MCP_SERVERS). An HTTP entry
// with "auth": "person" is called with the token of the person who started the
// session, never with a credential of its own:
//
//   { "name": "github", "url": "https://api.githubcopilot.com/mcp/",
//     "auth": "person",
//     "oauth": { "authorization_server": "https://github.com/login/oauth",
//                "client_id": "Iv1.0123456789abcdef", "scopes": ["repo"] } }
//
// authorization_server pins where the person signs in: the server's protected
// resource metadata, when it has any, must list it, and its own metadata must
// name it as the issuer. Without client_id the credential proxy registers a
// client, where the authorization server offers registration. redirect_uri is
// where the browser lands at the end of a code flow; the person pastes that
// address back, since the host may be remote (DEFAULT_REDIRECT_URI). Such an
// entry carries no Authorization header: there is no operator's credential to
// fall back to.
//
// The gateway (gateway/outside_mcp.js) and the credential proxy
// (shared/person_signin.js) each read the entries here, from their own copy of
// the list.

import { fileURLToPath } from "node:url";

import { readServerList } from "./outside_containment.js";

export const SERVER_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;
export const DEFAULT_REDIRECT_URI = "http://127.0.0.1/gas-signin";
/** The installed credential proxy's sign-in socket (platforms/halo/install_service_accounts.sh). */
export const DEFAULT_SIGNIN_SOCK = "/run/gas-cred/signin.sock";
const SIGNIN_SCRIPT = fileURLToPath(new URL("../scripts/gas_signin.mjs", import.meta.url));
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const OAUTH_KEYS = ["authorization_server", "client_id", "scopes", "redirect_uri"];
// RFC 6749 §3.3: scope-token = 1*( %x21 / %x23-5B / %x5D-7E )
const SCOPE_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

/** A URL that is https, or plain http only to this machine. Throws with `where`. */
export function httpsOrLoopback(raw, where) {
  let u;
  try {
    u = new URL(String(raw ?? ""));
  } catch {
    throw new Error(`${where} is not a URL`);
  }
  if (u.username || u.password) throw new Error(`${where} carries credentials`);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname))) {
    throw new Error(`${where} must be https (plain http only to this machine)`);
  }
  return u;
}

/** Issuers compare without a trailing slash (RFC 8414 §2: no query or fragment). */
export const sameIssuer = (a, b) => String(a ?? "").replace(/\/$/, "") === String(b ?? "").replace(/\/$/, "");

/**
 * An entry's per-person sign-in, or null when it has none:
 * { authorization_server, client_id, scopes, redirect_uri }. Throws on a shape
 * error, `where` naming the entry.
 */
export function personAuthOf(s, where) {
  if (s?.auth === undefined) {
    if (s?.oauth !== undefined) throw new Error(`${where}: oauth goes with "auth": "person"`);
    return null;
  }
  if (s.auth !== "person") throw new Error(`${where}: auth must be "person"`);
  const o = s.oauth;
  if (!o || typeof o !== "object" || Array.isArray(o)) {
    throw new Error(`${where}: "auth": "person" needs oauth: { authorization_server, scopes, client_id? }`);
  }
  for (const k of Object.keys(o)) {
    if (!OAUTH_KEYS.includes(k)) throw new Error(`${where}: oauth has no ${k} (only ${OAUTH_KEYS.join(", ")})`);
  }
  const issuer = httpsOrLoopback(o.authorization_server, `${where}: oauth.authorization_server`);
  if (issuer.search || issuer.hash) throw new Error(`${where}: oauth.authorization_server has a query or fragment`);
  const scopes = o.scopes ?? [];
  if (!Array.isArray(scopes) || scopes.some((x) => typeof x !== "string" || !SCOPE_RE.test(x))) {
    throw new Error(`${where}: oauth.scopes must be a list of scope names`);
  }
  if (o.client_id !== undefined && (typeof o.client_id !== "string" || !o.client_id.trim())) {
    throw new Error(`${where}: oauth.client_id must be a string`);
  }
  const redirect = o.redirect_uri === undefined ? DEFAULT_REDIRECT_URI : httpsOrLoopback(o.redirect_uri, `${where}: oauth.redirect_uri`).href;
  const headers = s.headers && typeof s.headers === "object" ? Object.keys(s.headers) : [];
  if (headers.some((h) => h.toLowerCase() === "authorization")) {
    throw new Error(`${where}: an "auth": "person" entry carries no Authorization header; each person's own token is used`);
  }
  return {
    authorization_server: String(o.authorization_server),
    client_id: o.client_id === undefined ? null : o.client_id.trim(),
    scopes: [...scopes],
    redirect_uri: redirect,
  };
}

/** What a person runs on the host to sign in to `server` (scripts/gas_signin.mjs), for the door's answer and a call's notice. */
export function signinCommandFor(server, env = process.env) {
  const sock = String(env.GAS_SIGNIN_SOCK || "").trim();
  const words = [process.execPath, SIGNIN_SCRIPT, String(server), ...(sock && sock !== DEFAULT_SIGNIN_SOCK ? ["--sock", sock] : [])];
  return words.map((w) => (/\s/.test(w) ? JSON.stringify(w) : w)).join(" ");
}

/**
 * For the production profile: a person server needs the session door, where
 * the kernel names whose token a session uses, and the credential proxy that
 * holds the tokens. Shape errors are productionOutsideReasons' to report.
 */
export function productionPersonReasons(env = process.env) {
  let list;
  try {
    list = readServerList(env);
  } catch {
    return [];
  }
  const person = list.filter((s) => s && typeof s === "object" && s.url && s.auth === "person").map((s) => String(s.name));
  if (!person.length) return [];
  const out = [];
  const named = `GAS_MCP_SERVERS ${person.join(", ")}`;
  if (!String(env.GATEWAY_SESSION_DOOR || "").trim()) {
    out.push(`${named}: "auth": "person" needs GATEWAY_SESSION_DOOR, where the kernel names whose token a session uses`);
  }
  if (!String(env.GATEWAY_CREDENTIAL_TICKET_SOCK || "").trim()) {
    out.push(`${named}: "auth": "person" needs GATEWAY_CREDENTIAL_TICKET_SOCK, the credential proxy that holds the tokens`);
  }
  return out;
}

/**
 * The credential proxy's view of GAS_MCP_SERVERS: each HTTP entry with
 * "auth": "person", as { name, url, oauth }. Throws on a shape error in one.
 */
export function personServersFromEnv(env = process.env) {
  const out = [];
  const names = new Set();
  readServerList(env).forEach((s, i) => {
    const name = String(s?.name ?? "");
    const where = `GAS_MCP_SERVERS[${i}] (${name})`;
    if (!s?.url) return;
    const oauth = personAuthOf(s, where);
    if (!oauth) return;
    if (!SERVER_NAME_RE.test(name)) throw new Error(`${where}: name must match ${SERVER_NAME_RE}`);
    if (names.has(name)) throw new Error(`GAS_MCP_SERVERS: ${name} is listed twice`);
    names.add(name);
    out.push({ name, url: httpsOrLoopback(s.url, `${where}: url`).href, oauth });
  });
  return out;
}
