// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Installation-token material lives here, not in the gateway Node env. The
// grant names a handle; apply issues a short-lived synthetic ticket; git uses
// that ticket. This process swaps ticket -> current vault secret on the HTTP
// hop. Returning the secret to the caller is not an API. Under the gateway's
// uid this is not Q3 isolation; the installed services run it as gas-cred,
// whose key and memory the gateway's account cannot read. Either way it is not
// "no standing credential" — the App private key is still standing.
//
// Fetch and push share one installation token (contents:write on the read
// leg is a choice). Ticketed 401 remints once per hop; a second 401 refuses
// (no spin). Anonymous 401 is git's first Basic probe and does not remint.
// 403/404 is out of scope and does not remint. A mint failure refuses the
// in-flight request; it does not forward anonymously or with a stale secret.
//
// /ticket, /revoke, and /invalidate-installation-token are unix-socket
// (mode 0600, or 0660 to the gateway's group when this process has its own
// uid) only. Node cannot see a unix-socket caller's uid, so the socket's
// owner, group and mode are the whole check. The git hop is TCP loopback
// /tls/github.com. A ticket is a bearer for its TTL; redeem reads the current
// handle secret so remint updates in-flight hops. Exit-revoke is best-effort;
// TTL is the bound.
//
// With a broker (GAS_BROKER_PROXY_SOCKET), a ticket is issued for one
// purpose, and only once the broker says that purpose is backed by live
// STATE: a fetch ticket by a frozen export from a live writer lease (the
// fetch reads the dest tip the grant will bind, so there is no grant yet), a
// push ticket by a live, unspent grant. The hop holds a ticket to its purpose:
// a fetch ticket reaches only upload-pack; a push ticket reaches only
// receive-pack, and its one ref update must be the grant's repo, ref, old tip
// and new commit. The ticket routes a hop but does not authorise it alone:
// before each send upstream the hop asks the broker again, so a lease revoked
// after the ticket was issued stops the fetch or the push. No answer is a no.
//
// Per-person sign-in to outside MCP servers (shared/person_signin.js) adds a
// sign-in socket, where the kernel names the person signing in, and
// /person-token on the ticket socket, which gives the gateway one request's
// access token of the person whose session it is, once the broker says the
// session's root lease is live and that person's. Without an App the proxy
// runs for sign-in alone, with no git hop.

import http from "node:http";
import https from "node:https";
import { randomBytes } from "node:crypto";
import { chmodSync, chownSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { GITHUB_CREDENTIAL_HANDLE } from "./effect_grant.js";
import { PULL_REQUESTS_WRITE, githubRefusal } from "./github_app_token.js";
import { isHeadSha, pullRequestDigest, pullRequestTextRefusal } from "./pull_request.js";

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

  /** `scope` is what the broker allowed this ticket for; null without a broker. */
  issueTicket(handle, scope = null) {
    const h = String(handle || "").trim();
    const secret = this.#secrets.get(h);
    if (!secret) return { ok: false, reason: "unknown_handle", ticket: null };
    this.#gc();
    let ticket = `tkt_${randomBytes(24).toString("hex")}`;
    if (ticket === secret) ticket = `tkt_${randomBytes(24).toString("hex")}`;
    this.#tickets.set(ticket, { handle: h, exp: Date.now() + this.#ttlMs, scope });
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
    return { ok: true, reason: null, secret, handle: row.handle, scope: row.scope ?? null };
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

/** The ticket an Authorization header carries, and its scheme; null if none. */
function ticketFromAuthorization(authorization) {
  if (!authorization) return null;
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
    return { scheme: "basic", ticket: user.startsWith("tkt_") ? user : pass };
  }
  if (/^bearer$/i.test(scheme)) return { scheme: "bearer", ticket: rest };
  return null;
}

/** Rewrite Authorization so the outbound hop carries the current vault secret. */
export function swapAuthHeader(authorization, vault) {
  if (!authorization || !vault) return null;
  const presented = ticketFromAuthorization(authorization);
  if (!presented) return null;
  const redeemed = vault.redeem(presented.ticket);
  if (!redeemed.ok) return null;
  return presented.scheme === "basic"
    ? `Basic ${Buffer.from(`x-access-token:${redeemed.secret}`).toString("base64")}`
    : `Bearer ${redeemed.secret}`;
}

/** The purpose-bound scope of a live ticket in `authorization`, or null. */
function scopeOf(authorization, vault) {
  const presented = ticketFromAuthorization(authorization);
  const redeemed = presented ? vault.redeem(presented.ticket) : null;
  return redeemed?.ok ? { scope: redeemed.scope } : null;
}

const SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const GIT_PATH = /^\/([^/]+)\/([^/]+?)(?:\.git)?\/(info\/refs|git-upload-pack|git-receive-pack)$/;

/** Which git smart-HTTP endpoint a hop path is, and on which repo. */
export function gitEndpoint(method, path) {
  let url;
  try {
    url = new URL(String(path || "/"), "https://github.com");
  } catch {
    return null;
  }
  const m = GIT_PATH.exec(url.pathname);
  if (!m) return null;
  const repo = `${m[1]}/${m[2]}`.toLowerCase();
  if (m[3] === "info/refs") {
    const service = url.searchParams.get("service");
    if (method !== "GET" || (service !== "git-upload-pack" && service !== "git-receive-pack")) return null;
    return { repo, service, advertise: true };
  }
  return method === "POST" ? { repo, service: m[3], advertise: false } : null;
}

/**
 * The ref updates at the head of a receive-pack request: one pkt-line per
 * update, "<old> <new> <ref>" (the first followed by NUL and capabilities),
 * then a flush. Null if the body does not start with plain ref updates.
 */
export function receivePackCommands(body) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body || "");
  const out = [];
  let at = 0;
  while (at + 4 <= buf.length) {
    const head = buf.toString("latin1", at, at + 4);
    if (!/^[0-9a-f]{4}$/i.test(head)) return null;
    const len = parseInt(head, 16);
    if (len === 0) return out.length ? out : null;
    if (len < 5 || at + len > buf.length || out.length >= 64) return null;
    let line = buf.toString("utf8", at + 4, at + len);
    at += len;
    if (line.endsWith("\n")) line = line.slice(0, -1);
    const nul = line.indexOf("\0");
    if (nul !== -1) line = line.slice(0, nul);
    const [old, next, ref, ...extra] = line.split(" ");
    if (extra.length || !SHA.test(old || "") || !SHA.test(next || "") || !ref) return null;
    out.push({ old, new: next, ref });
  }
  return null;
}

function qualifiedRef(ref) {
  const r = String(ref || "");
  return r.startsWith("refs/") ? r : `refs/heads/${r}`;
}

/** Can a ticket with `scope` make this hop at all (before its body)? */
export function scopeAllowsRequest(scope, { method, path }) {
  const endpoint = gitEndpoint(method, path);
  if (!endpoint || !scope) return false;
  if (scope.purpose === "fetch") return endpoint.service === "git-upload-pack";
  if (scope.purpose === "push") {
    return endpoint.service === "git-receive-pack" && endpoint.repo === String(scope.repo || "").toLowerCase();
  }
  return false;
}

/** A push body is the grant's one ref update: its ref, old tip and new commit. */
export function pushMatchesScope(body, scope) {
  const commands = receivePackCommands(body);
  if (!commands || commands.length !== 1) return false;
  const [update] = commands;
  const precondition = String(scope?.precondition || "");
  const old = /^0+$/.test(precondition) ? "0".repeat(update.old.length) : precondition;
  return update.ref === qualifiedRef(scope?.ref) && update.old === old && update.new === scope?.commit_sha;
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

function hopRefuse(reason) {
  const text = `${String(reason || "broker_refused")}\n`;
  return {
    status: 403,
    headers: { "content-type": "text/plain", "content-length": Buffer.byteLength(text) },
    body: Buffer.from(text),
  };
}

/** Ticketed 401 remints once, then refuse. Anonymous 401 does not remint.
 *  `beforeSend`, when given, is asked before every send upstream; a no
 *  refuses the hop and nothing is sent. `onSend` is called with its answer
 *  right before the send, and what it returns with the status after it. */
export async function hopWithRemint({
  vault,
  handle,
  minter,
  requestUpstream,
  spec,
  body,
  authorizationHeader,
  streamTo,
  beforeSend = null,
  onSend = null,
} = {}) {
  let authorization = swapAuthHeader(authorizationHeader, vault);
  if (authorizationHeader && !authorization) {
    return { status: 401, headers: {}, body: Buffer.alloc(0) };
  }
  const upstream = requestUpstream || gitHttpsUpstream;
  let reminted = false;
  for (;;) {
    let answered = null;
    const headers = hopSafeHeaders(spec.headers, { host: spec.hostname, authorization });
    if (beforeSend) {
      const asked = await beforeSend();
      if (!asked?.ok) return hopRefuse(asked?.reason);
      answered = onSend?.(asked) ?? null;
    }
    const out = await upstream({ ...spec, headers, body, method: spec.method, streamTo });
    answered?.(out?.status || 0);
    if (out?.streamed) return out;
    const status = out?.status || 0;
    if (status !== 401 || reminted || !minter || !authorization) return out;
    reminted = true;
    const minted = await minter.mint({ force: true });
    if (!minted?.ok || !minted.token) {
      if (minted?.detail) console.error(`credential proxy: ${minted.reason}: GitHub answered ${minted.detail}`);
      return mintRefuse(minted?.reason);
    }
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

const TICKET_PURPOSES = new Set(["fetch", "push"]);

async function handleTicket(req, res, vault, broker = null) {
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  let handle = "";
  let json;
  try {
    json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
    handle = String(json.handle || "");
  } catch {
    sendJson(res, 400, { ok: false, reason: "invalid_handle" });
    return;
  }
  let scope = null;
  if (broker) {
    if (!TICKET_PURPOSES.has(json.purpose) || typeof json.command_id !== "string" || !json.command_id) {
      sendJson(res, 403, { ok: false, reason: "ticket_scope" });
      return;
    }
    const checked = await broker({
      op: "ticket.check",
      purpose: json.purpose,
      command_id: json.command_id,
      campaign_id: typeof json.campaign_id === "string" ? json.campaign_id : null,
    });
    if (!checked.ok || checked.scope?.purpose !== json.purpose) {
      sendJson(res, 403, { ok: false, reason: checked.error || "broker_refused", ...(checked.withdrawal ? { withdrawal: checked.withdrawal } : {}) });
      return;
    }
    scope = checked.scope;
  }
  const issued = vault.issueTicket(handle, scope);
  if (!issued.ok) {
    sendJson(res, 403, { ok: false, reason: issued.reason });
    return;
  }
  sendJson(res, 200, { ok: true, ticket: issued.ticket, handle: issued.handle });
}

export const PULL_REQUEST_PATH = "/pull-request";
const MAX_PULL_REQUEST_BODY = 64 * 1024;
const SAFE_NWO = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;

/**
 * POST /pull-request {approval_id, repo, base, head, title, body}: opens that
 * one pull request once the broker says an approval approved exactly it
 * (checkPullRequest), with a token minted for it alone, pull_requests:write
 * and contents:read, nothing else. Without a broker nothing vouches for the approval, so it
 * is refused. Answers {ok, number, html_url} or {ok: false, reason}.
 */
/** One value of a log line: the broker's and the request's text cannot start another line or field. */
function logField(value) {
  return String(value ?? "-").replace(/[^\x21-\x7e]/g, "?").slice(0, 200) || "-";
}

/**
 * The proxy's record of an effect the broker allowed: a line right before the
 * send, and the returned function's line with what the git host answered. Both
 * name the broker's `check_id`, so a send can be matched to its
 * axis.ticket.checked row; a send cut off midway has only the first.
 */
function logSend(log, { check_id, what }) {
  const line = `credential proxy: check_id=${logField(check_id)} ${what.map(logField).join(" ")}`;
  log(`${line} sending`);
  return (status) => log(`${line} -> ${status || "no answer"}`);
}

async function handlePullRequest(req, res, minter, broker, log) {
  if (req.method !== "POST") return sendJson(res, 405, { ok: false, reason: "method" });
  if (!broker) return sendJson(res, 403, { ok: false, reason: "pull_request_needs_broker" });
  if (typeof minter?.withToken !== "function") return sendJson(res, 404, { ok: false, reason: "not_found" });
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > MAX_PULL_REQUEST_BODY) return sendJson(res, 413, { ok: false, reason: "too_large" });
    chunks.push(c);
  }
  let ask;
  try {
    ask = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
  } catch {
    return sendJson(res, 400, { ok: false, reason: "invalid_request" });
  }
  const fields = ["approval_id", "repo", "base", "head", "head_sha", "title"];
  if (!ask || fields.some((k) => typeof ask[k] !== "string" || !ask[k])) return sendJson(res, 400, { ok: false, reason: "invalid_request" });
  if (!isHeadSha(ask.head_sha)) return sendJson(res, 400, { ok: false, reason: "bad_head_sha" });
  const body = typeof ask.body === "string" ? ask.body : "";
  const textRefusal = pullRequestTextRefusal({ title: ask.title, body });
  if (textRefusal) return sendJson(res, 400, { ok: false, reason: textRefusal });
  const pr = { repo: ask.repo, base: ask.base, head: ask.head, head_sha: ask.head_sha, title: ask.title, body };
  const checked = await broker({
    op: "ticket.check",
    purpose: "pull_request",
    approval_id: ask.approval_id,
    repo: pr.repo,
    base: pr.base,
    head: pr.head,
    head_sha: pr.head_sha,
    digest: pullRequestDigest(pr),
  });
  const scope = checked?.scope;
  if (!checked?.ok || scope?.purpose !== "pull_request" || !SAFE_NWO.test(String(scope.repo || "")) || !isHeadSha(scope.head_sha)) {
    return sendJson(res, 403, { ok: false, reason: checked?.error || "broker_refused" });
  }
  // The approval names a commit; the branch is a name that can move. GitHub
  // takes `head` only as a branch, so check it before, and the opened pull
  // request after: a push between the two still cannot get a different commit opened.
  const refPath = scope.head.split("/").map(encodeURIComponent).join("/");
  const out = await minter.withToken(PULL_REQUESTS_WRITE, scope.repo, async (call) => {
    const ref = await call({ method: "GET", path: `/repos/${scope.repo}/git/ref/heads/${refPath}` });
    const at = ref?.status === 200 ? String(ref.json?.object?.sha || "") : "";
    if (at !== scope.head_sha) {
      return { refused: "head_moved", detail: at ? `${scope.head} is at ${at.slice(0, 12)}` : `GitHub has no branch ${scope.head} (${ref?.status ?? 0})` };
    }
    const answered = logSend(log, { check_id: checked.check_id, what: ["pull_request", ask.approval_id, "POST", scope.repo] });
    const created = await call({
      method: "POST",
      path: `/repos/${scope.repo}/pulls`,
      body: { title: pr.title, body: pr.body, head: scope.head, base: scope.base },
    });
    answered(created?.status);
    const number = created?.json?.number;
    if (created?.status === 201 && Number.isInteger(number) && created.json?.head?.sha !== scope.head_sha) {
      const closed = await call({ method: "PATCH", path: `/repos/${scope.repo}/pulls/${number}`, body: { state: "closed" } });
      const how = closed?.status === 200 ? "closed" : `left open, GitHub answered ${closed?.status ?? 0} to closing it`;
      return { refused: "head_moved_after_open", detail: `#${number} ${how}` };
    }
    return { created };
  });
  if (!out.ok) {
    if (out.detail) console.error(`[credential-proxy] pull request ${ask.approval_id}: ${out.reason} ${out.detail}`);
    return sendJson(res, 502, { ok: false, reason: out.reason, ...(out.reason === "github_app_permission" && out.detail ? { detail: out.detail } : {}) });
  }
  if (out.value.refused) {
    console.error(`[credential-proxy] pull request ${ask.approval_id}: ${out.value.refused} ${out.value.detail}`);
    return sendJson(res, 409, { ok: false, reason: out.value.refused, detail: out.value.detail });
  }
  const answer = out.value.created;
  if (answer?.status !== 201 || !Number.isInteger(answer.json?.number)) {
    console.error(`[credential-proxy] pull request ${ask.approval_id}: GitHub ${githubRefusal(answer)}`);
    return sendJson(res, 502, { ok: false, reason: "github_refused", status: answer?.status ?? 0, detail: githubRefusal(answer) });
  }
  return sendJson(res, 200, { ok: true, number: answer.json.number, html_url: String(answer.json.html_url || "") });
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
  const scoped = req.headers.authorization ? scopeOf(req.headers.authorization, vault) : null;
  if (scoped && (scoped.scope || hop.requireScope)) {
    return scopedHop(req, res, vault, hop, spec, scoped.scope);
  }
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

function refuseHop(res, status, reason) {
  if (res.headersSent) return;
  res.writeHead(status, { "content-type": "text/plain" });
  res.end(`${reason}\n`);
}

function sameScope(a, b) {
  const keys = new Set([...Object.keys(a || {}), ...Object.keys(b || {})]);
  for (const k of keys) {
    if ((a?.[k] ?? null) !== (b?.[k] ?? null)) return false;
  }
  return true;
}

/**
 * The broker's answer, asked again at the hop: is what this ticket was issued
 * for still backed by live leases? The ticket was checked when it was issued;
 * a lease revoked since then must stop the hop, so the ticket alone does not
 * authorise it. No answer is a no.
 */
export async function askBrokerAtHop(broker, scope) {
  let answer;
  try {
    answer = await broker({
      op: "ticket.check",
      stage: "effect",
      purpose: scope.purpose,
      command_id: scope.command_id,
      campaign_id: scope.campaign_id ?? null,
    });
  } catch {
    return { ok: false, reason: "broker_unavailable" };
  }
  if (!answer?.ok) return { ok: false, reason: answer?.error || "broker_refused" };
  if (!sameScope(answer.scope, scope)) return { ok: false, reason: "ticket_scope" };
  return { ok: true, reason: null, check_id: answer.check_id ?? null };
}

/** A purpose-bound ticket's hop: buffered, so a push body is checked before
 *  anything reaches github.com. A ticket without a scope is refused here.
 *  With a broker, it is asked again before each send. */
async function scopedHop(req, res, vault, hop, spec, scope) {
  if (!scope || !scopeAllowsRequest(scope, { method: req.method, path: spec.path })) {
    req.resume();
    refuseHop(res, 403, "ticket_scope");
    return;
  }
  let body = Buffer.alloc(0);
  try {
    body = await readHopBody(req);
  } catch {
    refuseHop(res, 413, "body_too_large");
    return;
  }
  if (scope.purpose === "push" && req.method === "POST" && !pushMatchesScope(body, scope)) {
    refuseHop(res, 403, "ref_update_not_granted");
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
    beforeSend: hop.broker ? () => askBrokerAtHop(hop.broker, scope) : null,
    onSend: ({ check_id }) => {
      const { service, repo } = gitEndpoint(req.method, spec.path) ?? {};
      return logSend(hop.log, { check_id, what: [scope.purpose, scope.command_id, req.method, service, repo] });
    },
  });
  if (out?.streamed) return;
  writeHop(res, out);
}

function ticketSockPath() {
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\gas-cred-${randomBytes(8).toString("hex")}`;
  }
  return join(tmpdir(), `gas-cred-${randomBytes(8).toString("hex")}.sock`);
}

/** A person's access token for one request of the gateway's (shared/person_signin.js tokenFor). */
async function handlePersonToken(req, res, person) {
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  if (!person) {
    sendJson(res, 404, { ok: false, reason: "not_found" });
    return;
  }
  let json;
  try {
    json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
  } catch {
    sendJson(res, 400, { ok: false, reason: "bad_body" });
    return;
  }
  const out = await person.tokenFor({
    server: json.server,
    url: json.url,
    lease_id: json.lease_id,
    uid: json.uid,
    session: typeof json.session === "string" ? json.session : null,
    stale_generation: typeof json.stale_generation === "string" ? json.stale_generation : null,
  });
  sendJson(res, out.ok ? 200 : 403, out);
}

/** A desk server's header values for one request of the gateway's (shared/desk_secrets.js headersFor). */
async function handleDeskHeaders(req, res, desk) {
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  if (!desk) {
    sendJson(res, 404, { ok: false, reason: "not_found" });
    return;
  }
  let json;
  try {
    json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
  } catch {
    sendJson(res, 400, { ok: false, reason: "bad_body" });
    return;
  }
  const out = await desk.headersFor({
    server: json.server,
    url: json.url,
    lease_id: json.lease_id,
    uid: json.uid,
    session: typeof json.session === "string" ? json.session : null,
  });
  sendJson(res, out.ok ? 200 : 403, out);
}

/** Listens on a unix socket open to `gid` (0660) or to this account alone (0600). */
function listenSocket(server, path, gid, what) {
  if (process.platform !== "win32") {
    try {
      unlinkSync(path);
    } catch {
      /* fresh */
    }
  }
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, () => {
      if (process.platform === "win32") {
        resolve({ server, path });
        return;
      }
      try {
        // Its own uid: open to the socket's group, nobody else. Giving the
        // socket that group needs this account to be in it.
        if (Number.isInteger(gid)) chownSync(path, -1, gid);
        chmodSync(path, Number.isInteger(gid) ? 0o660 : 0o600);
      } catch (err) {
        server.close(() => reject(new Error(`${what} ${path}: ${err.code || err.message}`)));
        return;
      }
      resolve({ server, path });
    });
  });
}

function closeSocket(held) {
  return new Promise((done) => {
    held.server.close(() => {
      if (process.platform !== "win32") {
        try {
          unlinkSync(held.path);
        } catch {
          /* already gone */
        }
      }
      done();
    });
  });
}

function listenTicket(vault, { minter, log, broker = null, path: fixedPath = null, gid = null, person = null, desk = null } = {}) {
  const path = fixedPath || ticketSockPath();
  const server = http.createServer((req, res) => {
    const url = String(req.url || "");
    if (url === "/person-token" || url.startsWith("/person-token?")) {
      handlePersonToken(req, res, person).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
      });
      return;
    }
    if (url === "/desk-headers" || url.startsWith("/desk-headers?")) {
      handleDeskHeaders(req, res, desk).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
      });
      return;
    }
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
    if (url === PULL_REQUEST_PATH) {
      handlePullRequest(req, res, minter, broker, log).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
      });
      return;
    }
    const route = url === "/revoke" || url.startsWith("/revoke?") ? handleRevoke : handleTicket;
    if (url === "/ticket" || url.startsWith("/ticket?") || url === "/revoke" || url.startsWith("/revoke?")) {
      route(req, res, vault, broker).catch(() => {
        if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
      });
      return;
    }
    sendJson(res, 404, { ok: false, reason: "not_found" });
  });
  return listenSocket(server, path, gid, "ticket socket");
}

const MAX_SIGNIN_BODY = 16 * 1024;

/**
 * The sign-in socket (scripts/gas_signin.mjs, scripts/gas_mcp.mjs): the
 * kernel names the caller, and the caller signs in, looks or signs out, or
 * sets their desk servers' header values, as that uid only. Root, this
 * account and the gateway's are refused: none is a person. `signin` or `desk`
 * may be null, and their paths are then unknown.
 */
function signinServer(signin, { desk = null, peerOf = () => null, ownUid = null, gatewayUid = null, log = () => {} }) {
  const refusalFor = (peer) => {
    if (!peer || !Number.isInteger(peer.uid) || peer.uid < 0) return "peer_unreadable";
    if (peer.uid === 0) return "peer_is_root";
    if (ownUid !== null && peer.uid === ownUid) return "peer_is_the_proxy";
    if (gatewayUid !== null && peer.uid === gatewayUid) return "peer_is_the_gateway";
    return null;
  };
  const bodyOf = async (req) => {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > MAX_SIGNIN_BODY) return null;
      chunks.push(c);
    }
    try {
      const json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
      return json && typeof json === "object" && !Array.isArray(json) ? json : null;
    } catch {
      return null;
    }
  };
  return http.createServer((req, res) => {
    (async () => {
      const url = String(req.url || "").split("?")[0];
      const peer = peerOf(req.socket);
      const why = refusalFor(peer);
      if (why) {
        log(`person sign-in: refused uid ${peer?.uid ?? "?"} (pid ${peer?.pid ?? "?"}): ${why}`);
        sendJson(res, 403, { ok: false, reason: why });
        return;
      }
      const uid = peer.uid;
      const isDesk = ["/desk/status", "/desk/secret", "/desk/secret/undo", "/desk/secret/commit", "/desk/secret/remove"].includes(url);
      if (isDesk ? !desk : !signin) return sendJson(res, 404, { ok: false, reason: "not_found" });
      if (url === "/signin/status" || url === "/desk/status") {
        if (req.method !== "GET") return sendJson(res, 405, { ok: false, reason: "method" });
        return sendJson(res, 200, { ok: true, uid, servers: isDesk ? desk.status(uid) : signin.status(uid) });
      }
      if (req.method !== "POST") return sendJson(res, 405, { ok: false, reason: "method" });
      const body = await bodyOf(req);
      if (!body) return sendJson(res, 400, { ok: false, reason: "bad_body" });
      let out;
      if (url === "/signin/start") out = await signin.start(uid, body.server);
      else if (url === "/signin/finish") out = await signin.finish(uid, body.signin_id, { redirect: body.redirect ?? null });
      else if (url === "/signout") out = signin.signout(uid, body.server);
      else if (url === "/desk/secret") out = desk.set(uid, { server: body.server, url: body.url, headers: body.headers });
      else if (url === "/desk/secret/undo") out = desk.undo(uid, body.server, body.set_id);
      else if (url === "/desk/secret/commit") out = desk.commit(uid, body.server, body.set_id);
      else if (url === "/desk/secret/remove") out = desk.remove(uid, body.server);
      else return sendJson(res, 404, { ok: false, reason: "not_found" });
      return sendJson(res, out.ok ? 200 : 403, { ...out, uid });
    })().catch(() => {
      if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "proxy_failed" });
    });
  });
}

/**
 * The credential proxy. `secret` is the GitHub App installation token the git
 * hop swaps tickets for; `person` ({ signin: shared/person_signin.js
 * PersonSignin, desk: shared/desk_secrets.js DeskSecrets, sockPath, sockGid,
 * peerOf, ownUid, gatewayUid, log }) adds the sign-in socket and the ticket
 * socket's /person-token and /desk-headers; either of signin and desk may be
 * null. With person and no secret there is no git hop: url is null.
 */
export async function startCredentialProxy({
  secret = null,
  handle = GITHUB_CREDENTIAL_HANDLE,
  host = "127.0.0.1",
  port = 0,
  ttlMs = TICKET_TTL_MS,
  pipeUpstream: pipeUpstreamFn = pipeUpstream,
  minter = null,
  requestUpstream = null,
  broker = null,
  ticketSockPath: fixedTicketSock = null,
  ticketSockGid = null,
  person = null,
  log = (m) => console.error(m),
} = {}) {
  const vault = new CredentialVault({ ttlMs });
  const gitHop = secret !== null || !person;
  if (gitHop) {
    const put = vault.put(handle, secret);
    if (!put.ok) throw new Error(put.reason || "invalid_handle");
  }
  const gitServer = gitHop ? gitHopServer(vault, { minter, handle, requestUpstream, broker, pipeUpstreamFn, log }) : null;
  if (gitServer) {
    await new Promise((resolve, reject) => {
      gitServer.once("error", reject);
      gitServer.listen(port, host, resolve);
    });
  }
  const held = [];
  const closeAll = async () => {
    for (const h of held.reverse()) await closeSocket(h);
    held.length = 0;
    if (gitServer) await new Promise((done) => gitServer.close(() => done()));
  };
  try {
    held.push(
      await listenTicket(vault, { minter, log, broker, path: fixedTicketSock, gid: ticketSockGid, person: person?.signin ?? null, desk: person?.desk ?? null }),
    );
    if (person) {
      const server = signinServer(person.signin, person);
      held.push(await listenSocket(server, person.sockPath || signinSockPath(), person.sockGid ?? null, "sign-in socket"));
    }
  } catch (err) {
    await closeAll();
    throw err;
  }
  return {
    url: gitServer ? `http://${host}:${gitServer.address().port}` : null,
    ticketSock: held[0].path,
    signinSock: held[1]?.path ?? null,
    handle: gitHop ? handle : null,
    close: closeAll,
  };
}

function signinSockPath() {
  if (process.platform === "win32") return `\\\\.\\pipe\\gas-signin-${randomBytes(8).toString("hex")}`;
  return join(tmpdir(), `gas-signin-${randomBytes(8).toString("hex")}.sock`);
}

function gitHopServer(vault, { minter, handle, requestUpstream, broker, pipeUpstreamFn, log }) {
  // With a broker every ticket carries a scope, the hop requires one, and
  // the broker is asked again before each send.
  const hop = { minter, handle, requestUpstream, broker, log, requireScope: Boolean(broker) };
  return http.createServer((req, res) => {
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

/** `scope` names what the ticket is for, {purpose: fetch|push, command_id,
 *  campaign_id?}; a proxy with a broker refuses a ticket without one. */
export function issueTicketHttp(ticketSock, handle, scope = null) {
  const body = { handle: String(handle || "") };
  if (scope) {
    body.purpose = scope.purpose;
    body.command_id = scope.command_id;
    if (scope.campaign_id) body.campaign_id = scope.campaign_id;
  }
  return ticketRequest(ticketSock, "/ticket", body);
}

export function revokeTicketHttp(ticketSock, ticket) {
  return ticketRequest(ticketSock, "/revoke", { ticket: String(ticket || "") });
}

export function invalidateInstallationTokenHttp(ticketSock) {
  return ticketRequest(ticketSock, INVALIDATE_INSTALLATION_TOKEN_PATH, {});
}

// A token request may wait for a refresh at the authorization server.
const PERSON_TOKEN_TIMEOUT_MS = 45_000;

/**
 * The gateway's ask for one request's access token (/person-token):
 * { server, url, lease_id, uid, session, stale_generation? }. Resolves
 * { ok, access_token, generation, expires_at } or { ok: false, reason };
 * never rejects.
 */
export function personTokenHttp(ticketSock, ask, { timeoutMs = PERSON_TOKEN_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (!sock) {
      resolve({ ok: false, reason: "no_proxy" });
      return;
    }
    const body = JSON.stringify(ask);
    const req = http.request(
      {
        socketPath: sock,
        path: "/person-token",
        method: "POST",
        agent: false,
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let json = {};
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          } catch {
            /* not JSON */
          }
          resolve(
            res.statusCode === 200 && json.ok === true && typeof json.access_token === "string"
              ? json
              : { ok: false, reason: typeof json.reason === "string" ? json.reason : "proxy_refused" },
          );
        });
      },
    );
    req.on("error", () => resolve({ ok: false, reason: "no_proxy" }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_proxy" });
    });
    req.end(body);
  });
}

const DESK_HEADERS_TIMEOUT_MS = 15_000;

/**
 * The gateway's ask for a desk server's header values for one request
 * (/desk-headers): { server, url, lease_id, uid, session }. Resolves
 * { ok, headers } or { ok: false, reason }; never rejects.
 */
export function deskHeadersHttp(ticketSock, ask, { timeoutMs = DESK_HEADERS_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (!sock) {
      resolve({ ok: false, reason: "no_proxy" });
      return;
    }
    const body = JSON.stringify(ask);
    const req = http.request(
      {
        socketPath: sock,
        path: "/desk-headers",
        method: "POST",
        agent: false,
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let json = {};
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          } catch {
            /* not JSON */
          }
          const ok = res.statusCode === 200 && json.ok === true && json.headers && typeof json.headers === "object";
          resolve(ok ? { ok: true, headers: json.headers } : { ok: false, reason: typeof json.reason === "string" ? json.reason : "proxy_refused" });
        });
      },
    );
    req.on("error", () => resolve({ ok: false, reason: "no_proxy" }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_proxy" });
    });
    req.end(body);
  });
}

const PULL_REQUEST_TIMEOUT_MS = 30_000;

/**
 * The gateway's ask to open one approved pull request (/pull-request):
 * {approval_id, repo, base, head, title, body}. Resolves {ok, number,
 * html_url} or {ok: false, reason, status?, detail?}; never rejects.
 */
export function openPullRequestHttp(ticketSock, ask, { timeoutMs = PULL_REQUEST_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (!sock) {
      resolve({ ok: false, reason: "no_proxy" });
      return;
    }
    const body = JSON.stringify(ask);
    const req = http.request(
      {
        socketPath: sock,
        path: PULL_REQUEST_PATH,
        method: "POST",
        agent: false,
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let json = {};
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
          } catch {
            /* not JSON */
          }
          if (res.statusCode === 200 && json.ok === true && Number.isInteger(json.number)) {
            resolve({ ok: true, number: json.number, html_url: String(json.html_url || "") });
            return;
          }
          resolve({
            ok: false,
            reason: typeof json.reason === "string" ? json.reason : "proxy_refused",
            ...(Number.isInteger(json.status) ? { status: json.status } : {}),
            ...(typeof json.detail === "string" ? { detail: json.detail.slice(0, 300) } : {}),
          });
        });
      },
    );
    req.on("error", () => resolve({ ok: false, reason: "no_proxy" }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_proxy" });
    });
    req.end(body);
  });
}

export async function resolveApplyTicket(handle, env, { issueTicket, testSeam = false, scope = null } = {}) {
  if (typeof issueTicket === "function") {
    const out = await issueTicket(handle, scope);
    const ticket = String(out?.ticket || "");
    if (out?.ok && ticket.startsWith("tkt_")) {
      return { ok: true, reason: null, ticket, handle };
    }
    return { ok: false, reason: out?.reason || "unwrap_empty", ticket: null };
  }
  const sock = credentialTicketSock(env);
  if (sock) return issueTicketHttp(sock, handle, scope);
  if (credentialProxyUrl(env)) return { ok: false, reason: "no_ticket_sock", ticket: null };
  if (testSeam) return { ok: true, reason: "test_seam", ticket: TEST_TICKET };
  return { ok: false, reason: "no_proxy", ticket: null };
}
