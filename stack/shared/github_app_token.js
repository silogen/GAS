// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GitHub App installation tokens for the credential proxy. repository_ids is
// fail-open at GitHub if omitted — this module refuses that. The numeric id is
// authored on the catalog row; this file never resolves an id from a URL, lease,
// or argv. GET /repositories/{id} with the App JWT checks full_name against the
// catalog string (rename/transfer drift refuses). That GET+POST is a new
// availability coupling: a GitHub outage or rate-limited JWT fails a mint that
// a standing PAT would have unwrapped. id→full_name is cached for the token
// TTL so both die together.
//
// One mint for fetch and push: the token carries contents:write on the read
// leg by choice (simpler, one expiry). Blast radius is installation-scoped,
// repo-pinned, one hour — not "no standing credential." The App private key is
// still standing, same uid as the gateway.
//
// 401 after DELETE /installation/token is invalidation standing in for expiry
// (GitHub will not mint a shorter token). Remint is once per hop attempt.

import https from "node:https";
import { createSign } from "node:crypto";
import { readFileSync } from "node:fs";

export const GITHUB_APP_API_HOST = "api.github.com";
export const GITHUB_APP_API_VERSION = "2022-11-28";
export const GITHUB_APP_USER_AGENT = "gas-credential-proxy";

const STANDING_ENV = Object.freeze([
  "GITHUB_PAT",
  "EGRESS_GITHUB_TOKEN",
  "GITHUB_TOKEN",
  "GH_TOKEN",
]);

export function parseRepositoryId(value) {
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value) || value <= 0) return null;
    return value;
  }
  const s = String(value ?? "").trim();
  if (!/^[1-9][0-9]{0,15}$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n <= 0) return null;
  return n;
}

export function catalogFullName(value) {
  const s = String(value || "").trim();
  if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(s)) return "";
  return s;
}

export function namesMatch(a, b) {
  const x = String(a || "").trim().toLowerCase();
  const y = String(b || "").trim().toLowerCase();
  return Boolean(x) && x === y;
}

export function scrubStandingGithubEnv(env = process.env) {
  for (const key of STANDING_ENV) delete env[key];
  return env;
}

export function readGithubAppPrivateKey(env = process.env) {
  let pem = String(env.GITHUB_APP_PRIVATE_KEY || "").trim();
  if (pem) pem = pem.replace(/\\n/g, "\n");
  const file = String(env.GITHUB_APP_PRIVATE_KEY_FILE || "").trim();
  if (!pem && file) pem = readFileSync(file, "utf8");
  delete env.GITHUB_APP_PRIVATE_KEY;
  return String(pem || "").trim();
}

export function readGithubAppConfig(env = process.env) {
  scrubStandingGithubEnv(env);
  const appId = String(env.GITHUB_APP_ID || "").trim();
  const installationId = String(env.GITHUB_APP_INSTALLATION_ID || "").trim();
  const privateKey = readGithubAppPrivateKey(env);
  if (!appId || !installationId || !privateKey) {
    return { ok: false, reason: "github_app_config", appId: "", installationId: "", privateKey: "" };
  }
  if (!/^[1-9][0-9]{0,15}$/.test(installationId)) {
    return { ok: false, reason: "github_app_config", appId: "", installationId: "", privateKey: "" };
  }
  return { ok: true, reason: null, appId, installationId, privateKey };
}

function b64url(value) {
  const buf = Buffer.isBuffer(value) ? value : Buffer.from(String(value));
  return buf.toString("base64url");
}

export function signAppJwt(appId, privateKey, nowMs = Date.now()) {
  const iss = String(appId || "").trim();
  const pem = String(privateKey || "").trim();
  if (!iss || !pem) return null;
  const iat = Math.floor(nowMs / 1000) - 60;
  const exp = Math.floor(nowMs / 1000) + 600;
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ iat, exp, iss }));
  const data = `${header}.${payload}`;
  try {
    const sign = createSign("RSA-SHA256");
    sign.update(data);
    return `${data}.${sign.sign(pem).toString("base64url")}`;
  } catch {
    return null;
  }
}

export async function githubApi({
  method = "GET",
  path,
  auth,
  body = null,
  fetchImpl = null,
} = {}) {
  if (typeof fetchImpl === "function") {
    return fetchImpl({ method, path, auth, body });
  }
  const payload = body == null ? null : Buffer.from(typeof body === "string" ? body : JSON.stringify(body));
  return new Promise((resolve) => {
    const req = https.request(
      {
        hostname: GITHUB_APP_API_HOST,
        port: 443,
        path,
        method,
        headers: {
          accept: "application/vnd.github+json",
          "user-agent": GITHUB_APP_USER_AGENT,
          "x-github-api-version": GITHUB_APP_API_VERSION,
          authorization: auth,
          ...(payload
            ? { "content-type": "application/json", "content-length": payload.length }
            : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          let json = null;
          try {
            json = JSON.parse(buf.toString("utf8") || "null");
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode || 0, json, body: buf });
        });
      },
    );
    req.on("error", () => resolve({ status: 0, json: null, body: Buffer.alloc(0) }));
    req.end(payload);
  });
}

export function repositoryIdsRequired(repositoryIds) {
  if (!Array.isArray(repositoryIds) || repositoryIds.length === 0) {
    return { ok: false, reason: "repository_ids_required", ids: [] };
  }
  const ids = [];
  for (const raw of repositoryIds) {
    const id = parseRepositoryId(raw);
    if (id == null) return { ok: false, reason: "repository_ids_required", ids: [] };
    ids.push(id);
  }
  return { ok: true, reason: null, ids };
}

export function repositoryIdsOnCatalog(ids, catalogRepositoryId) {
  const want = parseRepositoryId(catalogRepositoryId);
  if (want == null) return { ok: false, reason: "repository_id_not_on_catalog" };
  if (!ids.length || ids.some((id) => id !== want)) {
    return { ok: false, reason: "repository_id_not_on_catalog" };
  }
  return { ok: true, reason: null };
}

export async function mintInstallationToken({
  appId,
  installationId,
  privateKey,
  repositoryIds,
  catalogRepositoryId,
  catalogRepo,
  nowMs = Date.now(),
  fetchImpl = null,
  nameCache = null,
} = {}) {
  const parsed = repositoryIdsRequired(repositoryIds);
  if (!parsed.ok) return { ok: false, reason: parsed.reason, token: null, expiresAt: 0, fullName: "", nameCache: null };
  const onCatalog = repositoryIdsOnCatalog(parsed.ids, catalogRepositoryId);
  if (!onCatalog.ok) {
    return { ok: false, reason: onCatalog.reason, token: null, expiresAt: 0, fullName: "", nameCache: null };
  }
  const wantName = catalogFullName(catalogRepo);
  if (!wantName) {
    return { ok: false, reason: "repository_id_name_mismatch", token: null, expiresAt: 0, fullName: "", nameCache: null };
  }
  const jwt = signAppJwt(appId, privateKey, nowMs);
  if (!jwt) {
    return { ok: false, reason: "github_app_config", token: null, expiresAt: 0, fullName: "", nameCache: null };
  }
  const id = parsed.ids[0];
  let fullName = "";
  let nextCache = nameCache;
  const cacheHit =
    nameCache &&
    parseRepositoryId(nameCache.id) === id &&
    namesMatch(nameCache.full_name, wantName) &&
    Number(nameCache.until) > nowMs;
  if (cacheHit) {
    fullName = nameCache.full_name;
  } else {
    const looked = await githubApi({
      method: "GET",
      path: `/repositories/${id}`,
      auth: `Bearer ${jwt}`,
      fetchImpl,
    });
    if (looked.status === 0) {
      return { ok: false, reason: "github_app_unavailable", token: null, expiresAt: 0, fullName: "", nameCache: null };
    }
    fullName = catalogFullName(looked.json?.full_name);
    if (!namesMatch(fullName, wantName)) {
      return {
        ok: false,
        reason: "repository_id_name_mismatch",
        token: null,
        expiresAt: 0,
        fullName,
        nameCache: null,
      };
    }
  }
  const posted = await githubApi({
    method: "POST",
    path: `/app/installations/${installationId}/access_tokens`,
    auth: `Bearer ${jwt}`,
    body: { repository_ids: parsed.ids },
    fetchImpl,
  });
  const token = String(posted.json?.token || "").trim();
  const expiresAt = Date.parse(String(posted.json?.expires_at || "")) || 0;
  if (posted.status < 200 || posted.status >= 300 || !token || !expiresAt) {
    const reason = posted.status === 0 ? "github_app_unavailable" : "github_app_mint";
    return { ok: false, reason, token: null, expiresAt: 0, fullName, nameCache: null };
  }
  nextCache = { id, full_name: fullName, until: expiresAt };
  return { ok: true, reason: null, token, expiresAt, fullName, nameCache: nextCache };
}

export async function invalidateInstallationToken(token, { fetchImpl = null } = {}) {
  const t = String(token || "").trim();
  if (!t) return { ok: false, reason: "unknown_token" };
  const out = await githubApi({
    method: "DELETE",
    path: "/installation/token",
    auth: `Bearer ${t}`,
    fetchImpl,
  });
  if (out.status === 204 || out.status === 200) return { ok: true, reason: null };
  if (out.status === 0) return { ok: false, reason: "github_app_unavailable" };
  return { ok: false, reason: "github_app_invalidate" };
}

export class GithubAppMinter {
  #appId;
  #installationId;
  #privateKey;
  #repositoryId;
  #catalogRepo;
  #fetchImpl;
  #now;
  #token = "";
  #tokenUntil = 0;
  #nameCache = null;

  constructor({
    appId,
    installationId,
    privateKey,
    repositoryId,
    catalogRepo,
    fetchImpl = null,
    now = () => Date.now(),
  } = {}) {
    this.#appId = appId;
    this.#installationId = installationId;
    this.#privateKey = privateKey;
    this.#repositoryId = parseRepositoryId(repositoryId);
    this.#catalogRepo = catalogFullName(catalogRepo);
    this.#fetchImpl = fetchImpl;
    this.#now = now;
  }

  currentToken() {
    return this.#token;
  }

  async mint({ force = false } = {}) {
    const nowMs = this.#now();
    if (!force && this.#token && this.#tokenUntil > nowMs + 60_000) {
      return { ok: true, reason: null, token: this.#token };
    }
    if (this.#repositoryId == null) {
      return { ok: false, reason: "repository_ids_required", token: null };
    }
    this.#token = "";
    this.#tokenUntil = 0;
    this.#nameCache = null;
    const minted = await mintInstallationToken({
      appId: this.#appId,
      installationId: this.#installationId,
      privateKey: this.#privateKey,
      repositoryIds: [this.#repositoryId],
      catalogRepositoryId: this.#repositoryId,
      catalogRepo: this.#catalogRepo,
      nowMs,
      fetchImpl: this.#fetchImpl,
      nameCache: this.#nameCache,
    });
    if (!minted.ok) return { ok: false, reason: minted.reason, token: null };
    this.#token = minted.token;
    this.#tokenUntil = minted.expiresAt;
    this.#nameCache = minted.nameCache;
    return { ok: true, reason: null, token: minted.token };
  }

  async invalidate() {
    const token = this.#token;
    if (!token) return { ok: false, reason: "unknown_token" };
    return invalidateInstallationToken(token, { fetchImpl: this.#fetchImpl });
  }
}
