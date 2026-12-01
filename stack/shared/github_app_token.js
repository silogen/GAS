// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GitHub App installation tokens for the credential proxy. repository_ids is
// fail-open at GitHub if omitted — this module refuses that. The numeric id is
// authored on the catalog row; this file never resolves an id from a URL, lease,
// or argv. The mint 201 is the pin: repositories[] is this token's actual
// scope (exactly one entry, catalog id and name), and permissions.contents
// must be write. Absent repositories[] is an unscoped token — GitHub confirming
// the fail-open — and is DELETE + refuse. The App JWT is not used on general
// repository endpoints.
//
// One mint for fetch and push: the token carries contents:write on the read
// leg by choice (simpler, one expiry). Blast radius is installation-scoped,
// repo-pinned, permission-pinned, one hour — not "no standing credential."
// The App private key is still standing, same uid as the gateway, and still
// sits in the Node heap after load; a mode-600 key file is a reduction, not
// elimination. GITHUB_APP_PRIVATE_KEY (env PEM) is refused: fail-closed at
// start. Deleting it from process.env does not clear /proc/pid/environ.
//
// 401 after DELETE /installation/token is invalidation standing in for expiry
// (GitHub will not mint a shorter token). Remint is once per hop attempt.
// A hung mint must not wedge the proxy: githubApi times out.

import https from "node:https";
import { createSign } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import { PRIVATE_KEY_HEADER, PROVIDER_KEY_SHAPES } from "./credential_shapes.js";

export const GITHUB_APP_API_HOST = "api.github.com";
export const GITHUB_APP_API_VERSION = "2022-11-28";
export const GITHUB_APP_USER_AGENT = "gas-credential-proxy";
export const GITHUB_API_TIMEOUT_MS = 15_000;
export const GITHUB_HTTPS_REMOTE_PREFIX = "https://github.com/";

const STANDING_ENV = Object.freeze([
  "GITHUB_PAT",
  "EGRESS_GITHUB_TOKEN",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "GITHUB_APP_PRIVATE_KEY",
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

function stripGitDecorations(value) {
  let s = String(value || "").trim();
  s = s.replace(/\/+$/g, "");
  s = s.replace(/\.git$/i, "");
  s = s.replace(/\/+$/g, "");
  return s;
}

/** Lowercase owner/name, or empty if the string is not a github.com dest. */
export function canonicalGithubNwo(value) {
  const s = stripGitDecorations(value);
  if (!s) return "";
  const direct = catalogFullName(s);
  if (direct) return direct.toLowerCase();
  let owner = "";
  let name = "";
  const https = s.match(/^https:\/\/github\.com\/([^/]+)\/([^/]+)$/i);
  const ssh = s.match(/^git@github\.com:([^/]+)\/([^/]+)$/i);
  const sshUrl = s.match(/^ssh:\/\/git@github\.com\/([^/]+)\/([^/]+)$/i);
  if (https) {
    owner = https[1];
    name = https[2];
  } else if (ssh) {
    owner = ssh[1];
    name = ssh[2];
  } else if (sshUrl) {
    owner = sshUrl[1];
    name = sshUrl[2];
  }
  const nwo = catalogFullName(`${owner}/${name}`);
  return nwo ? nwo.toLowerCase() : "";
}

/** Catalog nwo → git remote. Non-nwo dests (local probes) pass through. */
export function gitRemoteForCatalogRepo(repo) {
  const nwo = catalogFullName(repo);
  if (nwo) return `${GITHUB_HTTPS_REMOTE_PREFIX}${nwo}.git`;
  return String(repo || "").trim();
}

export function publishRepoAgrees(catalogRepo, envRepo) {
  const catalog = String(catalogRepo || "").trim();
  const env = String(envRepo || "").trim();
  if (!env) return true;
  const a = canonicalGithubNwo(catalog);
  const b = canonicalGithubNwo(env);
  if (a && b) return a === b;
  return catalog === env;
}

export function scrubStandingGithubEnv(env = process.env) {
  for (const key of STANDING_ENV) delete env[key];
  return env;
}

function readKeyFile(file) {
  try {
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile()) return "";
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) return "";
    return readFileSync(file, "utf8");
  } catch {
    return "";
  }
}

export function readGithubAppPrivateKey(env = process.env) {
  const file = String(env.GITHUB_APP_PRIVATE_KEY_FILE || "").trim();
  const pem = file ? readKeyFile(file) : "";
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
  // GitHub refuses an exp more than 600 s past its own clock, so a desk clock a
  // second fast would fail every mint at +600.
  const iat = Math.floor(nowMs / 1000) - 60;
  const exp = Math.floor(nowMs / 1000) + 540;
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
  timeoutMs = GITHUB_API_TIMEOUT_MS,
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
    req.setTimeout(timeoutMs, () => req.destroy(new Error("timeout")));
    req.end(payload);
  });
}

const JWT_SHAPE = /\beyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.?[A-Za-z0-9_-]*/g;

/** GitHub's status and message, for the operator's log; never sent to a client.
 *  A token, JWT or key header GitHub echoes back is masked before the cut. */
export function githubRefusal(answer) {
  const errors = Array.isArray(answer?.json?.errors)
    ? answer.json.errors.slice(0, 3).map((e) => (typeof e === "string" ? e : [e?.field, e?.code, e?.message].filter(Boolean).join(" ")))
    : [];
  const said = [answer?.json?.message, ...errors].filter(Boolean).join("; ");
  const printable = String(said).replace(/[^\x20-\x7e]+/g, " ");
  const message = PROVIDER_KEY_SHAPES.reduce((text, shape) => text.replace(shape.re, shape.label), printable)
    .replace(JWT_SHAPE, "<redacted-jwt>")
    .replace(PRIVATE_KEY_HEADER, "<redacted-private-key>")
    .trim()
    .slice(0, 200);
  return message ? `${answer?.status} ${message}` : `${answer?.status}`;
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

/** 201 body is the pin. Token is returned on failure so the caller can DELETE it. */
export function pinMintedInstallation({ json, catalogRepositoryId, catalogRepo, permissions = CONTENTS_WRITE } = {}) {
  const token = String(json?.token || "").trim();
  const expiresAt = Date.parse(String(json?.expires_at || "")) || 0;
  if (!token || !expiresAt) {
    return { ok: false, reason: "github_app_mint", token: "", expiresAt: 0, fullName: "" };
  }
  const repos = json?.repositories;
  if (!Array.isArray(repos) || repos.length === 0) {
    return { ok: false, reason: "repository_unscoped", token, expiresAt, fullName: "" };
  }
  if (repos.length !== 1) {
    return { ok: false, reason: "repository_id_name_mismatch", token, expiresAt, fullName: "" };
  }
  const wantId = parseRepositoryId(catalogRepositoryId);
  const wantName = catalogFullName(catalogRepo);
  const gotId = parseRepositoryId(repos[0]?.id);
  const gotName = catalogFullName(repos[0]?.full_name);
  if (wantId == null || !wantName || gotId !== wantId || !namesMatch(gotName, wantName)) {
    return { ok: false, reason: "repository_id_name_mismatch", token, expiresAt, fullName: gotName };
  }
  for (const [name, level] of Object.entries(permissions)) {
    if (String(json?.permissions?.[name] || "").trim().toLowerCase() !== level) {
      return { ok: false, reason: `${name}_${level}_required`, token, expiresAt, fullName: gotName };
    }
  }
  return { ok: true, reason: null, token, expiresAt, fullName: gotName };
}

const CONTENTS_WRITE = Object.freeze({ contents: "write" });
/** A pull request token: it opens pull requests and cannot push. GitHub
 *  refuses a pull request whose token cannot read both refs ("not all refs
 *  are readable"), hence contents:read. */
export const PULL_REQUESTS_WRITE = Object.freeze({ pull_requests: "write", contents: "read" });

export async function mintInstallationToken({
  appId,
  installationId,
  privateKey,
  repositoryIds,
  catalogRepositoryId,
  catalogRepo,
  permissions = CONTENTS_WRITE,
  nowMs = Date.now(),
  fetchImpl = null,
} = {}) {
  const parsed = repositoryIdsRequired(repositoryIds);
  if (!parsed.ok) return { ok: false, reason: parsed.reason, token: null, expiresAt: 0, fullName: "" };
  const onCatalog = repositoryIdsOnCatalog(parsed.ids, catalogRepositoryId);
  if (!onCatalog.ok) {
    return { ok: false, reason: onCatalog.reason, token: null, expiresAt: 0, fullName: "" };
  }
  const wantName = catalogFullName(catalogRepo);
  if (!wantName) {
    return { ok: false, reason: "repository_id_name_mismatch", token: null, expiresAt: 0, fullName: "" };
  }
  const jwt = signAppJwt(appId, privateKey, nowMs);
  if (!jwt) {
    return { ok: false, reason: "github_app_config", token: null, expiresAt: 0, fullName: "" };
  }
  const posted = await githubApi({
    method: "POST",
    path: `/app/installations/${installationId}/access_tokens`,
    auth: `Bearer ${jwt}`,
    body: { repository_ids: parsed.ids, permissions: { ...permissions } },
    fetchImpl,
  });
  if (posted.status === 0) {
    return { ok: false, reason: "github_app_unavailable", token: null, expiresAt: 0, fullName: "" };
  }
  if (posted.status === 422) {
    // GitHub's answer when the installation was not granted what the token asks for.
    return {
      ok: false,
      reason: "github_app_permission",
      detail: `the GitHub App installation must grant ${describePermissions(permissions)}: ${githubRefusal(posted)}`,
      token: null,
      expiresAt: 0,
      fullName: "",
    };
  }
  if (posted.status < 200 || posted.status >= 300) {
    return {
      ok: false,
      reason: "github_app_mint",
      detail: githubRefusal(posted),
      token: null,
      expiresAt: 0,
      fullName: "",
    };
  }
  const pinned = pinMintedInstallation({
    json: posted.json,
    catalogRepositoryId,
    catalogRepo: wantName,
    permissions,
  });
  if (!pinned.ok) {
    if (pinned.token) {
      await invalidateInstallationToken(pinned.token, { fetchImpl });
    }
    return { ok: false, reason: pinned.reason, token: null, expiresAt: 0, fullName: pinned.fullName || "" };
  }
  return { ok: true, reason: null, token: pinned.token, expiresAt: pinned.expiresAt, fullName: pinned.fullName };
}

const LEVEL = { read: 1, write: 2, admin: 3 };

/** "pull_requests: write, contents: read" */
export function describePermissions(permissions) {
  return Object.entries(permissions || {})
    .map(([name, level]) => `${name}: ${level}`)
    .join(", ");
}

/** Which of `permissions` the installation was not granted, read from
 *  GitHub (GET /app/installations/{id}); write covers read. */
export async function installationPermissionsMissing({ appId, installationId, privateKey, permissions, nowMs = Date.now(), fetchImpl = null } = {}) {
  const jwt = signAppJwt(appId, privateKey, nowMs);
  if (!jwt) return { ok: false, reason: "github_app_config", missing: [] };
  const got = await githubApi({ method: "GET", path: `/app/installations/${installationId}`, auth: `Bearer ${jwt}`, fetchImpl });
  if (got.status === 0) return { ok: false, reason: "github_app_unavailable", missing: [] };
  if (got.status !== 200 || !got.json || typeof got.json !== "object") return { ok: false, reason: "github_app_installation", detail: githubRefusal(got), missing: [] };
  const granted = got.json.permissions && typeof got.json.permissions === "object" ? got.json.permissions : {};
  const missing = Object.entries(permissions || {})
    .filter(([name, level]) => (LEVEL[granted[name]] ?? 0) < (LEVEL[level] ?? Infinity))
    .map(([name, level]) => `${name}: ${level}`);
  return { ok: true, reason: null, missing };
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
  #mintGeneration = 0;
  #mintChain = Promise.resolve();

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
    const queuedGeneration = this.#mintGeneration;
    const job = this.#mintChain.then(() => this.#mintLocked({ force, queuedGeneration }));
    this.#mintChain = job.then(
      () => {},
      () => {},
    );
    return job;
  }

  async #mintLocked({ force, queuedGeneration }) {
    const nowMs = this.#now();
    if (this.#token && this.#tokenUntil > nowMs + 60_000) {
      if (!force) return { ok: true, reason: null, token: this.#token };
      // Concurrent waiters queued before this successful mint reuse it.
      // Sequential force after that mint has queuedGeneration === current.
      if (this.#mintGeneration > queuedGeneration) {
        return { ok: true, reason: null, token: this.#token };
      }
    }
    if (this.#repositoryId == null) {
      return { ok: false, reason: "repository_ids_required", token: null };
    }
    const previous = this.#token;
    const minted = await mintInstallationToken({
      appId: this.#appId,
      installationId: this.#installationId,
      privateKey: this.#privateKey,
      repositoryIds: [this.#repositoryId],
      catalogRepositoryId: this.#repositoryId,
      catalogRepo: this.#catalogRepo,
      nowMs,
      fetchImpl: this.#fetchImpl,
    });
    if (!minted.ok) return { ok: false, reason: minted.reason, detail: minted.detail || "", token: null };
    this.#token = minted.token;
    this.#tokenUntil = minted.expiresAt;
    this.#mintGeneration += 1;
    if (previous && previous !== minted.token) {
      await invalidateInstallationToken(previous, { fetchImpl: this.#fetchImpl });
    }
    return { ok: true, reason: null, token: minted.token };
  }

  /** installationPermissionsMissing for this minter's installation. */
  async missingPermissions(permissions) {
    return installationPermissionsMissing({
      appId: this.#appId,
      installationId: this.#installationId,
      privateKey: this.#privateKey,
      permissions,
      nowMs: this.#now(),
      fetchImpl: this.#fetchImpl,
    });
  }

  async invalidate() {
    const token = this.#token;
    if (!token) return { ok: false, reason: "unknown_token" };
    return invalidateInstallationToken(token, { fetchImpl: this.#fetchImpl });
  }

  /** One call to api.github.com with a token of its own, minted with only
   *  `permissions` on the catalog repo and invalidated after; the push
   *  token is not used. */
  async callOnce(permissions, { method, path, body = null, repo }) {
    const out = await this.withToken(permissions, repo, (call) => call({ method, path, body }));
    return out.ok ? { ok: true, reason: null, answer: out.value, repo: out.repo } : out;
  }

  /** `fn(call)` with a token of its own, as callOnce, for a few calls that
   *  must use one token; `call({method, path, body})` answers as githubApi. */
  async withToken(permissions, repo, fn) {
    if (this.#repositoryId == null) return { ok: false, reason: "repository_ids_required" };
    const minted = await mintInstallationToken({
      appId: this.#appId,
      installationId: this.#installationId,
      privateKey: this.#privateKey,
      repositoryIds: [this.#repositoryId],
      catalogRepositoryId: this.#repositoryId,
      catalogRepo: this.#catalogRepo,
      permissions,
      nowMs: this.#now(),
      fetchImpl: this.#fetchImpl,
    });
    if (!minted.ok) return { ok: false, reason: minted.reason, detail: minted.detail || "" };
    try {
      if (!namesMatch(minted.fullName, catalogFullName(repo))) return { ok: false, reason: "repository_id_name_mismatch" };
      const call = ({ method, path, body = null }) => githubApi({ method, path, auth: `Bearer ${minted.token}`, body, fetchImpl: this.#fetchImpl });
      return { ok: true, reason: null, value: await fn(call), repo: minted.fullName };
    } finally {
      await invalidateInstallationToken(minted.token, { fetchImpl: this.#fetchImpl });
    }
  }
}
