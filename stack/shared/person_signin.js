// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-person sign-in to outside MCP servers, the credential proxy's side
// (shared/person_auth.js reads the entries). A person signs in on the host,
// and the proxy keeps their tokens; a session of theirs then gets the access
// token for each request it sends that server, and no other session does.
//
//   sign-in  scripts/gas_signin.mjs asks on the sign-in socket, where the
//            kernel names the caller's uid (SO_PEERCRED, shared/peercred.js).
//            The proxy checks the server's authorization server against the
//            entry's pin: the server's protected resource metadata (RFC 9728),
//            when it has any, must list it, and its metadata (RFC 8414) must
//            name it as the issuer. It uses the device flow (RFC 8628) when the
//            authorization server offers it, a code the person enters at a URL
//            on any machine; otherwise the authorization code with PKCE, the
//            person pasting back the address the browser lands on, since the
//            host may be remote. Without the entry's client_id it registers a
//            client (RFC 7591). Every request names the server as the resource
//            (RFC 8707).
//   store    one file, readable and writable only by this account, holding
//            each uid's tokens per server and the clients it registered. A
//            refresh token never leaves it.
//   use      the gateway asks for one request's access token on the ticket
//            socket (/person-token): the server, the URL it is about to send
//            to, its session's root lease and the uid the session door read.
//            The answer comes only for a person entry with that URL, and only
//            if the broker says the root lease is live and the kernel named
//            that uid as its owner (broker/checks.js checkPersonLease). A token
//            that has expired, or that the server answered 401, is refreshed
//            once; a refresh the authorization server refuses means signing in
//            again.
//
// Each sign-in, refresh and refusal is logged with the uid and the server; a
// token never is.

import { randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import {
  discoverAuthorizationServerMetadata,
  discoverOAuthProtectedResourceMetadata,
  exchangeAuthorization,
  refreshAuthorization,
  registerClient,
  startAuthorization,
} from "@modelcontextprotocol/sdk/client/auth.js";
import { OAuthTokensSchema } from "@modelcontextprotocol/sdk/shared/auth.js";
import { checkResourceAllowed, resourceUrlFromServerUrl } from "@modelcontextprotocol/sdk/shared/auth-utils.js";

import { httpsOrLoopback, sameIssuer } from "./person_auth.js";

export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
const OAUTH_TIMEOUT_MS = 15_000;
const MAX_OAUTH_RESPONSE = 1024 * 1024;
// A token this close to its expiry is refreshed before it is handed out.
const REFRESH_EARLY_S = 60;
const CODE_FLOW_TTL_MS = 15 * 60 * 1000;
const DEVICE_MAX_S = 30 * 60;
// Sign-ins under way, in all and per uid. One counts from its start, until it
// expires unfinished or its finish ends: a device flow's finish polls for up
// to DEVICE_MAX_S.
const MAX_PENDING = 32;
const MAX_PENDING_PER_UID = 4;

class Refusal extends Error {
  constructor(reason, detail = null) {
    super(detail ? `${reason}: ${detail}` : reason);
    this.reason = reason;
    this.detail = detail;
  }
}

const refused = (reason, detail = null) => ({ ok: false, reason, ...(detail ? { detail } : {}) });

// An authorization server's refusal by its OAuth code alone: the SDK's error
// for an answer that is not an OAuth error quotes the answer, which could
// echo the code or token that was posted.
const oauthErrorText = (e) => (e?.errorCode ? String(e.errorCode) : String(e?.message || e));

const sameUrl = (a, b) => {
  try {
    return new URL(String(a)).href === new URL(String(b)).href;
  } catch {
    return false;
  }
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * fetch for the proxy's own requests: the servers' metadata and their
 * authorization servers. https except to this machine, a redirect is an error,
 * a deadline, and an answer of at most `maxBytes`.
 */
export function oauthFetch({ fetchImpl = fetch, timeoutMs = OAUTH_TIMEOUT_MS, maxBytes = MAX_OAUTH_RESPONSE } = {}) {
  return async (url, init = {}) => {
    httpsOrLoopback(String(url), "an OAuth request's URL");
    const res = await fetchImpl(url, { ...init, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
    if (!res.body || [101, 204, 205, 304].includes(res.status)) return res;
    let seen = 0;
    const body = res.body.pipeThrough(
      new TransformStream({
        transform(chunk, controller) {
          seen += chunk.byteLength;
          if (seen > maxBytes) controller.error(new Error(`the answer passed ${maxBytes} bytes`));
          else controller.enqueue(chunk);
        },
      }),
    );
    return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
  };
}

/** Why `path` (a directory or a file) is not this account's alone, or null. Linux only. */
function privateProblem(path, uid, { dir = false } = {}) {
  const st = dir ? statSync(path) : lstatSync(path);
  if (dir ? !st.isDirectory() : !st.isFile()) return `${path} is not a ${dir ? "directory" : "regular file"}`;
  if (st.uid !== uid) return `${path} belongs to uid ${st.uid}, not this account (${uid})`;
  if ((st.mode & 0o077) !== 0) return `${path} is open to other accounts (mode ${(st.mode & 0o777).toString(8)})`;
  return null;
}

/**
 * The proxy's token store: { version, clients: { server: registered client },
 * people: { uid: { server: tokens } } }, one JSON file in a directory only this
 * account may open, rewritten whole on each change. Throws when either is
 * open to another account.
 */
export class PersonTokenStore {
  #path;
  #data;

  constructor(path, { uid = typeof process.getuid === "function" ? process.getuid() : null, platform = process.platform } = {}) {
    this.#path = String(path || "").trim();
    if (!this.#path) throw new Error("no token store path (CREDENTIAL_PERSON_STORE)");
    const dir = dirname(this.#path);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (platform !== "win32" && uid !== null) {
      const problem = privateProblem(dir, uid, { dir: true }) ?? (existsSync(this.#path) ? privateProblem(this.#path, uid) : null);
      if (problem) throw new Error(`token store: ${problem}`);
    }
    this.#data = existsSync(this.#path) ? JSON.parse(readFileSync(this.#path, "utf8")) : { version: 1, clients: {}, people: {} };
    if (this.#data?.version !== 1 || typeof this.#data.people !== "object" || typeof this.#data.clients !== "object") {
      throw new Error(`token store ${this.#path}: not a version 1 store`);
    }
  }

  get path() {
    return this.#path;
  }

  get(uid, server) {
    const row = this.#data.people[String(uid)]?.[server];
    return row ? { ...row } : null;
  }

  /** The names uid holds a row under. */
  keys(uid) {
    return Object.keys(this.#data.people[String(uid)] ?? {});
  }

  put(uid, server, row) {
    const key = String(uid);
    this.#data.people[key] = { ...(this.#data.people[key] ?? {}), [server]: { ...row } };
    this.#save();
  }

  remove(uid, server) {
    const key = String(uid);
    const had = Boolean(this.#data.people[key]?.[server]);
    if (had) {
      delete this.#data.people[key][server];
      if (!Object.keys(this.#data.people[key]).length) delete this.#data.people[key];
      this.#save();
    }
    return had;
  }

  client(server) {
    const c = this.#data.clients[server];
    return c ? { ...c } : null;
  }

  putClient(server, client) {
    this.#data.clients[server] = { ...client };
    this.#save();
  }

  removeClient(server) {
    if (!this.#data.clients[server]) return;
    delete this.#data.clients[server];
    this.#save();
  }

  #save() {
    const tmp = `${this.#path}.${randomBytes(6).toString("hex")}.tmp`;
    const fd = openSync(tmp, "wx", 0o600);
    try {
      writeSync(fd, `${JSON.stringify(this.#data, null, 2)}\n`);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      renameSync(tmp, this.#path);
    } catch (e) {
      try {
        unlinkSync(tmp);
      } catch {
        /* gone */
      }
      throw e;
    }
  }
}

/** A form POST to an authorization server's endpoint: { status, json }. */
async function postForm(fetchFn, url, params) {
  const res = await fetchFn(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: params,
  });
  let json = null;
  try {
    json = await res.json();
  } catch {
    /* not JSON */
  }
  return { status: res.status, ok: res.ok, json };
}

/**
 * Sign-in and tokens for the person servers `servers` ({ name, url, oauth },
 * personServersFromEnv). `broker` answers person.check (broker/client.js
 * brokerChecker); without one no token is handed out.
 */
export class PersonSignin {
  #servers;
  #store;
  #broker;
  #fetch;
  #log;
  #now;
  #minPollMs;
  #pending = new Map();
  #refreshing = new Map();

  constructor({ servers, store, broker = null, fetchFn = oauthFetch(), log = () => {}, now = () => Date.now(), minPollMs = 1000 }) {
    this.#servers = new Map((servers ?? []).map((s) => [s.name, s]));
    this.#store = store;
    this.#broker = broker;
    this.#fetch = fetchFn;
    this.#log = log;
    this.#now = now;
    this.#minPollMs = minPollMs;
  }

  /** The person servers' names. */
  names() {
    return [...this.#servers.keys()];
  }

  // The entry's authorization server, checked against what the server says.
  async #discover(entry) {
    const pinned = entry.oauth.authorization_server;
    let prm = null;
    try {
      prm = await discoverOAuthProtectedResourceMetadata(entry.url, {}, this.#fetch);
    } catch (e) {
      if (!/does not implement OAuth 2\.0 Protected Resource Metadata/.test(String(e?.message))) {
        throw new Refusal("discovery_failed", `${entry.url}'s resource metadata: ${e?.message || e}`);
      }
    }
    let resource = resourceUrlFromServerUrl(entry.url);
    if (prm) {
      const listed = prm.authorization_servers ?? [];
      if (listed.length && !listed.some((a) => sameIssuer(a, pinned))) {
        throw new Refusal("authorization_server_not_listed", `${entry.name} names ${listed.join(", ")}, the entry pins ${pinned}`);
      }
      if (!checkResourceAllowed({ requestedResource: entry.url, configuredResource: prm.resource })) {
        throw new Refusal("resource_mismatch", `${entry.name}'s metadata is for ${prm.resource}`);
      }
      resource = new URL(prm.resource);
    }
    let metadata;
    try {
      metadata = await discoverAuthorizationServerMetadata(pinned, { fetchFn: this.#fetch });
    } catch (e) {
      throw new Refusal("discovery_failed", `${pinned}'s metadata: ${e?.message || e}`);
    }
    if (!metadata) throw new Refusal("no_authorization_server_metadata", pinned);
    if (!sameIssuer(metadata.issuer, pinned)) throw new Refusal("issuer_mismatch", `${pinned} says it is ${metadata.issuer}`);
    return { metadata, resource };
  }

  // The entry's client, or the one this proxy registered for it.
  async #client(entry, metadata, { register = true } = {}) {
    if (entry.oauth.client_id) return { client_id: entry.oauth.client_id };
    const held = this.#store.client(entry.name);
    if (held && sameIssuer(held.authorization_server, entry.oauth.authorization_server) && held.redirect_uri === entry.oauth.redirect_uri) {
      return held.info;
    }
    if (!register) return null;
    if (!metadata.registration_endpoint) {
      throw new Refusal("no_client", `the entry names no client_id and ${entry.oauth.authorization_server} offers no registration`);
    }
    let info;
    try {
      info = await registerClient(entry.oauth.authorization_server, {
        metadata,
        clientMetadata: {
          client_name: "GAS",
          redirect_uris: [entry.oauth.redirect_uri],
          grant_types: ["authorization_code", "refresh_token", ...(metadata.device_authorization_endpoint ? [DEVICE_GRANT] : [])],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
        scope: entry.oauth.scopes.join(" ") || undefined,
        fetchFn: this.#fetch,
      });
    } catch (e) {
      throw new Refusal("registration_failed", oauthErrorText(e));
    }
    this.#store.putClient(entry.name, {
      authorization_server: entry.oauth.authorization_server,
      redirect_uri: entry.oauth.redirect_uri,
      registered_at: Math.floor(this.#now() / 1000),
      info,
    });
    this.#log(`person sign-in: registered a client for ${entry.name} at ${entry.oauth.authorization_server}`);
    return info;
  }

  #gcPending() {
    const now = this.#now();
    for (const [id, p] of this.#pending) if (!p.finishing && now > p.expires_at_ms) this.#pending.delete(id);
  }

  /**
   * Starts uid's sign-in to `server`: { ok, signin_id, server, flow: "device",
   * user_code, verification_uri, verification_uri_complete, expires_in } or
   * { ok, signin_id, server, flow: "code", authorization_url, redirect_uri }.
   */
  async start(uid, server) {
    const entry = this.#servers.get(String(server ?? ""));
    if (!entry) return refused("unknown_server");
    this.#gcPending();
    const mine = [...this.#pending.values()].filter((p) => p.uid === uid).length;
    if (this.#pending.size >= MAX_PENDING || mine >= MAX_PENDING_PER_UID) return this.#refusedSignin(uid, entry.name, new Refusal("too_many_signins"));
    // Its place, taken before anything is awaited so that starts under way
    // together cannot all pass the check: it becomes the sign-in, or goes.
    const id = randomBytes(16).toString("hex");
    const place = { uid, server: entry.name, expires_at_ms: Infinity };
    this.#pending.set(id, place);
    try {
      const { metadata, resource } = await this.#discover(entry);
      const client = await this.#client(entry, metadata);
      const scope = entry.oauth.scopes.join(" ");
      const base = { uid, server: entry.name, metadata, client, resource: resource.href, scope };
      if (metadata.device_authorization_endpoint) {
        const d = await this.#deviceAuthorization(metadata, client, scope, resource);
        if (d.ok) {
          const expiresIn = Math.min(Number.isFinite(d.expires_in) && d.expires_in > 0 ? d.expires_in : 600, DEVICE_MAX_S);
          this.#pending.set(id, {
            ...base,
            flow: "device",
            device_code: d.device_code,
            interval: Number.isFinite(d.interval) && d.interval >= 0 ? d.interval : 5,
            expires_at_ms: this.#now() + expiresIn * 1000,
          });
          this.#log(`person sign-in: uid ${uid} ${entry.name}: device flow started`);
          return {
            ok: true,
            signin_id: id,
            server: entry.name,
            flow: "device",
            user_code: d.user_code,
            verification_uri: d.verification_uri,
            verification_uri_complete: d.verification_uri_complete,
            expires_in: expiresIn,
          };
        }
        this.#log(`person sign-in: uid ${uid} ${entry.name}: the device flow was refused (${d.why}); using the code flow`);
      }
      const state = randomBytes(24).toString("base64url");
      let started;
      try {
        started = await startAuthorization(entry.oauth.authorization_server, {
          metadata,
          clientInformation: client,
          redirectUrl: entry.oauth.redirect_uri,
          scope: scope || undefined,
          state,
          resource,
        });
      } catch (e) {
        throw new Refusal("no_flow", String(e?.message || e));
      }
      this.#pending.set(id, {
        ...base,
        flow: "code",
        state,
        code_verifier: started.codeVerifier,
        redirect_uri: entry.oauth.redirect_uri,
        expires_at_ms: this.#now() + CODE_FLOW_TTL_MS,
      });
      this.#log(`person sign-in: uid ${uid} ${entry.name}: code flow started`);
      return {
        ok: true,
        signin_id: id,
        server: entry.name,
        flow: "code",
        authorization_url: started.authorizationUrl.href,
        redirect_uri: entry.oauth.redirect_uri,
      };
    } catch (e) {
      return this.#refusedSignin(uid, entry.name, e);
    } finally {
      if (this.#pending.get(id) === place) this.#pending.delete(id);
    }
  }

  // RFC 8628 §3.1-3.2. { ok, device_code, user_code, verification_uri, ... }, or
  // { ok: false, why } when the authorization server refuses the request.
  async #deviceAuthorization(metadata, client, scope, resource) {
    const params = new URLSearchParams({ client_id: client.client_id });
    if (client.client_secret) params.set("client_secret", client.client_secret);
    if (scope) params.set("scope", scope);
    params.set("resource", resource.href);
    const r = await postForm(this.#fetch, metadata.device_authorization_endpoint, params);
    const d = r.json ?? {};
    if (!r.ok || typeof d.device_code !== "string" || typeof d.user_code !== "string" || typeof d.verification_uri !== "string") {
      return { ok: false, why: typeof d.error === "string" ? d.error : `HTTP ${r.status}` };
    }
    httpsOrLoopback(d.verification_uri, "the device flow's verification_uri");
    const complete = typeof d.verification_uri_complete === "string" ? d.verification_uri_complete : null;
    if (complete) httpsOrLoopback(complete, "the device flow's verification_uri_complete");
    return { ok: true, ...d, verification_uri_complete: complete };
  }

  #refusedSignin(uid, server, e) {
    const reason = e instanceof Refusal ? e.reason : "authorization_failed";
    this.#log(`person sign-in: uid ${uid} ${server}: refused, ${e instanceof Refusal ? e.message : `${reason}: ${e?.message || e}`}`);
    return refused(reason, e instanceof Refusal ? e.detail : String(e?.message || e));
  }

  /**
   * Finishes a sign-in uid started. The device flow waits here until the
   * person enters the code, refuses or the code expires; the code flow takes
   * the address the browser landed on, `redirect`. A started sign-in is
   * finished once. Resolves { ok, server, scope, expires_at } or a refusal.
   */
  async finish(uid, signinId, { redirect = null } = {}) {
    this.#gcPending();
    const id = String(signinId ?? "");
    const p = this.#pending.get(id);
    if (!p || p.uid !== uid || p.finishing) return refused("unknown_signin");
    p.finishing = true;
    const entry = this.#servers.get(p.server);
    try {
      const tokens = p.flow === "device" ? await this.#devicePoll(p) : await this.#codeExchange(p, redirect);
      return this.#signedIn(uid, entry, p, tokens);
    } catch (e) {
      return this.#refusedSignin(uid, p.server, e);
    } finally {
      this.#pending.delete(id);
    }
  }

  async #devicePoll(p) {
    let interval = p.interval;
    for (;;) {
      await sleep(Math.max(interval * 1000, this.#minPollMs));
      if (this.#now() > p.expires_at_ms) throw new Refusal("expired", "the code expired before it was entered");
      const params = new URLSearchParams({ grant_type: DEVICE_GRANT, device_code: p.device_code, client_id: p.client.client_id });
      if (p.client.client_secret) params.set("client_secret", p.client.client_secret);
      params.set("resource", p.resource);
      const r = await postForm(this.#fetch, p.metadata.token_endpoint, params);
      if (r.ok) return this.#tokens(r.json);
      const error = r.json?.error;
      if (error === "authorization_pending") continue;
      if (error === "slow_down") {
        interval += 5;
        continue;
      }
      if (error === "access_denied") throw new Refusal("access_denied", "the person refused at the authorization server");
      if (error === "expired_token") throw new Refusal("expired", "the code expired before it was entered");
      throw new Refusal("token_failed", error ? String(error) : `HTTP ${r.status}`);
    }
  }

  async #codeExchange(p, redirect) {
    let landed;
    try {
      landed = new URL(String(redirect ?? "").trim());
    } catch {
      throw new Refusal("bad_redirect", "that is not the address the browser landed on");
    }
    const want = new URL(p.redirect_uri);
    if (landed.origin !== want.origin || landed.pathname !== want.pathname) {
      throw new Refusal("redirect_mismatch", `the address should start with ${p.redirect_uri}`);
    }
    if (landed.searchParams.get("state") !== p.state) throw new Refusal("state_mismatch", "the address is from another sign-in");
    const error = landed.searchParams.get("error");
    if (error) throw new Refusal(error === "access_denied" ? "access_denied" : "authorization_failed", error);
    const iss = landed.searchParams.get("iss");
    if (iss && !sameIssuer(iss, p.metadata.issuer)) throw new Refusal("issuer_mismatch", `the answer came from ${iss}`);
    const code = landed.searchParams.get("code");
    if (!code) throw new Refusal("no_code", "the address carries no code");
    const entry = this.#servers.get(p.server);
    let tokens;
    try {
      tokens = await exchangeAuthorization(entry.oauth.authorization_server, {
        metadata: p.metadata,
        clientInformation: p.client,
        authorizationCode: code,
        codeVerifier: p.code_verifier,
        redirectUri: p.redirect_uri,
        resource: new URL(p.resource),
        fetchFn: this.#fetch,
      });
    } catch (e) {
      throw new Refusal("token_failed", oauthErrorText(e));
    }
    return this.#tokens(tokens);
  }

  #tokens(raw) {
    const parsed = OAuthTokensSchema.safeParse(raw ?? {});
    if (!parsed.success) throw new Refusal("token_failed", "the token answer is not one");
    if (!/^bearer$/i.test(parsed.data.token_type)) throw new Refusal("token_type", `${parsed.data.token_type} tokens are not used`);
    return parsed.data;
  }

  #row(tokens, { scope, resource, authorization_server, previous = null }) {
    const nowS = Math.floor(this.#now() / 1000);
    return {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token ?? previous?.refresh_token ?? null,
      scope: tokens.scope ?? previous?.scope ?? scope,
      expires_at: Number.isFinite(tokens.expires_in) ? nowS + Math.floor(tokens.expires_in) : null,
      generation: randomBytes(8).toString("hex"),
      authorization_server,
      resource,
      signed_in_at: previous?.signed_in_at ?? nowS,
      refreshed_at: previous ? nowS : null,
    };
  }

  #signedIn(uid, entry, p, tokens) {
    const row = this.#row(tokens, { scope: p.scope, resource: p.resource, authorization_server: entry.oauth.authorization_server });
    this.#store.put(uid, entry.name, row);
    this.#log(
      `person sign-in: uid ${uid} ${entry.name}: signed in by the ${p.flow} flow (scope ${row.scope || "none"}${row.refresh_token ? ", refreshable" : ""})`,
    );
    return { ok: true, server: entry.name, scope: row.scope, expires_at: row.expires_at, refreshable: Boolean(row.refresh_token) };
  }

  /** What uid is signed in to: [{ server, signed_in, scope, expires_at, signed_in_at, refreshable }]. */
  status(uid) {
    return this.names().map((server) => {
      const row = this.#store.get(uid, server);
      return {
        server,
        signed_in: Boolean(row),
        scope: row?.scope ?? null,
        expires_at: row?.expires_at ?? null,
        signed_in_at: row?.signed_in_at ?? null,
        refreshable: Boolean(row?.refresh_token),
      };
    });
  }

  /** Forgets uid's tokens for `server`. They are not revoked at the authorization server. */
  signout(uid, server) {
    if (!this.#servers.has(String(server ?? ""))) return refused("unknown_server");
    const had = this.#store.remove(uid, String(server));
    if (had) this.#log(`person sign-in: uid ${uid} ${server}: signed out`);
    return { ok: true, server: String(server), was_signed_in: had };
  }

  /**
   * One request's access token, for the gateway: { ok, access_token,
   * generation, expires_at } or { ok: false, reason }. stale_generation names
   * a token the server answered 401: it is refreshed, once however many
   * requests saw it.
   */
  async tokenFor({ server, url, lease_id, uid, session = null, stale_generation = null } = {}) {
    const entry = this.#servers.get(String(server ?? ""));
    const refuse = (reason) => {
      this.#log(`person token: uid ${Number.isInteger(uid) ? uid : "?"} ${entry?.name ?? String(server ?? "?")}: refused, ${reason}`);
      return refused(reason);
    };
    if (!entry) return refuse("not_a_person_server");
    if (!sameUrl(url, entry.url)) return refuse("url_mismatch");
    if (!Number.isInteger(uid) || uid < 0) return refuse("no_uid");
    if (!this.#broker) return refuse("no_broker");
    const checked = await this.#broker({ op: "person.check", lease_id: String(lease_id ?? ""), server: entry.name, session });
    if (!checked?.ok) return refuse(checked?.error || "broker_refused");
    if (checked.uid !== uid) return refuse("uid_mismatch");
    let row = this.#store.get(uid, entry.name);
    if (!row) return refuse("signin_required");
    const stale = typeof stale_generation === "string" && stale_generation === row.generation;
    const expiring = Number.isFinite(row.expires_at) && Math.floor(this.#now() / 1000) >= row.expires_at - REFRESH_EARLY_S;
    if (stale || expiring) {
      const key = `${uid}\0${entry.name}\0${row.generation}`;
      let pending = this.#refreshing.get(key);
      if (!pending) {
        pending = this.#refresh(uid, entry, row, stale ? "the server refused it" : "it expires").finally(() => this.#refreshing.delete(key));
        this.#refreshing.set(key, pending);
      }
      const out = await pending;
      if (!out.ok) return refuse(out.reason);
      row = out.row;
    }
    return { ok: true, access_token: row.access_token, generation: row.generation, expires_at: row.expires_at };
  }

  async #refresh(uid, entry, row, why) {
    if (!row.refresh_token) {
      this.#store.remove(uid, entry.name);
      this.#log(`person token: uid ${uid} ${entry.name}: ${why} and there is no refresh token; sign in again`);
      return refused("signin_required");
    }
    let metadata;
    let client;
    try {
      ({ metadata } = await this.#discover(entry));
      client = await this.#client(entry, metadata, { register: false });
    } catch (e) {
      this.#log(`person token: uid ${uid} ${entry.name}: refresh failed, ${e?.message || e}`);
      return refused("refresh_failed");
    }
    if (!client) {
      const superseded = this.#superseded(uid, entry, row);
      if (superseded) return superseded;
      this.#store.remove(uid, entry.name);
      this.#log(`person token: uid ${uid} ${entry.name}: its registered client is gone; sign in again`);
      return refused("signin_required");
    }
    let tokens;
    try {
      tokens = this.#tokens(
        await refreshAuthorization(entry.oauth.authorization_server, {
          metadata,
          clientInformation: client,
          refreshToken: row.refresh_token,
          resource: row.resource ? new URL(row.resource) : undefined,
          fetchFn: this.#fetch,
        }),
      );
    } catch (e) {
      const code = e?.errorCode ?? e?.reason ?? null;
      if (["invalid_grant", "invalid_client", "unauthorized_client"].includes(code)) {
        if (code !== "invalid_grant" && !entry.oauth.client_id) this.#store.removeClient(entry.name);
        const superseded = this.#superseded(uid, entry, row);
        if (superseded) return superseded;
        this.#store.remove(uid, entry.name);
        this.#log(`person token: uid ${uid} ${entry.name}: the authorization server refused the refresh (${code}); sign in again`);
        return refused("signin_required");
      }
      this.#log(`person token: uid ${uid} ${entry.name}: refresh failed, ${oauthErrorText(e)}`);
      return refused("refresh_failed");
    }
    const next = this.#row(tokens, { scope: row.scope, resource: row.resource, authorization_server: row.authorization_server, previous: row });
    const superseded = this.#superseded(uid, entry, row);
    if (superseded) return superseded;
    this.#store.put(uid, entry.name, next);
    this.#log(`person token: uid ${uid} ${entry.name}: refreshed (${why})`);
    return { ok: true, row: next };
  }

  // Null while uid's row for the server is still `row`, the one a refresh
  // started from. Otherwise the person signed out, or signed in again, while
  // it was under way: that stands, and the requests waiting on the refresh
  // get what is held now.
  #superseded(uid, entry, row) {
    const held = this.#store.get(uid, entry.name);
    if (held && held.generation === row.generation) return null;
    this.#log(`person token: uid ${uid} ${entry.name}: ${held ? "signed in again" : "signed out"} while a refresh was under way; the refresh is dropped`);
    return held ? { ok: true, row: held } : refused("signin_required");
  }
}
