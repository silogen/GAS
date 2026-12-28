// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_LAYOUT: who can change what the gateway runs.
//   system (default)  the installed services (platforms/halo/install_service_accounts.sh):
//                     code, Node and policies owned by root, the ledger and its key
//                     owned by the broker's account (or the gateway's own, without a
//                     broker), the GitHub App key by the credential proxy's, tool
//                     commands in the session microVM, which the sandbox helper runs
//                     under its own account. Nothing running as the desk user can
//                     change or read any of it.
//   user              the single-user layout of a checkout (development, laptops,
//                     test scripts). The desk user can change GAS code, policies and
//                     the ledger; the gateway says so at start and records it.
// Production refuses user (gas_profile.js). Root can still change everything;
// the witness (witness/README.md) is what catches that.
//
// The checks run where a gateway starts as a program, not in
// createUnifiedGateway, so tests that build a gateway are unaffected.

import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname as hostDirname, posix, resolve as hostResolve } from "node:path";
import { fileURLToPath } from "node:url";

import { stateRootFromAuditDb } from "./state_namespace.js";

// The system layout is Linux only, so its paths are POSIX wherever this runs.
const { dirname, join, relative, resolve, isAbsolute } = posix;

export const LAYOUT = Object.freeze({ system: "system", user: "user" });

export const LAYOUT_FIX =
  "install the services (stack/platforms/halo/install_service_accounts.sh), or set GAS_LAYOUT=user for a development run";

const NOLOGIN = new Set(["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"]);
const CODE_ROOT = hostResolve(hostDirname(fileURLToPath(import.meta.url)), "..");
const MAX_PROBLEMS = 12;

/** "system" (also when unset), "user", or null for anything else. */
export function layoutMode(env = process.env) {
  const v = String(env.GAS_LAYOUT ?? "").trim();
  if (v === "" || v === LAYOUT.system) return LAYOUT.system;
  if (v === LAYOUT.user) return LAYOUT.user;
  return null;
}

/** The host as the checks see it; tests pass their own. */
export function hostIo() {
  const safe = (fn) => (p) => {
    try {
      return fn(p);
    } catch {
      return null;
    }
  };
  return {
    platform: process.platform,
    uid: typeof process.getuid === "function" ? process.getuid() : null,
    execPath: process.execPath,
    codeRoot: CODE_ROOT,
    lstat: safe(lstatSync),
    readdir: safe(readdirSync),
    realpath: safe(realpathSync),
    passwd: () => safe(readFileSync)("/etc/passwd")?.toString("utf8") ?? "",
    group: () => safe(readFileSync)("/etc/group")?.toString("utf8") ?? "",
    uidMin: loginUidMin(safe(readFileSync)("/etc/login.defs")?.toString("utf8") ?? ""),
    stateRoot: stateRootFromAuditDb,
  };
}

/** Login accounts start at UID_MIN in /etc/login.defs (1000 when unset). */
function loginUidMin(text) {
  const m = text.match(/^\s*UID_MIN\s+(\d+)/m);
  return m ? Number(m[1]) : 1000;
}

function inside(path, root) {
  const rel = relative(root, path);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

const octal = (mode) => (mode & 0o7777).toString(8).padStart(4, "0");

class Problems {
  list = [];
  add(text) {
    if (this.list.length < MAX_PROBLEMS) this.list.push(text);
  }
  get full() {
    return this.list.length >= MAX_PROBLEMS;
  }
}

function passwdEntries(io) {
  const out = [];
  for (const line of io.passwd().split("\n")) {
    const f = line.split(":");
    if (f.length >= 7) out.push({ name: f[0], uid: Number(f[2]), gid: Number(f[3]), shell: f[6].trim() });
  }
  return out;
}

function account(io, uid) {
  return passwdEntries(io).find((e) => e.uid === uid) ?? null;
}

/** Not root and not a login account: a service account of its own. */
function serviceAccount(io, uid, role, out) {
  if (uid === 0) return out.add(`running as root; the ${role} runs as its own service account`);
  const who = account(io, uid);
  if (!who) out.add(`uid ${uid} has no /etc/passwd entry`);
  else if (!NOLOGIN.has(who.shell)) out.add(`running as ${who.name}, a login account (shell ${who.shell})`);
}

/** This stack and the Node running it are root's; returns the stack's real path. */
function codeAndNode(io, out) {
  const code = io.realpath(io.codeRoot) ?? io.codeRoot;
  rootOnlyPath(io, code, "code", out);
  rootOnlyPath(io, io.execPath, "node", out);
  return code;
}

function idSetting(value) {
  const v = String(value ?? "").trim();
  return /^\d+$/.test(v) ? Number(v) : null;
}

/** Every directory above `path` is root's and only root can write it. */
function ancestorsRootOnly(io, path, what, out) {
  let p = dirname(path);
  for (;;) {
    rootOnly(io, p, what, out);
    const up = dirname(p);
    if (up === p) return;
    p = up;
  }
}

function rootOnly(io, p, what, out) {
  const st = io.lstat(p);
  if (!st) out.add(`${what}: ${p} is missing`);
  else if (st.uid !== 0) out.add(`${what}: ${p} is owned by uid ${st.uid}, not root`);
  else if (!st.isSymbolicLink() && st.mode & 0o022) out.add(`${what}: ${p} is writable by group or others (${octal(st.mode)})`);
}

/** `path` (resolved), what is above it, and for a directory everything below it, is root-only. */
function rootOnlyPath(io, path, what, out) {
  const real = io.realpath(path) ?? resolve(path);
  ancestorsRootOnly(io, real, what, out);
  rootOnly(io, real, what, out);
  if (io.lstat(real)?.isDirectory()) rootOnlyTree(io, real, what, out);
}

function rootOnlyTree(io, root, what, out) {
  const stack = [root];
  while (stack.length && !out.full) {
    const dir = stack.pop();
    for (const name of io.readdir(dir) ?? []) {
      const p = join(dir, name);
      const st = io.lstat(p);
      if (!st) continue;
      if (st.isSymbolicLink()) {
        if (st.uid !== 0) out.add(`${what}: ${p} is owned by uid ${st.uid}, not root`);
        const target = io.realpath(p);
        if (target && !inside(target, root)) rootOnlyPath(io, target, what, out);
        continue;
      }
      rootOnly(io, p, what, out);
      if (st.isDirectory()) stack.push(p);
    }
  }
}

/** A secret the gateway reads: root's or the gateway's, nobody else can read it. */
function secretFile(io, path, uid, what, out) {
  const real = io.realpath(path) ?? resolve(path);
  ancestorsRootOnly(io, real, what, out);
  const st = io.lstat(real);
  if (!st) return out.add(`${what}: ${real} is missing`);
  if (st.uid !== 0 && st.uid !== uid) out.add(`${what}: ${real} is owned by uid ${st.uid}`);
  if (st.mode & 0o077) out.add(`${what}: ${real} is open to group or others (${octal(st.mode)})`);
}

/** The ledger at `db`, its WAL and its directory belong to this account alone. */
function ledgerOwned(io, db, uid, out) {
  const dir = dirname(db);
  ancestorsRootOnly(io, dir, "ledger", out);
  ownedPrivate(io, dir, uid, "ledger", out, { dir: true });
  for (const f of [db, `${db}-wal`, `${db}-shm`]) {
    if (io.lstat(f)) ownedPrivate(io, f, uid, "ledger", out);
  }
}

/**
 * The gateway's wallet and state tree, and its ledger unless the broker
 * writes it, belong to this account alone. With a broker AUDIT_DB only places
 * them (and holds the tombstone of a ledger that moved to the broker).
 */
function gatewayFiles(io, env, uid, out, { ledger = true } = {}) {
  const db = resolve(String(env.AUDIT_DB || "./audit.db"));
  const dir = dirname(db);
  if (ledger) ledgerOwned(io, db, uid, out);
  else {
    ancestorsRootOnly(io, dir, "state", out);
    ownedPrivate(io, dir, uid, "state", out, { dir: true });
  }
  const state = io.stateRoot(db, env);
  if (!inside(state, dir)) {
    ancestorsRootOnly(io, state, "state tree", out);
    if (io.lstat(state)) ownedPrivate(io, state, uid, "state tree", out, { dir: true });
  }
}

function ownedPrivate(io, p, uid, what, out, { dir = false } = {}) {
  const st = io.lstat(p);
  if (!st) return out.add(`${what}: ${p} is missing`);
  if (st.isSymbolicLink()) return out.add(`${what}: ${p} is a link`);
  if (dir && !st.isDirectory()) return out.add(`${what}: ${p} is not a directory`);
  if (st.uid !== uid) out.add(`${what}: ${p} is owned by uid ${st.uid}, not this account (uid ${uid})`);
  if (st.mode & 0o077) out.add(`${what}: ${p} is open to group or others (${octal(st.mode)})`);
}

/** Nobody but root, this account or a service account could plant a socket there. */
function socketDir(io, socketPath, uid, what, out) {
  const dir = dirname(resolve(socketPath));
  ancestorsRootOnly(io, dir, what, out);
  const st = io.lstat(dir);
  if (!st) return out.add(`${what}: ${dir} is missing`);
  if (st.uid !== 0 && st.uid !== uid && st.uid >= io.uidMin) out.add(`${what}: ${dir} is owned by login uid ${st.uid}`);
  if (st.mode & 0o022) out.add(`${what}: ${dir} is writable by group or others (${octal(st.mode)})`);
}

/**
 * A socket of a service that must not be this account (the credential proxy,
 * the sandbox helper): its directory belongs to another service account, so
 * only that service could have planted it. `required`: a missing directory
 * is a problem (the sandbox helper), not just a service that is down.
 */
function otherServiceSocketDir(io, socketPath, uid, what, out, { required = false } = {}) {
  const sock = resolve(socketPath);
  const dir = dirname(sock);
  ancestorsRootOnly(io, dir, what, out);
  const st = io.lstat(dir);
  if (!st) {
    if (required) out.add(`${what}: ${dir} is missing`);
    return;
  }
  if (st.uid === uid) out.add(`${what}: ${dir} is this gateway's own (uid ${uid}); that service runs under its own account`);
  else if (st.uid >= io.uidMin) out.add(`${what}: ${dir} is owned by login uid ${st.uid}`);
  if (st.mode & 0o022) out.add(`${what}: ${dir} is writable by group or others (${octal(st.mode)})`);
  if (io.lstat(sock)?.uid === uid) out.add(`${what}: ${sock} is this gateway's own (uid ${uid})`);
}

/** This account's own socket: nobody but it and root could replace it. */
function ownSocketDir(io, socketPath, uid, what, out) {
  const dir = dirname(resolve(socketPath));
  ancestorsRootOnly(io, dir, what, out);
  const st = io.lstat(dir);
  if (!st) return out.add(`${what}: ${dir} is missing`);
  if (st.uid !== 0 && st.uid !== uid) out.add(`${what}: ${dir} is owned by uid ${st.uid}, not this account (uid ${uid})`);
  if (st.mode & 0o022) out.add(`${what}: ${dir} is writable by group or others (${octal(st.mode)})`);
}

/** Group `gid`'s name and its accounts, as members or by primary group; null when there is none. */
function groupAccounts(io, gid) {
  const users = passwdEntries(io);
  const entry = io
    .group()
    .split("\n")
    .map((line) => line.split(":"))
    .find((f) => f.length >= 4 && Number(f[2]) === gid);
  if (!entry) return null;
  const names = new Set(entry[3].split(",").map((n) => n.trim()).filter(Boolean));
  for (const u of users) if (u.gid === gid) names.add(u.name);
  return { name: entry[0], accounts: [...names].map((name) => ({ name, uid: users.find((e) => e.name === name)?.uid ?? null })) };
}

/** Group `gid` has no account outside `allowed`. */
function groupOnly(io, gid, allowed, what, out, could = "ask for tickets") {
  const group = groupAccounts(io, gid);
  if (!group) return out.add(`${what}: no group has gid ${gid}`);
  for (const a of group.accounts) {
    if (a.uid === null || !allowed.has(a.uid)) out.add(`${what}: ${a.name} is in group ${group.name}, so it could ${could}`);
  }
}

/**
 * A socket's group holds this account and its one client (`client` when it is
 * known). Node cannot see a unix-socket caller's uid, so that group is the
 * whole check, and a group several sockets share lets each client reach all.
 */
function oneClient(io, gid, self, client, what, out) {
  const group = groupAccounts(io, gid);
  if (!group) return out.add(`${what}: no group has gid ${gid}`);
  const others = group.accounts.filter((a) => a.uid !== self);
  if (client !== null) groupOnly(io, gid, new Set([self, client]), what, out, "use that socket");
  else if (others.length > 1) out.add(`${what}: group ${group.name} holds ${others.map((a) => a.name).join(", ")}; it is for one client`);
}

function catalogPin(path) {
  return String(path).replace(/\.json$/i, ".digest");
}

/** Policy and key paths the env names; secrets are checked separately. */
function configPaths(env) {
  const out = [];
  const add = (what, p) => {
    const v = String(p || "").trim();
    if (v) out.push([what, v]);
  };
  add("AXIS_POLICY_DIR", env.AXIS_POLICY_DIR);
  if (/\.(ya?ml)$/i.test(String(env.AXIS_POLICY || ""))) add("AXIS_POLICY", env.AXIS_POLICY);
  add("AXIS_CATALOG", env.AXIS_CATALOG);
  if (String(env.AXIS_CATALOG || "").trim()) add("AXIS_CATALOG pin", catalogPin(env.AXIS_CATALOG));
  add("LEDGER_TPM_PUBKEY_FILE", env.LEDGER_TPM_PUBKEY_FILE);
  add("LEDGER_WITNESS_PUBKEY_FILE", env.LEDGER_WITNESS_PUBKEY_FILE);
  add("GAS_ATTEST_AK_PUB_FILE", env.GAS_ATTEST_AK_PUB_FILE);
  return out;
}

const SECRETS = ["LEDGER_TPM_AUTH_FILE", "DEFENSECLAW_TOKEN_FILE", "GATEWAY_MCP_TOKEN_FILE"];

/**
 * Why this process's layout is one the desk user could change; empty means
 * protected. Stops after a dozen.
 */
export function systemLayoutProblems(env = process.env, io = hostIo()) {
  if (io.platform !== "linux") return [`the system layout is Linux only (this is ${io.platform})`];
  const out = new Problems();
  const uid = io.uid;
  serviceAccount(io, uid, "gateway", out);
  const code = codeAndNode(io, out);
  for (const [what, p] of configPaths(env)) {
    const real = io.realpath(p) ?? resolve(p);
    if (!inside(real, code)) rootOnlyPath(io, real, what, out);
  }
  for (const key of SECRETS) {
    const p = String(env[key] || "").trim();
    if (p) secretFile(io, p, uid, key, out);
  }
  const broker = String(env.GAS_BROKER_SOCKET || "").trim();
  if (broker) otherServiceSocketDir(io, broker, uid, "GAS_BROKER_SOCKET", out, { required: true });
  gatewayFiles(io, env, uid, out, { ledger: !broker });
  const sandbox = String(env.SANDBOX_SOCKET || "").trim();
  if (!sandbox) out.add("SANDBOX_SOCKET unset: tool commands would run on the host as the gateway's account");
  else {
    otherServiceSocketDir(io, sandbox, uid, "SANDBOX_SOCKET", out, { required: true });
    const tree = String(env.SANDBOX_TREE_BIN || "").trim();
    if (!tree) out.add("SANDBOX_TREE_BIN unset: the sandbox helper's account cannot read or write the state tree");
    else rootOnlyPath(io, tree, "SANDBOX_TREE_BIN", out);
  }
  const approver = String(env.APPROVER_GATEWAY_SOCKET || "").trim();
  if (approver) socketDir(io, approver, uid, "APPROVER_GATEWAY_SOCKET", out);
  const tickets = String(env.GATEWAY_CREDENTIAL_TICKET_SOCK || "").trim();
  if (tickets) otherServiceSocketDir(io, tickets, uid, "GATEWAY_CREDENTIAL_TICKET_SOCK", out);
  // The session door: the kernel names whoever starts the session, through a helper only root could change.
  const door = String(env.GATEWAY_SESSION_DOOR || "").trim();
  if (door) {
    ownSocketDir(io, door, uid, "GATEWAY_SESSION_DOOR", out);
    const helper = String(env.GAS_PEERCRED_BIN || "").trim();
    if (!helper) out.add("GAS_PEERCRED_BIN unset: the gateway would build its own helper to read the session door's caller");
    else rootOnlyPath(io, helper, "GAS_PEERCRED_BIN", out);
  }
  const dcHook = String(env.DEFENSECLAW_HOOK_SOCKET || "").trim();
  if (dcHook) otherServiceSocketDir(io, dcHook, uid, "DEFENSECLAW_HOOK_SOCKET", out);
  return out.list;
}

/**
 * The credential proxy as install_service_accounts.sh runs it (gas-cred): only
 * its account and root can read the App key or people's tokens, or replace its
 * sockets; no account but the gateway's shares the ticket socket's group; and
 * only root could change the server list that says where a person's token
 * goes, or the helper that names who signs in. Without an App key it holds
 * people's tokens alone (CREDENTIAL_PERSON_STORE).
 */
export function credentialProxyLayoutProblems(env = process.env, io = hostIo()) {
  if (io.platform !== "linux") return [`the system layout is Linux only (this is ${io.platform})`];
  const out = new Problems();
  const uid = io.uid;
  serviceAccount(io, uid, "credential proxy", out);
  const gateway = idSetting(env.GATEWAY_UID);
  if (gateway === null) out.add("GATEWAY_UID unset: the ticket socket is for the gateway's account");
  else if (gateway === uid) out.add(`running as the gateway's account (uid ${uid}), which could then read the App key`);
  const code = codeAndNode(io, out);
  const catalog = String(env.CATALOG_PATH || "").trim();
  if (catalog) {
    const real = io.realpath(catalog) ?? resolve(catalog);
    if (!inside(real, code)) rootOnlyPath(io, real, "CATALOG_PATH", out);
  }
  const key = String(env.GITHUB_APP_PRIVATE_KEY_FILE || "").trim();
  const store = String(env.CREDENTIAL_PERSON_STORE || "").trim();
  if (!key && !store) out.add("GITHUB_APP_PRIVATE_KEY_FILE unset");
  else if (key) {
    ancestorsRootOnly(io, resolve(key), "GITHUB_APP_PRIVATE_KEY_FILE", out);
    ownedPrivate(io, resolve(key), uid, "GITHUB_APP_PRIVATE_KEY_FILE", out);
  }
  if (store) personLayout(io, env, uid, store, out);
  const sock = String(env.CREDENTIAL_TICKET_SOCK || "").trim();
  if (!sock) out.add("CREDENTIAL_TICKET_SOCK unset: the gateway could not find the ticket socket");
  else ownSocketDir(io, sock, uid, "CREDENTIAL_TICKET_SOCK", out);
  const gid = idSetting(env.CREDENTIAL_TICKET_GID);
  if (gid === null) out.add("CREDENTIAL_TICKET_GID unset: the gateway's account could not open the ticket socket");
  else groupOnly(io, gid, new Set([uid, gateway]), "CREDENTIAL_TICKET_GID", out);
  return out.list;
}

/** Per-person sign-in (shared/person_signin.js): the token store, the sign-in socket and what decides them. */
function personLayout(io, env, uid, store, out) {
  const dir = dirname(resolve(store));
  ancestorsRootOnly(io, dir, "CREDENTIAL_PERSON_STORE", out);
  ownedPrivate(io, dir, uid, "CREDENTIAL_PERSON_STORE", out, { dir: true });
  if (io.lstat(resolve(store))) ownedPrivate(io, resolve(store), uid, "CREDENTIAL_PERSON_STORE", out);
  const sock = String(env.CREDENTIAL_SIGNIN_SOCK || "").trim();
  if (!sock) out.add("CREDENTIAL_SIGNIN_SOCK unset: people could not find the sign-in socket");
  else ownSocketDir(io, sock, uid, "CREDENTIAL_SIGNIN_SOCK", out);
  const helper = String(env.GAS_PEERCRED_BIN || "").trim();
  if (!helper) out.add("GAS_PEERCRED_BIN unset: the proxy would build its own helper to read who signs in");
  else rootOnlyPath(io, helper, "GAS_PEERCRED_BIN", out);
  const servers = String(env.GAS_MCP_SERVERS || "").trim();
  if (!servers) out.add("GAS_MCP_SERVERS unset: no server to sign in to");
  else if (!servers.startsWith("[")) rootOnlyPath(io, servers, "GAS_MCP_SERVERS", out);
}

const BROKER_SOCKETS = [
  ["BROKER_GATEWAY_SOCKET", "BROKER_GATEWAY_GID", "gateway"],
  ["BROKER_HELPER_SOCKET", "BROKER_HELPER_GID", "helper"],
  ["BROKER_PROXY_SOCKET", "BROKER_PROXY_GID", "proxy"],
  ["BROKER_APPROVER_SOCKET", "BROKER_APPROVER_GID", "approver"],
];

/**
 * The broker as install_service_accounts.sh runs it (gas-broker), with the
 * settings brokerd resolved: only its account and root can open the ledger
 * and the ledger key, and each socket is open to its one client alone, the
 * gateway's account for the gateway socket.
 */
export function brokerLayoutProblems(env = process.env, io = hostIo()) {
  if (io.platform !== "linux") return [`the system layout is Linux only (this is ${io.platform})`];
  const out = new Problems();
  const uid = io.uid;
  serviceAccount(io, uid, "broker", out);
  const gateway = idSetting(env.GATEWAY_UID);
  if (gateway === null) out.add("GATEWAY_UID unset: the broker could not refuse the gateway's account");
  else if (gateway === uid) out.add(`running as the gateway's account (uid ${uid}), which could then write its own authority`);
  const code = codeAndNode(io, out);
  for (const [what, p] of configPaths(env)) {
    const real = io.realpath(p) ?? resolve(p);
    if (!inside(real, code)) rootOnlyPath(io, real, what, out);
  }
  const auth = String(env.LEDGER_TPM_AUTH_FILE || "").trim();
  if (auth) secretFile(io, auth, uid, "LEDGER_TPM_AUTH_FILE", out);
  const db = String(env.BROKER_AUDIT_DB || "").trim();
  if (!db) out.add("BROKER_AUDIT_DB unset");
  else ledgerOwned(io, resolve(db), uid, out);
  for (const [sock, gidKey, client] of BROKER_SOCKETS) {
    const path = String(env[sock] || "").trim();
    if (!path) continue;
    ownSocketDir(io, path, uid, sock, out);
    const gid = idSetting(env[gidKey]);
    if (gid === null) out.add(`${gidKey} unset: the ${client} socket would have the broker's own group`);
    else oneClient(io, gid, uid, client === "gateway" ? gateway : null, gidKey, out);
  }
  return out.list;
}

/**
 * At a gateway's start. GAS_LAYOUT=user runs with a warning; otherwise an
 * unprotected layout refuses. `userOnly` entry points (the stdio tool plane,
 * the standalone inference proxy) run as the desk user by design, so they
 * only run with GAS_LAYOUT=user. `checks` is the component's own list
 * (credentialProxyLayoutProblems for the proxy) and `exposes` what the warning
 * names. Returns the axis.gateway.layout fields.
 */
export function enforceLayout({
  env = process.env,
  component = "gateway",
  userOnly = false,
  checks = systemLayoutProblems,
  exposes = "change GAS code, policies and this ledger",
  io = hostIo(),
  log = (m) => console.error(m),
} = {}) {
  const mode = layoutMode(env);
  if (mode === null) throw new Error(`[${component}] GAS_LAYOUT must be system or user; got ${JSON.stringify(env.GAS_LAYOUT)}`);
  const record = { layout: mode, uid: io.uid, code_root: io.codeRoot };
  if (mode === LAYOUT.user) {
    const who = io.uid === null ? "this user" : account(io, io.uid)?.name || `uid ${io.uid}`;
    log(
      `[${component}] GAS_LAYOUT=user: unprotected. Anything running as ${who} can ${exposes}. ` +
        "Outside development, run the installed services.",
    );
    return record;
  }
  if (userOnly) {
    throw new Error(
      `[${component}] runs as the desk user by design, so only GAS_LAYOUT=user (development) starts it; ` +
        "the installed services run the unified gateway",
    );
  }
  const problems = checks(env, io);
  if (problems.length) {
    throw new Error(`[${component}] refusing to start unprotected:\n  - ${problems.join("\n  - ")}\nTo fix: ${LAYOUT_FIX}.`);
  }
  return record;
}
