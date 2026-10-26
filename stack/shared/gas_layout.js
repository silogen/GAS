// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS_LAYOUT: who can change what the gateway runs.
//   system (default)  the installed services (platforms/halo/install_service_accounts.sh):
//                     code, Node and policies owned by root, the ledger owned by the
//                     gateway's own account, tool commands in the session microVM.
//                     Nothing running as the desk user can change any of it.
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

function account(io, uid) {
  for (const line of io.passwd().split("\n")) {
    const f = line.split(":");
    if (f.length >= 7 && Number(f[2]) === uid) return { name: f[0], shell: f[6].trim() };
  }
  return null;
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
  if (st.mode & 0o027) out.add(`${what}: ${real} is open to others or group-writable (${octal(st.mode)})`);
}

/** The ledger, its wallet and state tree belong to this account alone. */
function ledgerFiles(io, env, uid, out) {
  const db = resolve(String(env.AUDIT_DB || "./audit.db"));
  const dir = dirname(db);
  ancestorsRootOnly(io, dir, "ledger", out);
  ownedPrivate(io, dir, uid, "ledger", out, { dir: true });
  for (const f of [db, `${db}-wal`, `${db}-shm`]) {
    if (io.lstat(f)) ownedPrivate(io, f, uid, "ledger", out);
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
  if (st.uid !== uid) out.add(`${what}: ${p} is owned by uid ${st.uid}, not this gateway (uid ${uid})`);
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
  if (uid === 0) out.add("running as root; the gateway runs as its own service account");
  else {
    const who = account(io, uid);
    if (!who) out.add(`uid ${uid} has no /etc/passwd entry`);
    else if (!NOLOGIN.has(who.shell)) out.add(`running as ${who.name}, a login account (shell ${who.shell})`);
  }
  const code = io.realpath(io.codeRoot) ?? io.codeRoot;
  rootOnlyPath(io, code, "code", out);
  rootOnlyPath(io, io.execPath, "node", out);
  for (const [what, p] of configPaths(env)) {
    const real = io.realpath(p) ?? resolve(p);
    if (!inside(real, code)) rootOnlyPath(io, real, what, out);
  }
  for (const key of SECRETS) {
    const p = String(env[key] || "").trim();
    if (p) secretFile(io, p, uid, key, out);
  }
  ledgerFiles(io, env, uid, out);
  const sandbox = String(env.SANDBOX_SOCKET || "").trim();
  if (!sandbox) out.add("SANDBOX_SOCKET unset: tool commands would run on the host as the gateway's account");
  else socketDir(io, sandbox, uid, "SANDBOX_SOCKET", out);
  const approver = String(env.APPROVER_GATEWAY_SOCKET || "").trim();
  if (approver) socketDir(io, approver, uid, "APPROVER_GATEWAY_SOCKET", out);
  return out.list;
}

/**
 * At a gateway's start. GAS_LAYOUT=user runs with a warning; otherwise an
 * unprotected layout refuses. `userOnly` entry points (the stdio tool plane,
 * the standalone inference proxy) run as the desk user by design, so they
 * only run with GAS_LAYOUT=user. Returns the axis.gateway.layout fields.
 */
export function enforceLayout({ env = process.env, component = "gateway", userOnly = false, io = hostIo(), log = (m) => console.error(m) } = {}) {
  const mode = layoutMode(env);
  if (mode === null) throw new Error(`[${component}] GAS_LAYOUT must be system or user; got ${JSON.stringify(env.GAS_LAYOUT)}`);
  const record = { layout: mode, uid: io.uid, code_root: io.codeRoot };
  if (mode === LAYOUT.user) {
    const who = io.uid === null ? "this user" : account(io, io.uid)?.name || `uid ${io.uid}`;
    log(
      `[${component}] GAS_LAYOUT=user: unprotected. Anything running as ${who} can change GAS code, ` +
        "policies and this ledger. Outside development, run the installed services.",
    );
    return record;
  }
  if (userOnly) {
    throw new Error(
      `[${component}] runs as the desk user by design, so only GAS_LAYOUT=user (development) starts it; ` +
        "the installed services run the unified gateway",
    );
  }
  const problems = systemLayoutProblems(env, io);
  if (problems.length) {
    throw new Error(`[${component}] refusing to start unprotected:\n  - ${problems.join("\n  - ")}\nTo fix: ${LAYOUT_FIX}.`);
  }
  return record;
}
