#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The launcher's half of install_mcp_launcher.sh: what each contained stdio
// server in a GAS_MCP_SERVERS list becomes on this host.
//
//   install_config.mjs check <servers.json> [--home <dir>] [--protect <path>]...
//       why an entry cannot be contained (no root needed); exit 2 if any
//   install_config.mjs names <servers.json>
//       the contained entries' names, one per line, for their accounts
//   install_config.mjs write <servers.json> --out <dir> --socket-gid <gid> --axis <axis>
//       [--unshare <path>] [--mkfifo <path>] [--home <dir>] [--protect <path>]...
//       as root: each server's policy (<out>/policies/<name>.yaml and its
//       .digest) from the pinned base, and <out>/launcher.json
//
// `write` also checks what only this host can say: the server's command and
// `read` paths exist and only root can change them, its account is a service
// account of its own, and its state folder is that account's, 0700.

import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync, chmodSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";

import { policyDir } from "../shared/envelope_policy.js";
import {
  BASE_POLICY,
  RUN_ROOT,
  STATE_ROOT,
  SYSTEM_PROTECTED,
  accountFor,
  containmentProblems,
  effectiveLimits,
  endpointsOf,
  entryDigest,
  loadOutsideLimits,
  stdioEntryOf,
} from "../shared/outside_containment.js";
import { digestFile, digestText, pinnedDigest } from "../shared/policy_digest.js";

const NOLOGIN = new Set(["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false"]);

/** The contained stdio entries of a server list, normalized. Throws on a shape error. */
export function containedEntries(list) {
  if (!Array.isArray(list)) throw new Error("the server list must be a JSON list");
  return list
    .map((s, i) => (s && typeof s === "object" && s.command && !s.url ? stdioEntryOf(s, i) : null))
    .filter((e) => e && e.contain);
}

/** Problems per entry, against GAS's directories, `home` and `protect` (installer side). */
export function installProblems(entries, { home = null, protect = [], limits, platform = "linux" } = {}) {
  const guard = [...SYSTEM_PROTECTED, ...(home ? [home] : []), ...protect];
  const out = [];
  for (const e of entries) {
    for (const p of containmentProblems(e, { protect: guard, limits, platform })) out.push(`${e.name}: ${p}`);
  }
  return out;
}

/** The server's policy: the base, its paths, its account and its network. */
export function composePolicy(baseText, entry, { exists = existsSync } = {}) {
  const doc = parseYaml(baseText);
  doc.name = `outside-mcp-${entry.name}`;
  doc.filesystem.read_only = [...doc.filesystem.read_only.filter((p) => exists(p)), ...entry.read];
  doc.filesystem.read_write = [...doc.filesystem.read_write.filter((p) => exists(p)), posix.join(RUN_ROOT, entry.name)];
  doc.process.run_as_user = accountFor(entry.name);
  const endpoints = endpointsOf(entry);
  doc.network = endpoints.length ? { mode: "proxy", policies: [{ name: entry.name, endpoints }] } : { mode: "block" };
  return stringifyYaml(doc);
}

function passwdEntry(name, text = readFileSync("/etc/passwd", "utf8")) {
  for (const line of text.split("\n")) {
    const f = line.split(":");
    if (f[0] === name && f.length >= 7) return { name, uid: Number(f[2]), gid: Number(f[3]), shell: f[6].trim() };
  }
  return null;
}

/** Only root can change `path`, nor any folder above it. */
function rootOnly(path, what) {
  const problems = [];
  let p = path;
  for (;;) {
    const st = lstatSync(p, { throwIfNoEntry: false });
    if (!st) {
      problems.push(`${what}: ${p} does not exist`);
      break;
    }
    if (st.uid !== 0) problems.push(`${what}: ${p} belongs to uid ${st.uid}, not root`);
    else if (st.mode & 0o022 && !(st.isDirectory() && st.mode & 0o1000)) problems.push(`${what}: ${p} is writable by others`);
    const up = dirname(p);
    if (up === p) break;
    p = up;
  }
  return problems;
}

/** Host checks for `write`. */
export function hostProblems(entry, { passwd } = {}) {
  const problems = [];
  const account = passwdEntry(accountFor(entry.name), passwd);
  if (!account) problems.push(`no account ${accountFor(entry.name)}`);
  else {
    if (account.uid === 0 || account.gid === 0) problems.push(`${account.name} is root's uid or gid`);
    if (!NOLOGIN.has(account.shell)) problems.push(`${account.name} is a login account (shell ${account.shell})`);
  }
  for (const p of rootOnly(safeReal(entry.command), "command")) problems.push(p);
  for (const r of entry.read) for (const p of rootOnly(safeReal(r), "read")) problems.push(p);
  const state = posix.join(STATE_ROOT, entry.name);
  const st = lstatSync(state, { throwIfNoEntry: false });
  if (!st?.isDirectory()) problems.push(`no state folder ${state}`);
  else if (account && (st.uid !== account.uid || (st.mode & 0o777) !== 0o700)) problems.push(`${state} must be ${account.name}'s, mode 0700`);
  return { account, problems };
}

function safeReal(p) {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

function writeAtomic(path, text, mode) {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode });
  chmodSync(tmp, mode);
  renameSync(tmp, path);
}

/** Compose and write everything the launcher needs. Returns the launcher config. */
export function writeInstall(entries, opts) {
  const dir = opts.policyDir ?? policyDir(process.env);
  const basePath = join(dir, `${BASE_POLICY}.yaml`);
  const pin = pinnedDigest(join(dir, `${BASE_POLICY}.digest`));
  const actual = digestFile(basePath);
  if (!pin || pin !== actual) throw new Error(`${basePath} fails its pin (${actual} against ${pin || "none"})`);
  const limits = loadOutsideLimits(dir);
  if (!limits.ok) throw new Error(`outside-mcp-limits: ${limits.reason}${limits.error ? ` (${limits.error})` : ""}`);
  const baseText = readFileSync(basePath, "utf8");
  const policies = join(opts.out, "policies");
  mkdirSync(policies, { recursive: true, mode: 0o755 });
  const servers = {};
  for (const e of entries) {
    const { account, problems } = hostProblems(e);
    if (problems.length) throw new Error(`${e.name}: ${problems.join("; ")}`);
    const text = composePolicy(baseText, e);
    const policy = join(policies, `${e.name}.yaml`);
    writeAtomic(policy, text, 0o644);
    writeAtomic(join(policies, `${e.name}.digest`), `${digestText(text)}\n`, 0o644);
    const env = Object.fromEntries(Object.entries(e.env ?? {}).map(([k, v]) => [k, String(v)]));
    servers[e.name] = {
      account: account.name,
      uid: account.uid,
      gid: account.gid,
      command: e.command,
      args: e.args,
      env,
      path: env.PATH ?? `${posix.dirname(e.command)}:/usr/local/bin:/usr/bin:/bin`,
      state: posix.join(STATE_ROOT, e.name),
      run: posix.join(RUN_ROOT, e.name),
      policy,
      policy_digest: digestText(text),
      entry_digest: entryDigest(e),
      network: e.hosts.length ? "proxy" : "none",
      hosts: e.hosts,
      limits: effectiveLimits(e.limits, limits).limits,
    };
  }
  const cfg = {
    version: 1,
    socket: posix.join(RUN_ROOT, "launcher.sock"),
    socket_gid: opts.socketGid,
    token_file: join(opts.out, "launcher.token"),
    axis: opts.axis,
    axis_socket: posix.join(RUN_ROOT, "no-axisd.sock"),
    unshare: opts.unshare ?? "/usr/bin/unshare",
    mkfifo: opts.mkfifo ?? "/usr/bin/mkfifo",
    base_policy_digest: actual,
    limits_digest: limits.digest,
    servers,
  };
  writeAtomic(join(opts.out, "launcher.json"), `${JSON.stringify(cfg, null, 2)}\n`, 0o600);
  return cfg;
}

function parseArgs(argv) {
  const [cmd, file, ...rest] = argv;
  const opts = { protect: [] };
  for (let i = 0; i < rest.length; i += 2) {
    const [k, v] = [rest[i], rest[i + 1]];
    if (v === undefined) throw new Error(`${k} needs a value`);
    if (k === "--protect") opts.protect.push(v);
    else if (k === "--home") opts.home = v;
    else if (k === "--out") opts.out = v;
    else if (k === "--socket-gid") opts.socketGid = Number(v);
    else if (k === "--axis") opts.axis = v;
    else if (k === "--unshare") opts.unshare = v;
    else if (k === "--mkfifo") opts.mkfifo = v;
    else throw new Error(`unknown option ${k}`);
  }
  return { cmd, file, opts };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const { cmd, file, opts } = parseArgs(process.argv.slice(2));
    if (!file) throw new Error("usage: install_config.mjs check|names|write <servers.json> ...");
    const entries = containedEntries(JSON.parse(readFileSync(file, "utf8")));
    const limits = loadOutsideLimits(policyDir(process.env));
    const problems = installProblems(entries, { home: opts.home, protect: [...opts.protect, file], limits });
    if (cmd === "names") {
      for (const e of entries) console.log(e.name);
    } else if (cmd === "check" || cmd === "write") {
      if (problems.length) {
        for (const p of problems) console.error(`cannot be contained: ${p}`);
        process.exit(2);
      }
      if (cmd === "write") {
        if (!opts.out || !Number.isInteger(opts.socketGid) || !opts.axis) throw new Error("write needs --out, --socket-gid and --axis");
        const cfg = writeInstall(entries, opts);
        for (const [name, s] of Object.entries(cfg.servers)) {
          console.log(`${name}: ${s.account} (uid ${s.uid}), network ${s.network}${s.hosts.length ? ` (${s.hosts.join(", ")})` : ""}, policy ${s.policy_digest}, entry ${s.entry_digest}`);
        }
      } else {
        console.log(`${entries.length} contained server(s), none refused`);
      }
    } else {
      throw new Error(`unknown command ${cmd}`);
    }
  } catch (e) {
    console.error(`install_config: ${e.message}`);
    process.exit(2);
  }
}
