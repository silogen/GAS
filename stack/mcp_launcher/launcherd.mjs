#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// gas-mcp-launcher: runs each outside MCP server (GAS_MCP_SERVERS, stdio) as
// its own account, under its own AXIS policy, in its own cgroup, and stops it
// with the gateway. It runs as root (platforms/halo/install_mcp_launcher.sh),
// the only part of GAS that switches uid for outside servers. From the
// gateway it takes a server's name, the launcher token and the digest of the
// gateway's copy of the entry, which must be the one it was installed with;
// never a command, a path or an environment.
//
// For each start:
//   - a cgroup srv-<name>-<instance> under its own delegated one, with the
//     server's limits; AXIS and everything the server forks run in it
//   - /run/gas-mcp/<name>/<instance>, root's and readable by the server's
//     group, with the entry's environment (env) and the FIFO the server
//     writes MCP to (out): AXIS closes every fd past stderr, passes only the
//     variables it calls essential, and writes its own log lines to stdout
//   - without hosts, a new network namespace with no interfaces up; with
//     hosts, AXIS's proxy mode, whose ALLOWED and DENIED lines go to the
//     gateway as egress records
//   - axis run --policy <the server's pinned policy> as root: AXIS drops to
//     gas-mcp-<name> (run_as_user) and applies Landlock and seccomp, then a
//     shell reads the env file and execs the server with stdout on the FIFO
// When the gateway asks, its connection drops, the server exits or the
// launcher stops, the server's stdin is closed, so a server that exits on
// EOF lets AXIS tear its sandbox down (its network namespace included). One
// that does not gets SIGINT: axis run then cleans up its namespaces but does
// not kill its child, whose wait it has handed to another thread. Then the
// cgroup is killed, so nothing the server started outlives it, and the
// report names what was still in it.

import { execFileSync, spawn as nodeSpawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  chownSync,
  constants as fsc,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmdirSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer, Socket } from "node:net";
import { posix } from "node:path";
import { fileURLToPath } from "node:url";

import { frame, lineSplitter, MAX_LINE_BYTES, MAX_REQUEST_BYTES } from "./protocol.js";

const STOP_EOF_MS = 2000;
const STOP_INT_MS = 1500;
const KILL_WAIT_MS = 5000;
const MAX_LEFT = 32;
const REQUEST_TIMEOUT_MS = 10_000;
const LOG_LINES_PER_MINUTE = 200;
const DETAIL_CHARS = 300;
const CONTROLLERS = ["cpu", "memory", "pids"];
const CPU_PERIOD_US = 100_000;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const NAME_RE = /^[a-z][a-z0-9-]{0,23}$/;
// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1B\[[0-9;]*[A-Za-z]/g;
// Linux only: every path here is POSIX.
const { isAbsolute, join } = posix;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** One shell word, single-quoted. */
export const shellQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

/** The env file the shim sources: one export per variable of the entry. */
export function envFileText(env = {}) {
  return Object.entries(env)
    .map(([k, v]) => {
      if (!ENV_KEY_RE.test(k)) throw new Error(`env: ${JSON.stringify(k)} is not a variable name`);
      return `export ${k}=${shellQuote(v)}\n`;
    })
    .join("");
}

/** What AXIS runs: a shell that takes the entry's environment and execs the server, its stdout on the FIFO. */
export function shimScript({ envFile, outFifo }) {
  return `. ${shellQuote(envFile)} && exec "$0" "$@" >${shellQuote(outFifo)}`;
}

/** argv for one server: join the cgroup, then (without hosts) a new network namespace, then AXIS. */
export function launchArgv(cfg, server, { procs, envFile, outFifo }) {
  const axis = [
    cfg.axis,
    "--socket",
    cfg.axis_socket,
    "run",
    "--policy",
    server.policy,
    "--",
    "/bin/sh",
    "-c",
    shimScript({ envFile, outFifo }),
    server.command,
    ...server.args,
  ];
  const net = server.network === "proxy" ? [] : [cfg.unshare, "--net", "--"];
  return ["/bin/sh", "-c", 'echo $$ > "$0" && exec "$@"', procs, ...net, ...axis];
}

/** AXIS's environment. It passes the server only what it calls essential; RUST_LOG and NO_COLOR are its own. */
export function axisEnv(server) {
  return {
    PATH: server.path,
    HOME: server.state,
    TMPDIR: join(server.state, ".tmp"),
    LANG: "C.UTF-8",
    USER: server.account,
    NO_COLOR: "1",
    RUST_LOG: "warn",
  };
}

/** An AXIS proxy decision in one of its log lines, or null. */
export function egressOf(line) {
  const l = String(line).replace(ANSI_RE, "");
  let m = l.match(/axis_proxy\S*: sandbox \S+: (ALLOWED|DENIED) (.+):(\d+) \((.*)\)\s*$/);
  if (m) {
    return { decision: m[1] === "ALLOWED" ? "allowed" : "denied", host: m[2], port: Number(m[3]), detail: m[4].slice(0, DETAIL_CHARS) };
  }
  m = l.match(/axis_proxy\S*: sandbox \S+: connection from \S+ failed: (.*)$/);
  if (m) return { decision: "failed", host: null, port: null, detail: m[1].slice(0, DETAIL_CHARS) };
  return null;
}

/** The launcher's config (install_config.mjs writes it). Throws on anything missing. */
export function checkConfig(cfg) {
  if (cfg?.version !== 1) throw new Error("launcher config: version 1 is required");
  for (const k of ["socket", "token_file", "axis", "axis_socket", "unshare", "mkfifo"]) {
    if (typeof cfg[k] !== "string" || !isAbsolute(cfg[k])) throw new Error(`launcher config: ${k} must be an absolute path`);
  }
  if (!Number.isInteger(cfg.socket_gid)) throw new Error("launcher config: socket_gid must be a gid");
  if (!cfg.servers || typeof cfg.servers !== "object") throw new Error("launcher config: no servers");
  for (const [name, s] of Object.entries(cfg.servers)) {
    if (!NAME_RE.test(name)) throw new Error(`launcher config: bad server name ${name}`);
    for (const k of ["account", "command", "path", "state", "run", "policy", "policy_digest", "entry_digest"]) {
      if (typeof s[k] !== "string" || !s[k]) throw new Error(`launcher config ${name}: ${k} is missing`);
    }
    for (const k of ["command", "state", "run", "policy"]) {
      if (!isAbsolute(s[k])) throw new Error(`launcher config ${name}: ${k} must be absolute`);
    }
    if (!Number.isInteger(s.uid) || !Number.isInteger(s.gid) || s.uid === 0 || s.gid === 0) {
      throw new Error(`launcher config ${name}: uid and gid must be a service account's`);
    }
    if (!Array.isArray(s.args) || s.args.some((a) => typeof a !== "string")) throw new Error(`launcher config ${name}: args`);
    if (!["none", "proxy"].includes(s.network)) throw new Error(`launcher config ${name}: network is none or proxy`);
    const l = s.limits;
    if (!l || !Number.isInteger(l.tasks) || !Number.isInteger(l.memory_mb) || !(l.cpus > 0)) {
      throw new Error(`launcher config ${name}: limits`);
    }
    envFileText(s.env ?? {});
  }
  return cfg;
}

/** Cgroups for the servers, under the launcher's own delegated one (Delegate=yes). */
export class LauncherCgroups {
  constructor(root) {
    this.root = root;
  }

  /** Move this process into a launcher/ leaf and hand cpu, memory and pids down. */
  static forProcess({ pid = process.pid, readSelf = () => readFileSync("/proc/self/cgroup", "utf8"), base = "/sys/fs/cgroup" } = {}) {
    const line = readSelf().split("\n").find((l) => l.startsWith("0::"));
    const rel = line?.slice(3).trim();
    if (!rel?.startsWith("/") || rel.split("/").includes("..")) throw new Error("no cgroup v2 entry in /proc/self/cgroup");
    const root = join(base, rel);
    const available = readFileSync(join(root, "cgroup.controllers"), "utf8").split(/\s+/);
    const missing = CONTROLLERS.filter((c) => !available.includes(c));
    if (missing.length) throw new Error(`${root} has no ${missing.join(", ")} controller (the unit needs Delegate=yes)`);
    const leaf = join(root, "launcher");
    mkdirSync(leaf, { recursive: true });
    writeFileSync(join(leaf, "cgroup.procs"), String(pid));
    writeFileSync(join(root, "cgroup.subtree_control"), CONTROLLERS.map((c) => `+${c}`).join(" "));
    return new LauncherCgroups(root);
  }

  create(id, { tasks, memory_mb, cpus }) {
    const dir = join(this.root, id);
    mkdirSync(dir);
    writeFileSync(join(dir, "pids.max"), String(tasks));
    writeFileSync(join(dir, "memory.max"), String(memory_mb * 1024 * 1024));
    if (existsSync(join(dir, "memory.swap.max"))) writeFileSync(join(dir, "memory.swap.max"), "0");
    writeFileSync(join(dir, "cpu.max"), `${Math.round(cpus * CPU_PERIOD_US)} ${CPU_PERIOD_US}`);
    return dir;
  }

  procsFile(dir) {
    return join(dir, "cgroup.procs");
  }

  count(dir) {
    try {
      return readFileSync(join(dir, "cgroup.procs"), "utf8").split("\n").filter(Boolean).length;
    } catch {
      return 0;
    }
  }

  /** The processes in the cgroup, at most MAX_LEFT: { pid, uid, comm }. */
  members(dir) {
    let pids;
    try {
      pids = readFileSync(join(dir, "cgroup.procs"), "utf8").split("\n").filter(Boolean);
    } catch {
      return [];
    }
    return pids.slice(0, MAX_LEFT).map((p) => {
      const pid = Number(p);
      let uid = null;
      let comm = null;
      try {
        const m = readFileSync(`/proc/${pid}/status`, "utf8").match(/^Uid:\s+(\d+)/m);
        uid = m ? Number(m[1]) : null;
      } catch {
        // gone
      }
      try {
        comm = readFileSync(`/proc/${pid}/comm`, "utf8").trim();
      } catch {
        // gone
      }
      return { pid, uid, comm };
    });
  }

  /** Kill everything in the cgroup, wait for it to empty, remove it. */
  async kill(dir) {
    if (!existsSync(dir)) return;
    try {
      writeFileSync(join(dir, "cgroup.kill"), "1");
    } catch {
      const pids = readFileSync(join(dir, "cgroup.procs"), "utf8").split("\n").filter(Boolean);
      for (const p of pids) {
        try {
          process.kill(Number(p), "SIGKILL");
        } catch {
          // gone already
        }
      }
    }
    for (let i = 0; i < KILL_WAIT_MS / 20; i++) {
      try {
        rmdirSync(dir);
        return;
      } catch (e) {
        if (e.code === "ENOENT") return;
        if (e.code !== "EBUSY") throw e;
      }
      await sleep(20);
    }
    throw new Error(`${dir} still holds processes`);
  }
}

/** The host side of a start: directories, files and the FIFO. Tests pass their own. */
export const hostFs = {
  makeRunDir(dir, gid) {
    mkdirSync(dir, { recursive: true });
    chownSync(dir, 0, gid);
    chmodSync(dir, 0o750);
  },
  writeEnv(path, text, gid) {
    writeFileSync(path, text);
    chownSync(path, 0, gid);
    chmodSync(path, 0o640);
  },
  makeFifo(mkfifo, path, gid) {
    execFileSync(mkfifo, ["-m", "0620", path]);
    chownSync(path, 0, gid);
  },
  makeTmp(dir, uid, gid) {
    if (!existsSync(dir)) mkdirSync(dir);
    chownSync(dir, uid, gid);
    chmodSync(dir, 0o700);
  },
  openFifo(path) {
    return new Socket({ fd: openSync(path, fsc.O_RDWR | fsc.O_NONBLOCK), readable: true, writable: false });
  },
  remove(dir) {
    rmSync(dir, { recursive: true, force: true });
  },
};

function journal(log, prefix) {
  let windowStart = Date.now();
  let lines = 0;
  let dropped = 0;
  return (text) => {
    const now = Date.now();
    if (now - windowStart > 60_000) {
      if (dropped) log(`${prefix} ${dropped} more lines dropped`);
      windowStart = now;
      lines = 0;
      dropped = 0;
    }
    if (lines >= LOG_LINES_PER_MINUTE) {
      dropped += 1;
      return;
    }
    lines += 1;
    log(`${prefix} ${String(text).replace(ANSI_RE, "").slice(0, 2000)}`);
  };
}

function tokenOk(expected, got) {
  if (typeof got !== "string") return false;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(got, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * The launcher over `cfg` (checkConfig). `cgroups`, `fs`, `spawn`, `log` and
 * the stop's waits are the host's unless a test passes its own.
 */
export function createLauncher({
  cfg,
  token,
  cgroups,
  fs = hostFs,
  spawn = nodeSpawn,
  log = console.error,
  waits = { eofMs: STOP_EOF_MS, interruptMs: STOP_INT_MS },
}) {
  const instances = new Set();
  const exitWithin = (inst, ms) =>
    inst.exit !== undefined ? Promise.resolve() : Promise.race([new Promise((r) => inst.child.once("exit", r)), sleep(ms)]);

  function startInstance(name, server, send) {
    const instance = randomBytes(4).toString("hex");
    const runDir = join(server.run, instance);
    const envFile = join(runDir, "env");
    const outFifo = join(runDir, "out");
    let cg = null;
    let out = null;
    try {
      fs.makeRunDir(server.run, server.gid);
      fs.makeRunDir(runDir, server.gid);
      fs.writeEnv(envFile, envFileText(server.env ?? {}), server.gid);
      fs.makeFifo(cfg.mkfifo, outFifo, server.gid);
      fs.makeTmp(join(server.state, ".tmp"), server.uid, server.gid);
      cg = cgroups.create(`srv-${name}-${instance}`, server.limits);
      out = fs.openFifo(outFifo);
    } catch (e) {
      out?.destroy();
      if (cg) cgroups.kill(cg).catch(() => {});
      fs.remove(runDir);
      throw e;
    }
    const argv = launchArgv(cfg, server, { procs: cgroups.procsFile(cg), envFile, outFifo });
    const child = spawn(argv[0], argv.slice(1), { cwd: server.state, env: axisEnv(server), stdio: ["pipe", "pipe", "pipe"] });
    const inst = { name, instance, server, child, out, cgroup: cg, runDir, send, exit: undefined, stopping: null, conn: null };
    const say = journal(log, `[gas-mcp] ${name}/${instance}:`);
    const serverOut = lineSplitter({
      onLine: (line) => {
        if (!send({ mcp: line })) {
          out.pause();
          inst.conn?.once("drain", () => out.resume());
        }
      },
      onOverflow: () => {
        say(`a line past ${MAX_LINE_BYTES} bytes; stopping it`);
        stop(inst, "too_large");
      },
    });
    out.on("data", (c) => serverOut.push(c));
    out.on("error", () => {});
    const axisOut = lineSplitter({
      onLine: (line) => {
        const egress = egressOf(line);
        if (egress) send({ egress });
        say(line);
      },
    });
    child.stdout.on("data", (c) => axisOut.push(c));
    const axisErr = lineSplitter({ onLine: say });
    child.stderr.on("data", (c) => axisErr.push(c));
    child.stdin.on("error", () => {});
    child.on("exit", (code, signal) => {
      inst.exit = { code, signal };
      stop(inst, "exit");
    });
    child.on("error", (e) => {
      inst.exit = { code: null, signal: null, error: e.message };
      stop(inst, "exit");
    });
    instances.add(inst);
    say(`started as ${server.account} (uid ${server.uid}), network ${server.network}, policy ${server.policy_digest}`);
    return inst;
  }

  function stop(inst, by) {
    if (inst.stopping) return inst.stopping;
    inst.stopping = (async () => {
      const processes = cgroups.count(inst.cgroup);
      // exited: AXIS ended with its server; interrupted: after SIGINT; killed: with the cgroup.
      let axisEnd = "exited";
      if (inst.exit === undefined) {
        try {
          inst.child.stdin.end();
        } catch {
          // gone
        }
        await exitWithin(inst, waits.eofMs);
      }
      if (inst.exit === undefined) {
        try {
          inst.child.kill("SIGINT");
        } catch {
          // gone
        }
        await exitWithin(inst, waits.interruptMs);
        axisEnd = inst.exit === undefined ? "killed" : "interrupted";
      }
      const left = cgroups.members(inst.cgroup);
      let error = null;
      try {
        await cgroups.kill(inst.cgroup);
      } catch (e) {
        error = e.message;
      }
      inst.out.destroy();
      try {
        inst.child.stdin.destroy();
      } catch {
        // gone
      }
      fs.remove(inst.runDir);
      const stopped = {
        by,
        processes,
        axis_end: axisEnd,
        left,
        killed: left.length,
        exit_code: inst.exit?.code ?? null,
        exit_signal: inst.exit?.signal ?? null,
        ...(error ? { error } : {}),
      };
      inst.send({ stopped });
      inst.conn?.end();
      instances.delete(inst);
      const who = (p) => `${p.pid} ${p.uid === inst.server.uid ? inst.server.account : p.uid === 0 ? "root" : `uid ${p.uid}`} ${p.comm ?? "?"}`;
      log(
        `[gas-mcp] ${inst.name}/${inst.instance}: stopped (${by}), AXIS ${axisEnd}; ${processes} processes in its cgroup at the stop, ` +
          `${left.length} left and killed${left.length ? `: ${left.map(who).join(", ")}` : ""}${error ? `; ${error}` : ""}`,
      );
    })();
    return inst.stopping;
  }

  function onConnection(conn) {
    let inst = null;
    const send = (obj) => (conn.destroyed || !conn.writable ? true : conn.write(frame(obj)));
    const refuse = (reason) => {
      send({ refused: { reason } });
      conn.end();
      log(`[gas-mcp] refused a start: ${reason}`);
    };
    const timer = setTimeout(() => {
      if (!inst) conn.destroy();
    }, REQUEST_TIMEOUT_MS);
    const lines = lineSplitter({
      maxBytes: MAX_LINE_BYTES,
      onOverflow: () => (inst ? stop(inst, "too_large") : conn.destroy()),
      onLine: (line) => {
        if (inst) {
          let msg;
          try {
            msg = JSON.parse(line);
          } catch {
            return;
          }
          if (typeof msg?.mcp === "string" && !msg.mcp.includes("\n")) inst.child.stdin.write(`${msg.mcp}\n`);
          else if (msg?.op === "stop") stop(inst, "gateway");
          return;
        }
        clearTimeout(timer);
        if (Buffer.byteLength(line) > MAX_REQUEST_BYTES) return refuse("bad_request");
        let req;
        try {
          req = JSON.parse(line);
        } catch {
          return refuse("bad_request");
        }
        if (req?.op !== "start" || typeof req.name !== "string") return refuse("bad_request");
        if (!tokenOk(token, req.token)) return refuse("bad_token");
        if (!Object.hasOwn(cfg.servers, req.name)) return refuse("unknown_server");
        const server = cfg.servers[req.name];
        if (req.entry_digest !== server.entry_digest) return refuse("entry_mismatch");
        try {
          inst = startInstance(req.name, server, send);
        } catch (e) {
          return refuse(`start_failed: ${e.message}`);
        }
        inst.conn = conn;
        send({
          started: {
            instance: inst.instance,
            account: server.account,
            uid: server.uid,
            policy_digest: server.policy_digest,
            entry_digest: server.entry_digest,
            state: server.state,
            network: server.network,
            hosts: server.hosts ?? [],
            limits: server.limits,
            env: Object.keys(server.env ?? {}),
          },
        });
      },
    });
    conn.on("data", (c) => lines.push(c));
    conn.on("error", () => {});
    conn.on("close", () => {
      clearTimeout(timer);
      if (inst) stop(inst, "disconnect");
    });
  }

  const server = createServer(onConnection);
  return {
    server,
    instances,
    listen() {
      if (existsSync(cfg.socket)) unlinkSync(cfg.socket);
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(cfg.socket, () => {
          chownSync(cfg.socket, 0, cfg.socket_gid);
          chmodSync(cfg.socket, 0o660);
          resolve();
        });
      });
    },
    async close(by = "launcher_stop") {
      server.close();
      await Promise.all([...instances].map((i) => stop(i, by)));
    },
  };
}

function invokedAsMain() {
  return process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
}

if (invokedAsMain()) {
  const path = process.env.MCP_LAUNCHER_CONFIG || "/etc/gas-mcp/launcher.json";
  let launcher;
  try {
    if (Object.hasOwn(process.env, "GAS_EXPERIMENTAL_AXIS_MODE")) {
      throw new Error("GAS_EXPERIMENTAL_AXIS_MODE is not supported by the installed MCP launcher");
    }
    if (process.getuid?.() !== 0) throw new Error("the launcher runs as root (install_mcp_launcher.sh)");
    const cfg = checkConfig(JSON.parse(readFileSync(path, "utf8")));
    const token = readFileSync(cfg.token_file, "utf8").trim();
    if (token.length < 32) throw new Error(`${cfg.token_file} holds no token`);
    launcher = createLauncher({ cfg, token, cgroups: LauncherCgroups.forProcess() });
    await launcher.listen();
    console.error(`[gas-mcp] launcher on ${cfg.socket}: ${Object.keys(cfg.servers).join(", ") || "no servers"}`);
  } catch (e) {
    console.error(`[gas-mcp] refusing to start: ${e.message}`);
    process.exit(2);
  }
  const shutdown = () => launcher.close().finally(() => process.exit(0));
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}
