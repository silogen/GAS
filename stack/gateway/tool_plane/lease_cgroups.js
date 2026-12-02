// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One cgroup per lease, under a cgroup v2 delegated to the gateway process:
// its own when that is delegated to it alone (a Delegate=yes unit), else a
// fresh Delegate=yes scope the user's systemd manager makes for it (what
// systemd-run --user --scope does). The gateway moves itself into a gateway/
// leaf, so the delegated cgroup may hand cpu, memory and pids to children, and
// each lease gets lease-<id>/ with its envelope's limits
// (shared/lease_limits.js). A host AXIS call joins its lease's cgroup before
// AXIS starts (inCgroup in axis.js), so the sandbox and everything it forks
// share the lease's limits and die with the lease.

import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { accessSync, constants, existsSync, mkdirSync, readFileSync, rmdirSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

import { lowerLimits } from "../../shared/authority_epoch.js";
import { rowLimits } from "../../shared/catalog.js";
import { policyDir } from "../../shared/envelope_policy.js";
import { leaseLimitsRequired, loadLeaseLimits } from "../../shared/lease_limits.js";
import { safeLeaseId } from "../../shared/state_namespace.js";
import { hostAxisRuns, markedInSandbox, refusedResult, SANDBOX_LOST, SANDBOX_LOST_TEXT } from "./session_sandbox.js";

const CGROUP_ROOT = "/sys/fs/cgroup";
const CONTROLLERS = ["cpu", "memory", "pids"];
const CPU_PERIOD_US = 100_000;

/** The cgroup v2 directory in a /proc/<pid>/cgroup text ("0::" line). */
export function ownCgroupPath(procSelfCgroup, root = CGROUP_ROOT) {
  const line = String(procSelfCgroup || "").split("\n").find((l) => l.startsWith("0::"));
  const rel = line?.slice(3).trim();
  if (!rel?.startsWith("/") || rel.split("/").includes("..")) return null;
  return join(root, rel);
}

/** Make `dir` the lease cgroups' root if it is delegated to `pid` alone:
 *  move `pid` into its gateway/ leaf and hand cpu, memory and pids down. */
function takeOver(dir, pid) {
  try {
    const available = readFileSync(join(dir, "cgroup.controllers"), "utf8").split(/\s+/);
    const missing = CONTROLLERS.filter((c) => !available.includes(c));
    if (missing.length > 0) return { cgroups: null, reason: `${dir} has no ${missing.join(", ")} controller` };
    const procs = readFileSync(join(dir, "cgroup.procs"), "utf8").split(/\s+/).filter(Boolean);
    if (procs.some((p) => p !== String(pid))) {
      return { cgroups: null, reason: `${dir} is not this process's alone (${procs.length} processes)` };
    }
    for (const f of ["cgroup.procs", "cgroup.subtree_control"]) accessSync(join(dir, f), constants.W_OK);
    const leaf = join(dir, "gateway");
    mkdirSync(leaf, { recursive: true });
    writeFileSync(join(leaf, "cgroup.procs"), String(pid));
    writeFileSync(join(dir, "cgroup.subtree_control"), CONTROLLERS.map((c) => `+${c}`).join(" "));
    return { cgroups: new LeaseCgroups(dir), reason: "ok" };
  } catch (e) {
    return { cgroups: null, reason: `${dir} is not delegated to this process (${e.code || e.message})` };
  }
}

/** Ask the user's systemd manager for a new Delegate=yes scope holding `pid`
 *  (StartTransientUnit, as systemd-run --user --scope does). Its unit name. */
function userScope(pid) {
  const unit = `gas-leases-${pid}-${randomBytes(3).toString("hex")}.scope`;
  const env = { ...process.env };
  // MCP clients start stdio servers with a pared-down environment; the user's bus is still here.
  if (!env.DBUS_SESSION_BUS_ADDRESS && !env.XDG_RUNTIME_DIR && process.getuid) {
    env.XDG_RUNTIME_DIR = `/run/user/${process.getuid()}`;
  }
  execFileSync(
    "busctl",
    [
      "--user", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
      "org.freedesktop.systemd1.Manager", "StartTransientUnit", "ssa(sv)a(sa(sv))",
      unit, "fail", "3",
      "Description", "s", `GAS lease cgroups of pid ${pid}`,
      "PIDs", "au", "1", String(pid),
      "Delegate", "b", "true",
      "0",
    ],
    { env, stdio: ["ignore", "ignore", "pipe"], timeout: 5000 },
  );
  return unit;
}

function sleepMs(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

export class LeaseCgroups {
  #root;
  #leases = new Set();
  /** @type {Map<string, Promise<boolean>>} */
  #released = new Map();

  constructor(root) {
    this.#root = root;
  }

  /**
   * Lease cgroups for this process: under its own cgroup when that is
   * delegated to it alone, else under a new user scope. { cgroups, reason };
   * cgroups is null when neither works. Moves the process.
   */
  static forProcess({
    pid = process.pid,
    root = CGROUP_ROOT,
    readSelf = () => readFileSync("/proc/self/cgroup", "utf8"),
    scope = userScope,
  } = {}) {
    let own;
    try {
      own = ownCgroupPath(readSelf(), root);
    } catch (e) {
      return { cgroups: null, reason: `no cgroup v2 (${e.code || e.message})` };
    }
    if (!own) return { cgroups: null, reason: "no cgroup v2 entry in /proc/self/cgroup" };
    const mine = takeOver(own, pid);
    if (mine.cgroups) return mine;
    let unit;
    try {
      unit = scope(pid);
    } catch (e) {
      const why = String(e.stderr || e.code || e.message).trim().split("\n")[0];
      return { cgroups: null, reason: `${mine.reason}; and no Delegate=yes scope from the user's systemd (${why})` };
    }
    for (let attempt = 0; attempt < 100; attempt++) {
      const now = ownCgroupPath(readSelf(), root);
      if (now && basename(now) === unit) return takeOver(now, pid);
      sleepMs(20);
    }
    return { cgroups: null, reason: `${mine.reason}; and ${unit} never took this process` };
  }

  get root() {
    return this.#root;
  }

  /** cgroup.procs of `leaseId`'s cgroup, made if new, with `limits` written. */
  procsFor(leaseId, { tasks, memory_mb, cpus }) {
    const id = safeLeaseId(leaseId);
    if (!id) throw new Error("a lease cgroup needs a lease id");
    const dir = join(this.#root, `lease-${id}`);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "pids.max"), String(tasks));
    writeFileSync(join(dir, "memory.max"), String(memory_mb * 1024 * 1024));
    // Without swap accounting there is no file, and no swap to limit.
    if (existsSync(join(dir, "memory.swap.max"))) writeFileSync(join(dir, "memory.swap.max"), "0");
    writeFileSync(join(dir, "cpu.max"), `${Math.round(cpus * CPU_PERIOD_US)} ${CPU_PERIOD_US}`);
    this.#leases.add(id);
    this.#released.delete(id);
    return join(dir, "cgroup.procs");
  }

  /** Whether nothing runs in `leaseId`'s cgroup or below it (cgroup.events):
   *  true without one, false when that cannot be read. */
  idle(leaseId) {
    const id = safeLeaseId(leaseId);
    if (!id) return false;
    const dir = join(this.#root, `lease-${id}`);
    try {
      return /^populated 0$/m.test(readFileSync(join(dir, "cgroup.events"), "utf8"));
    } catch (e) {
      return e.code === "ENOENT" && !existsSync(dir);
    }
  }

  /** Kill whatever still runs in `leaseId`'s cgroup, then remove it. Whether
   *  it emptied: false when its processes outlive about a second, or it cannot
   *  be removed. Every call for one lease gets the first one's answer. */
  release(leaseId) {
    const id = safeLeaseId(leaseId);
    if (!id) return Promise.resolve(false);
    if (!this.#released.has(id)) {
      if (!this.#leases.has(id)) return Promise.resolve(this.idle(id));
      this.#leases.delete(id);
      this.#released.set(id, this.#remove(join(this.#root, `lease-${id}`)));
    }
    return this.#released.get(id);
  }

  /** Whether `leaseId`'s commands have ended, without ending them: once a
   *  release started, its answer or, when that was no, whether the cgroup is
   *  idle now. Processes that outlived the release's wait end later, and a
   *  no that stayed would refuse every later turn of the work. */
  async quiet(leaseId) {
    const id = safeLeaseId(leaseId);
    if (!id) return false;
    const released = this.#released.get(id);
    if (!released) return this.idle(id);
    return (await released) || this.idle(id);
  }

  async #remove(dir) {
    try {
      if (existsSync(join(dir, "cgroup.kill"))) writeFileSync(join(dir, "cgroup.kill"), "1");
    } catch {
      // gone already, or a kernel without cgroup.kill: rmdir below says which
    }
    for (let attempt = 0; attempt < 50; attempt++) {
      try {
        rmdirSync(dir);
        return true;
      } catch (e) {
        if (e.code === "ENOENT") return true;
        // EBUSY: its processes are still dying. Anything else will not change.
        if (e.code !== "EBUSY") return false;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
    return false;
  }

  async close() {
    await Promise.all([...this.#leases].map((id) => this.release(id)));
  }
}

/** For a process entry: the lease cgroups its host AXIS calls need, if any.
 *  { cgroups, required, reason }: required without cgroups means do not start. */
export function leaseCgroupsForProcess(env = process.env, { forProcess = () => LeaseCgroups.forProcess() } = {}) {
  if (!hostAxisRuns(env)) return { cgroups: null, required: false, reason: "no host AXIS calls here" };
  const loaded = loadLeaseLimits(policyDir(env), env);
  if (!leaseLimitsRequired(loaded, env)) return { cgroups: null, required: false, reason: "no lease limits here" };
  if (!loaded.ok) {
    return { cgroups: null, required: true, reason: `lease limits ${loaded.reason}${loaded.error ? `: ${loaded.error}` : ""}` };
  }
  return { ...forProcess(), required: true };
}

/** For session_start: the digest of the limits file this platform's leases
 *  run under, or null where they run without limits. */
export function leaseLimitsDigest(env = process.env) {
  const loaded = loadLeaseLimits(policyDir(env), env);
  return leaseLimitsRequired(loaded, env) ? loaded.digest : null;
}

/**
 * The limits a call at `envelope` runs under here: { values } ({ tasks,
 * memory_mb, cpus }, or null where the platform sets none), or { refused }
 * (limits_unavailable) where it sets limits that cannot be read.
 *
 * `rows` are the catalog rows of the call's lease and the leases above it
 * (authority_epoch.js leaseRows). A row's `limits` only lower the
 * platform's: each is taken where it is lower, and a row that asks more
 * than the platform gives its own envelope is refused, as is a row with
 * limits on a platform that sets none. GAS_LEASE_LIMITS=off (dev) turns
 * every limit off, a row's too.
 */
export function leaseLimitsFor(env, envelope, { rows = [] } = {}) {
  const loaded = loadLeaseLimits(policyDir(env), env);
  const asking = rows.map((row) => ({ row, asked: rowLimits(row) })).filter((r) => r.asked);
  if (!leaseLimitsRequired(loaded, env)) {
    if (asking.length === 0 || String(env.GAS_LEASE_LIMITS || "").trim() === "off") return { values: null, refused: null };
    return { values: null, refused: refusedResult("limits_unavailable", `catalog ${asking[0].row.label} sets limits and this platform sets none`) };
  }
  let values = loaded.ok ? loaded.limits.get(envelope) : null;
  if (!values) return { values: null, refused: refusedResult("limits_unavailable", `lease limits ${loaded.reason}`) };
  for (const { row, asked } of asking) {
    const own = loaded.limits.get(row.envelope) ?? loaded.limits.get("ReadOnly");
    const over = Object.keys(asked).find((key) => asked[key] > own[key]);
    if (over) {
      return {
        values: null,
        refused: refusedResult("limits_unavailable", `catalog ${row.label} limits ${over} ${asked[over]} is above this platform's ${own[over]} for ${row.envelope}`),
      };
    }
    values = lowerLimits(values, asked);
  }
  return { values, refused: null };
}

/**
 * Run a lease's host AXIS call with its limits `values`: `run(cgroupProcs)`
 * inside the lease's cgroup, or `run(null)` without limits. Refused
 * (limits_unavailable), never run, where the cgroup cannot be had.
 */
export function runInLeaseCgroup({ leaseCgroups, leaseId, values, run }) {
  if (!values) return run(null);
  if (!leaseCgroups) {
    return Promise.resolve(refusedResult("limits_unavailable", "lease limits need the gateway in a delegated cgroup v2"));
  }
  let procs;
  try {
    procs = leaseCgroups.procsFor(leaseId, values);
  } catch (e) {
    return Promise.resolve(refusedResult("limits_unavailable", `lease cgroup: ${e.code || e.message}`));
  }
  return run(procs);
}

/**
 * A lease's host AXIS call (runInLeaseCgroup) as one of `calls`
 * (HostLeaseCalls, axis.js), so the `.axis-tmp` a call cut short leaves goes
 * once no call of the lease runs and its cgroup, where it has one, is empty.
 * Refused (lease_ended), never run, when the lease ended while it waited,
 * and (sandbox_lost) when a session sandbox under `stateRoot` holds the
 * lease's latest files, which its host directory lacks.
 */
export function runHostLeaseCall({ calls, leaseCgroups, leaseId, values, tmpdir, run, stateRoot = null }) {
  if (stateRoot && markedInSandbox(stateRoot, leaseId)) {
    return Promise.resolve(refusedResult(SANDBOX_LOST, SANDBOX_LOST_TEXT));
  }
  const idle = values && leaseCgroups ? () => leaseCgroups.idle(leaseId) : () => true;
  return calls.run({
    leaseId,
    tmpdir,
    idle,
    call: () => runInLeaseCgroup({ leaseCgroups, leaseId, values, run }),
    ended: () => refusedResult("lease_ended", "the lease ended before the call could start; nothing ran"),
  });
}

/**
 * The workspace seeder's `executor` where calls run on host AXIS, whose lease
 * directories are the host's: a lease is current once no call of it runs
 * (`calls()`'s HostLeaseCalls, after a cut call's leftover is cleared) and
 * its commands ended (`cgroups()`'s LeaseCgroups). Its commands are never
 * ended here: a retired lease's were when it was retired. A lease whose
 * calls or commands outlived that is source_busy, not copied. Without a
 * cgroup, a command a call that returned left running is not seen. A current
 * lease is held: its next call waits until the caller has copied its files
 * and calls `release`.
 */
export function hostLeaseSettler(cgroups, calls = () => null) {
  return {
    async settle(leaseId) {
      const hostCalls = calls();
      await hostCalls?.cleared(leaseId);
      const release = hostCalls?.hold(leaseId);
      const busy = () => {
        release?.();
        return { current: false, inSandbox: false, error: "source_busy" };
      };
      if (hostCalls?.running(leaseId)) return busy();
      const leaseCgroups = cgroups();
      if (leaseCgroups && !(await leaseCgroups.quiet(leaseId))) return busy();
      return { current: true, inSandbox: false, ...(release ? { release } : {}) };
    },
  };
}
