// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Session sandbox execution (opt-in: SANDBOX_SOCKET). The broker has already
// admitted the call, issued a receipt and picked the lease's policy when
// exec() runs; this module only decides *where* the command runs, never
// *whether* or *under what policy*.
//
// One sandbox per agent session, booted on its first admitted `run` with an
// empty workspace whose host source is the state root. Inside it, each lease
// has its own directory, `<lease_id>/`, the same name as on the host:
//   * a lease's first call imports its host directory; every call of the
//     lease runs there (so it is AXIS's {workspace}) under the lease's
//     policy, sent as text. Every call carries a policy: one that cannot be
//     read is replaced by the ReadOnly policy, and with neither the call is
//     refused. The sandbox's baked policy grants writes, so it is never used;
//   * inbox/ (envelopes land there on the host) is pushed again before a
//     call whenever it changed;
//   * the lease directory is synced back to the host when the lease is
//     released (revoke, stale epoch, unknown lease, session end), after a
//     named export (`syncLease`, without release), or after every call with
//     SANDBOX_SYNC=each. inbox/ is never synced back: a lease cannot forge
//     its own deliveries.
// Other sessions' leases never enter the sandbox, and only directories of
// leases this session ran are written back.
//
// A sandbox that cannot be created or refuses (not_enforcing), and any other
// failure, fails the call closed with an AXIS-stamped refusal, which
// classifies as sandbox_error. Calls run one at a time: the leases share the
// sandbox's tool uid.
//
// SANDBOX_PROFILE=high_assurance (see sandboxProfile) also refuses a sandbox
// whose backend is weaker than a microVM or that does not report AXIS
// enforcing, and never falls back to host AXIS.

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import { ulimitPrefix } from "./axis.js";
import { isProduction } from "../../shared/gas_profile.js";
import { safeLeaseId } from "../../shared/state_namespace.js";
import { ENVELOPE, verifyEnvelopePolicyDigest } from "../../shared/envelope_policy.js";
import {
  createSessionSandbox,
  SandboxError,
} from "../../isolation_sandbox/client/isolation_sandbox.js";

export const SANDBOX_REFUSED_CODE = 125;
/** Pack-walk refusals the gateway stamps as block_reason, not a tar error. */
export const PACK_BLOCK_REASONS = new Set(["export_escape", "export_symlink", "export_too_many"]);
/** Refusals after which the lease can never run again: release it. */
export const RELEASE_ON = new Set(["lease_revoked", "stale_epoch", "unknown_lease"]);

export function packBlockReason(error) {
  const text = `${error?.kind || ""} ${error?.message || ""}`;
  for (const reason of PACK_BLOCK_REASONS) {
    if (text.includes(reason)) return reason;
  }
  return null;
}

const HOST_AUTHORITATIVE = ["inbox"];
const DEAD_KINDS = new Set(["unavailable", "not_found"]);

/** Names, sizes and mtimes under dir; "" when it does not exist. */
export function treeFingerprint(dir) {
  const out = [];
  const walk = (rel) => {
    let entries;
    try {
      entries = readdirSync(join(dir, rel), { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        out.push(`${child}/`);
        walk(child);
      } else {
        const st = statSync(join(dir, child), { throwIfNoEntry: false });
        out.push(`${child}:${st?.size ?? "?"}:${st?.mtimeMs ?? "?"}`);
      }
    }
  };
  walk("");
  return out.join("\n");
}

/**
 * Deployment profile from SANDBOX_PROFILE. Unset or "standard": sandboxes of
 * any backend, host AXIS without SANDBOX_SOCKET. "high_assurance", or any
 * value not understood: microVM sandboxes only, nothing else runs.
 */
export function sandboxProfile(env) {
  const value = env.SANDBOX_PROFILE || "standard";
  if (value === "standard") return { name: value, requireAssurance: null, hostFallback: true };
  return { name: "high_assurance", requireAssurance: "high", hostFallback: false, requested: value };
}

/** A lease's limits as the sandbox protocol's CallLimits; null without. */
export function callLimits(limits) {
  if (!limits) return null;
  return { tasks: limits.tasks, memory_mb: limits.memory_mb, cpu_millis: Math.round(limits.cpus * 1000) };
}

/** Whether calls here run on host AXIS: no SANDBOX_SOCKET, standard profile. */
export function hostAxisRuns(env) {
  return !env.SANDBOX_SOCKET && sandboxProfile(env).hostFallback;
}

export function refusedResult(kind, message) {
  const line = `AXIS: session sandbox refused (${kind}): ${message}`;
  return {
    code: SANDBOX_REFUSED_CODE,
    stdout: "",
    stderr: line,
    stdoutRaw: "",
    stderrRaw: line,
    // The helper did not answer in time; the command may still have run.
    timedOut: kind === "timeout",
    durationMs: 0,
  };
}

function errorKind(e) {
  return e instanceof SandboxError ? e.kind : "internal";
}

/** The pinned ReadOnly envelope policy, or null when it does not verify. */
function readOnlyPolicyPath(env) {
  const v = verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env);
  return v.ok ? v.policyPath : null;
}

/** SANDBOX_SOCKET / SANDBOX_PROFILE / SANDBOX_SYNC wiring shared by the stdio
 *  connector and the unified gateway. The helper's workspace_roots must
 *  include the state root. */
export function sessionSandboxFromEnv(env, { sessionId, stateRoot, log, onRelease }) {
  const profile = sandboxProfile(env);
  if (profile.requested && profile.requested !== "high_assurance") {
    log(`unknown SANDBOX_PROFILE=${profile.requested}; using high_assurance`);
  }
  if (!profile.hostFallback && !env.SANDBOX_SOCKET) {
    log("SANDBOX_PROFILE=high_assurance without SANDBOX_SOCKET: every run is refused");
  }
  const executor = env.SANDBOX_SOCKET
    ? new SessionSandboxExecutor({
        socketPath: env.SANDBOX_SOCKET,
        sessionId,
        stateRoot,
        syncEach: env.SANDBOX_SYNC === "each",
        floorPolicyPath: readOnlyPolicyPath(env),
        requireAssurance: profile.requireAssurance,
        requireReceipts: isProduction(env),
        log,
        onRelease,
      })
    : null;
  return { profile, executor };
}

/** Where an admitted command runs: the session sandbox, a refusal (no
 *  verified policy for the lease, limits that cannot be read, or
 *  high_assurance without a helper), or `host()` (host AXIS). `limits` is
 *  leaseLimitsFor's answer for the call (lease_cgroups.js): its values go to
 *  the session sandbox with the call, and `host` applies them. `receipt` is
 *  the broker's for this call; a helper configured with a broker redeems it
 *  before it execs. */
export function routeExec({ profile, executor }, { command, cwd, lease, policyPath, limits = null, receipt = null, host }) {
  if (!policyPath) {
    return Promise.resolve(
      refusedResult("policy_unavailable", "no AXIS policy for this lease matches its pin"),
    );
  }
  if (limits?.refused) return Promise.resolve(limits.refused);
  if (executor) return executor.exec({ command, workspace: cwd, lease, policyPath, limits: limits?.values ?? null, receipt });
  if (!profile.hostFallback) {
    return Promise.resolve(
      refusedResult("no_sandbox", "SANDBOX_PROFILE=high_assurance needs SANDBOX_SOCKET"),
    );
  }
  return host();
}

export class SessionSandboxExecutor {
  /**
   * @param {{ socketPath: string, sessionId: string, stateRoot: string,
   *   syncEach?: boolean, create?: typeof createSessionSandbox,
   *   readPolicy?: (path: string) => string, log?: (...a: unknown[]) => void,
   *   requireAssurance?: string | null, requireReceipts?: boolean,
   *   onRelease?: (r: { leaseId: string, sandboxId: string, backend: string, assurance: string,
   *     reason: string, synced: any }) => void }} opts
   *   requireReceipts refuses a helper that does not redeem receipts with the broker.
   */
  constructor({
    socketPath,
    sessionId,
    stateRoot,
    syncEach = false,
    floorPolicyPath = null,
    create = createSessionSandbox,
    readPolicy = (path) => readFileSync(path, "utf8"),
    log = () => {},
    requireAssurance = null,
    requireReceipts = false,
    onRelease = () => {},
  }) {
    this.socketPath = socketPath;
    this.sessionId = sessionId;
    this.stateRoot = resolve(stateRoot);
    this.syncEach = syncEach;
    this.floorPolicyPath = floorPolicyPath;
    this.create = create;
    this.readPolicy = readPolicy;
    this.log = log;
    this.requireAssurance = requireAssurance;
    this.requireReceipts = requireReceipts;
    this.onRelease = onRelease;
    /** @type {Promise<any> | null} */
    this.ready = null;
    /** @type {Map<string, { dir: string, inboxSeen: string }>} leases imported into the sandbox */
    this.leases = new Map();
    this.turn = Promise.resolve();
    this.closing = false;
  }

  /**
   * Runs one admitted command for `lease` in the session sandbox, in the
   * lease's directory (`workspace`, its host path below the state root), under
   * the policy file `policyPath` (unreadable or null: the ReadOnly floor) and
   * the lease's `limits` ({ tasks, memory_mb, cpus }; null: none), which the
   * sandbox's runner applies or refuses the call. Same result shape as
   * runInSandbox. `receipt` is the broker's for this call; a helper
   * configured with a broker redeems it before it execs.
   */
  exec({ command, workspace, lease, policyPath = null, limits = null, receipt = null, timeoutMs = 120_000, env = process.env }) {
    const dir = this.#leaseDir(lease, workspace);
    if (!dir) {
      return Promise.resolve(
        refusedResult("no_lease_workspace", "the session sandbox needs the lease's directory"),
      );
    }
    if (this.closing) return Promise.resolve(refusedResult("closing", "the session is ending"));
    const policy = this.#policyText(policyPath);
    if (policy === null) {
      return Promise.resolve(
        refusedResult("policy_unavailable", `no readable AXIS policy (${policyPath ?? "none"}, ReadOnly floor)`),
      );
    }
    const startedAt = Date.now();
    return this.#serial(() =>
      this.#run({ leaseId: lease.lease_id, dir, command, policy, limits: callLimits(limits), receipt, timeoutMs, env, startedAt }),
    );
  }

  /** The lease's policy text, else the ReadOnly floor's, else null. */
  #policyText(policyPath) {
    for (const path of [policyPath, this.floorPolicyPath]) {
      if (!path) continue;
      try {
        const text = this.readPolicy(path);
        if (text) return text;
      } catch (e) {
        this.log(`cannot read AXIS policy ${path}: ${e.message}`);
      }
    }
    return null;
  }

  async #run({ leaseId, dir, command, policy, limits, receipt, timeoutMs, env, startedAt }) {
    let sandbox;
    try {
      sandbox = await this.#sandbox();
    } catch (e) {
      // Nothing booted; the next call tries again.
      this.ready = null;
      this.log(`session sandbox not created: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    let result;
    try {
      await this.#bringIn(sandbox, leaseId, dir);
      result = await sandbox.exec({
        command: ulimitPrefix(env) + command,
        cwd: dir,
        policy,
        limits,
        timeoutMs,
        ...(receipt?.command_id ? { receipt: receipt.command_id } : {}),
      });
    } catch (e) {
      if (DEAD_KINDS.has(e.kind)) await this.#lost(sandbox);
      this.log(`session sandbox refused ${leaseId}: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    if (this.syncEach) {
      await sandbox
        .syncBack({ path: dir, keep: HOST_AUTHORITATIVE })
        .catch((e) => this.log(`sync-back of ${leaseId} failed: ${e.message}`));
    }
    const info = this.#info(sandbox);
    return {
      ...result,
      durationMs: Date.now() - startedAt,
      sandboxId: info.sandbox_id ?? sandbox.handle?.sandbox_id ?? null,
      sandboxBackend: info.backend ?? null,
      sandboxAssurance: info.assurance ?? null,
    };
  }

  /** Imports the lease's directory on its first call, and its inbox/ again
   *  whenever it changed on the host. */
  async #bringIn(sandbox, leaseId, dir) {
    const inbox = treeFingerprint(join(this.stateRoot, dir, "inbox"));
    const seen = this.leases.get(leaseId);
    if (!seen) {
      await sandbox.importPath(dir);
      this.leases.set(leaseId, { dir, inboxSeen: inbox });
    } else if (inbox !== seen.inboxSeen) {
      await sandbox.importPath(`${dir}/inbox`);
      seen.inboxSeen = inbox;
    }
  }

  /** Boots the session sandbox ahead of its first call. Returns its
   *  bindInfo, or null if it could not start (the first call then retries
   *  and fails closed as usual). */
  async warm() {
    if (this.closing) return null;
    try {
      return (await this.#sandbox()).bindInfo();
    } catch (e) {
      this.ready = null;
      this.log(`session sandbox prewarm failed: ${e.message}`);
      return null;
    }
  }

  /** The sandbox handle, for audit (null until it booted). */
  async bindInfo() {
    if (!this.ready) return null;
    try {
      return (await this.ready).bindInfo();
    } catch {
      return null;
    }
  }

  /** Syncs the lease's directory back to the host without releasing it. */
  syncLease(leaseId) {
    return this.#serial(() => this.#syncLease(leaseId));
  }

  async #syncLease(leaseId) {
    const lease = this.leases.get(leaseId);
    if (!lease || !this.ready) return { ok: false, reason: "not_imported" };
    let sandbox;
    try {
      sandbox = await this.ready;
    } catch {
      return { ok: false, reason: "sandbox_unavailable" };
    }
    try {
      const synced = await sandbox.syncBack({ path: lease.dir, keep: HOST_AUTHORITATIVE });
      return {
        ok: true,
        synced,
        skipped: Array.isArray(synced?.skipped) ? synced.skipped : [],
      };
    } catch (e) {
      const reason = packBlockReason(e) || e.message || "sync_failed";
      this.log(`sync-back of ${leaseId} failed: ${e.message}`);
      return { ok: false, reason };
    }
  }

  /** Syncs the lease's directory back to the host and stops using it. The
   *  sandbox stays up for the session's other leases. */
  release(leaseId, { reason = "release" } = {}) {
    return this.#serial(() => this.#release(leaseId, reason));
  }

  async #release(leaseId, reason) {
    const lease = this.leases.get(leaseId);
    if (!lease || !this.ready) return null;
    this.leases.delete(leaseId);
    let sandbox;
    try {
      sandbox = await this.ready;
    } catch {
      return null;
    }
    let synced = null;
    try {
      synced = await sandbox.syncBack({ path: lease.dir, keep: HOST_AUTHORITATIVE });
    } catch (e) {
      this.log(`sync-back of ${leaseId} failed: ${e.message}`);
    }
    this.log(`released ${leaseId} from sandbox ${sandbox.handle?.sandbox_id} (${reason})`);
    this.#emitRelease(sandbox, leaseId, reason, synced);
    return synced;
  }

  /** Session end: syncs every lease back, then destroys the sandbox. */
  close({ reason = "session_end" } = {}) {
    this.closing = true;
    return this.#serial(async () => {
      for (const leaseId of [...this.leases.keys()]) await this.#release(leaseId, reason);
      const ready = this.ready;
      this.ready = null;
      if (!ready) return;
      try {
        await (await ready).close();
      } catch (e) {
        this.log(`destroy session sandbox: ${e.message}`);
      }
    });
  }

  /** Approver stop: destroys the sandbox now, without waiting for the running
   *  command and without sync-back, so nothing the stopped work wrote lands on
   *  the host. The next call boots a fresh sandbox. */
  async stop({ reason = "approver_stop" } = {}) {
    const ready = this.ready;
    if (!ready) return false;
    this.ready = null;
    let sandbox;
    try {
      sandbox = await ready;
    } catch {
      return false;
    }
    for (const leaseId of [...this.leases.keys()]) {
      this.leases.delete(leaseId);
      this.#emitRelease(sandbox, leaseId, reason, null);
    }
    await sandbox.close().catch((e) => this.log(`stop session sandbox: ${e.message}`));
    return true;
  }

  /** The helper tore the sandbox down (crash, idle reap) or cannot reach it.
   *  Its leases are released without sync-back; the next call boots anew. */
  async #lost(sandbox) {
    if (!this.ready) return;
    this.ready = null;
    for (const leaseId of [...this.leases.keys()]) {
      this.leases.delete(leaseId);
      this.#emitRelease(sandbox, leaseId, "sandbox_lost", null);
    }
    await sandbox.close().catch(() => {});
  }

  #emitRelease(sandbox, leaseId, reason, synced) {
    try {
      const info = this.#info(sandbox);
      this.onRelease({
        leaseId,
        sandboxId: info.sandbox_id ?? sandbox.handle?.sandbox_id ?? null,
        backend: info.backend ?? null,
        assurance: info.assurance ?? null,
        reason,
        synced,
      });
    } catch (e) {
      this.log(`release hook for ${leaseId}: ${e.message}`);
    }
  }

  #info(sandbox) {
    try {
      return sandbox.bindInfo();
    } catch (e) {
      this.log(`bindInfo: ${e.message}`);
      return {};
    }
  }

  /** The lease's directory name below the state root, or null unless
   *  `workspace` is exactly `<stateRoot>/<lease_id>`. */
  #leaseDir(lease, workspace) {
    const id = safeLeaseId(lease?.lease_id);
    if (!id || !workspace) return null;
    return relative(this.stateRoot, resolve(workspace)) === id ? id : null;
  }

  #serial(fn) {
    const run = this.turn.then(fn);
    this.turn = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  #sandbox() {
    if (!this.ready) {
      this.ready = this.create({
        socketPath: this.socketPath,
        sessionId: this.sessionId,
        workspaceSource: this.stateRoot,
        emptyWorkspace: true,
      }).then((sandbox) => this.#checkAssurance(sandbox));
      this.ready.then(
        (sandbox) => {
          const info = sandbox.bindInfo();
          this.log(
            `session sandbox ${info.sandbox_id}: backend=${info.backend} ` +
              `boot_ms=${info.boot_ms} enforcing=${info.enforcing}`,
          );
        },
        () => {},
      );
    }
    return this.ready;
  }

  async #checkAssurance(sandbox) {
    if (!this.requireAssurance && !this.requireReceipts) return sandbox;
    const info = sandbox.bindInfo();
    let refusal = null;
    if (this.requireAssurance && info.assurance !== this.requireAssurance) {
      refusal = `backend ${info.backend} (assurance ${info.assurance ?? "unknown"}) is not ${this.requireAssurance}`;
    } else if (this.requireAssurance && info.enforcing !== true) {
      refusal = `backend ${info.backend} does not report AXIS enforcing`;
    } else if (this.requireReceipts && info.receipts !== true) {
      refusal = "the helper does not redeem receipts with the broker";
    }
    if (!refusal) return sandbox;
    await sandbox.close().catch(() => {});
    throw new SandboxError("assurance", refusal);
  }
}
