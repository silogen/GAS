// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-lease microVM execution (opt-in: SANDBOX_SOCKET). The broker has already
// admitted the call and issued a receipt when exec() runs; this module only
// decides *where* the command runs, never *whether*.
//
// One sandbox per lease_id, booted on the lease's first admitted `run` from a
// copy of the host lease workspace (M1). The host tree stays authoritative
// for what the broker reads and writes there:
//   * inbox/ (envelopes land there on the host) is pushed into the sandbox
//     before a call whenever it changed;
//   * the sandbox workspace is synced back to the host when the lease sandbox
//     is released (revoke, stale epoch, session end, the sandbox lost), or
//     after every call with SANDBOX_SYNC=each. inbox/ is never synced back: a lease cannot forge
//     its own deliveries.
// A sandbox that cannot be created or refuses (not_enforcing), and any other
// failure, fails the call closed with an AXIS-stamped refusal, which
// classifies as sandbox_error. Calls of one lease run one at a time.
//
// SANDBOX_PROFILE=high_assurance (see sandboxProfile) also refuses a sandbox
// whose backend is weaker than a microVM or that does not report AXIS
// enforcing, and never falls back to host AXIS.

import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";

import { ulimitPrefix } from "./axis.js";
import {
  createSessionSandbox,
  SandboxError,
} from "../../isolation_sandbox/client/isolation_sandbox.js";

export const SANDBOX_REFUSED_CODE = 125;
/** Refusals after which the lease can never run again: release its sandbox. */
export const RELEASE_ON = new Set(["lease_revoked", "stale_epoch", "unknown_lease"]);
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

export class LeaseSandboxPool {
  /**
   * @param {{ socketPath: string, sessionId: string, syncEach?: boolean,
   *   create?: typeof createSessionSandbox, log?: (...a: unknown[]) => void,
   *   requireAssurance?: string | null,
   *   onRelease?: (r: { leaseId: string, sandboxId: string, backend: string, assurance: string,
   *     reason: string, synced: any }) => void }} opts
   */
  constructor({
    socketPath,
    sessionId,
    syncEach = false,
    create = createSessionSandbox,
    log = () => {},
    requireAssurance = null,
    onRelease = () => {},
  }) {
    this.socketPath = socketPath;
    this.requireAssurance = requireAssurance;
    this.sessionId = sessionId;
    this.syncEach = syncEach;
    this.create = create;
    this.log = log;
    this.onRelease = onRelease;
    /** @type {Map<string, { ready: Promise<any>, workspace: string, inboxSeen: string, turn: Promise<void> }>} */
    this.leases = new Map();
    this.closing = false;
  }

  /** Runs one admitted command in the lease's sandbox. Same result shape as runInSandbox. */
  async exec({ command, workspace, lease, timeoutMs = 120_000, env = process.env }) {
    const leaseId = lease?.lease_id;
    if (!leaseId || !workspace) {
      return refusedResult("no_lease_workspace", "per-lease sandbox needs a lease workspace");
    }
    if (this.closing) return refusedResult("closing", "the session is ending");
    const startedAt = Date.now();
    const entry = this.#entry(lease, workspace);
    let sandbox;
    try {
      sandbox = await entry.ready;
    } catch (e) {
      // Nothing booted; the next call tries again.
      this.#forget(leaseId, entry);
      this.log(`sandbox for lease ${leaseId} not created: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    const run = entry.turn.then(() => this.#run(entry, sandbox, { leaseId, command, timeoutMs, env, startedAt }));
    entry.turn = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  async #run(entry, sandbox, { leaseId, command, timeoutMs, env, startedAt }) {
    let result;
    try {
      const inbox = treeFingerprint(join(entry.workspace, "inbox"));
      if (inbox !== entry.inboxSeen) {
        await sandbox.importPath("inbox");
        entry.inboxSeen = inbox;
      }
      result = await sandbox.exec({ command: ulimitPrefix(env) + command, timeoutMs });
    } catch (e) {
      if (DEAD_KINDS.has(e.kind) && this.leases.get(leaseId) === entry) {
        // The helper tore it down (crash, idle reap) or cannot reach it:
        // keep what can still be synced and record the release.
        void this.release(leaseId, { reason: "sandbox_lost" });
      }
      this.log(`sandbox for lease ${leaseId} refused: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    if (this.syncEach) {
      await sandbox
        .syncBack({ keep: HOST_AUTHORITATIVE })
        .catch((e) => this.log(`sync-back for lease ${leaseId} failed: ${e.message}`));
    }
    let info = {};
    try {
      info = sandbox.bindInfo();
    } catch (e) {
      this.log(`bindInfo for lease ${leaseId}: ${e.message}`);
    }
    return {
      ...result,
      durationMs: Date.now() - startedAt,
      sandboxId: info.sandbox_id ?? sandbox.handle?.sandbox_id ?? null,
      sandboxBackend: info.backend ?? null,
      sandboxAssurance: info.assurance ?? null,
    };
  }

  /** Boots the lease's sandbox ahead of its first call. Returns its bindInfo,
   *  or null if it could not start (the first call then retries and fails
   *  closed as usual). */
  async warm({ lease, workspace }) {
    if (!lease?.lease_id || !workspace || this.closing) return null;
    const entry = this.#entry(lease, workspace);
    try {
      return (await entry.ready).bindInfo();
    } catch (e) {
      this.#forget(lease.lease_id, entry);
      this.log(`prewarm for lease ${lease.lease_id} failed: ${e.message}`);
      return null;
    }
  }

  /** The lease's sandbox handle, for audit (null until its first call). */
  async bindInfo(leaseId) {
    const entry = this.leases.get(leaseId);
    if (!entry) return null;
    try {
      return (await entry.ready).bindInfo();
    } catch {
      return null;
    }
  }

  /** Syncs the lease workspace back to the host and destroys its sandbox. */
  async release(leaseId, { reason = "release" } = {}) {
    const entry = this.leases.get(leaseId);
    if (!entry) return null;
    this.leases.delete(leaseId);
    let sandbox;
    try {
      sandbox = await entry.ready;
    } catch {
      return null;
    }
    let synced = null;
    try {
      synced = await sandbox.syncBack({ keep: HOST_AUTHORITATIVE });
    } catch (e) {
      this.log(`sync-back for lease ${leaseId} failed: ${e.message}`);
    } finally {
      await sandbox.close().catch((e) => this.log(`destroy ${leaseId}: ${e.message}`));
    }
    this.log(`released sandbox ${sandbox.handle.sandbox_id} for lease ${leaseId} (${reason})`);
    try {
      const info = sandbox.bindInfo();
      this.onRelease({
        leaseId,
        sandboxId: info.sandbox_id,
        backend: info.backend ?? null,
        assurance: info.assurance ?? null,
        reason,
        synced,
      });
    } catch (e) {
      this.log(`release hook for lease ${leaseId}: ${e.message}`);
    }
    return synced;
  }

  async closeAll({ reason = "session_end" } = {}) {
    this.closing = true;
    await Promise.all([...this.leases.keys()].map((id) => this.release(id, { reason })));
  }

  async #checkAssurance(sandbox) {
    const info = sandbox.bindInfo();
    if (!this.requireAssurance) return sandbox;
    let refusal = null;
    if (info.assurance !== this.requireAssurance) {
      refusal = `backend ${info.backend} (assurance ${info.assurance ?? "unknown"}) is not ${this.requireAssurance}`;
    } else if (info.enforcing !== true) {
      refusal = `backend ${info.backend} does not report AXIS enforcing`;
    }
    if (!refusal) return sandbox;
    await sandbox.close().catch(() => {});
    throw new SandboxError("assurance", refusal);
  }

  #forget(leaseId, entry) {
    if (this.leases.get(leaseId) === entry) this.leases.delete(leaseId);
  }

  #entry(lease, workspace) {
    const existing = this.leases.get(lease.lease_id);
    if (existing) return existing;
    const entry = {
      workspace,
      turn: Promise.resolve(),
      inboxSeen: treeFingerprint(join(workspace, "inbox")),
      ready: this.create({
        socketPath: this.socketPath,
        sessionId: this.sessionId,
        lease: {
          lease_id: lease.lease_id,
          ...(lease.campaign_id ? { campaign_id: lease.campaign_id } : {}),
          ...(Number.isInteger(lease.lease_epoch) ? { lease_epoch: lease.lease_epoch } : {}),
        },
        workspaceSource: workspace,
      }).then((sandbox) => this.#checkAssurance(sandbox)),
    };
    entry.ready.then(
      (sandbox) => {
        const info = sandbox.bindInfo();
        this.log(
          `sandbox ${info.sandbox_id} for lease ${lease.lease_id}: backend=${info.backend} ` +
            `boot_ms=${info.boot_ms} enforcing=${info.enforcing}`,
        );
      },
      () => {},
    );
    this.leases.set(lease.lease_id, entry);
    return entry;
  }
}
