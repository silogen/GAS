// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-SESSION isolation (opt-in: SANDBOX_SOCKET). ONE microVM / container per
// agentic session, booted once from the session work-root, reused for every
// tool call. The acting lease's AXIS policy is enforced INSIDE that one sandbox
// by passing the broker-selected policy CONTENT per call (the runner applies it
// for that exec only) — so the per-lease ReadOnly/ExecuteLocal/WriteCapable
// enforcement is identical to host AXIS, just inside the session boundary.
//
// This is deliberately NOT per-lease: a session holds many leases (one per
// turn/subagent); they share the persistent sandbox, so the environment is kept
// and the microVM is booted once. Revoking a lease does NOT tear the sandbox
// down (the broker already refuses revoked leases); the sandbox is destroyed at
// session end. Contrast the colleague's LeaseSandboxPool (one sandbox per lease).
//
// A sandbox that cannot be created or refuses, and any other failure, fails the
// call closed with a sandbox-stamped refusal (classifies as sandbox_error).
// Calls are serialized (one runner, one at a time).

import { createSessionSandbox, SandboxError } from "../../isolation_sandbox/client/isolation_sandbox.js";

export const SANDBOX_REFUSED_CODE = 125;
const DEAD_KINDS = new Set(["unavailable", "not_found", "closed"]);

/**
 * Deployment profile from SANDBOX_PROFILE. Unset or "standard": sandboxes of any
 * backend. "high_assurance" (or any value not understood): microVM only — a
 * weaker backend, or one not reporting AXIS enforcing, is refused.
 */
export function sandboxProfile(env) {
  const value = env.SANDBOX_PROFILE || "standard";
  if (value === "standard") return { name: value, requireAssurance: null };
  return { name: "high_assurance", requireAssurance: "high", requested: value };
}

export function refusedResult(kind, message) {
  const line = `AXIS: session sandbox refused (${kind}): ${message}`;
  return {
    code: SANDBOX_REFUSED_CODE,
    stdout: "",
    stderr: line,
    stdoutRaw: "",
    stderrRaw: line,
    timedOut: kind === "timeout",
    durationMs: 0,
  };
}

function errorKind(e) {
  return e instanceof SandboxError ? e.kind : "internal";
}

function safeBind(sandbox) {
  try {
    return sandbox.bindInfo();
  } catch {
    return {};
  }
}

export class SessionSandboxManager {
  /**
   * @param {{ socketPath: string, sessionId: string, workspaceSource?: string,
   *   create?: typeof createSessionSandbox, log?: (...a: unknown[]) => void,
   *   requireAssurance?: string | null }} opts
   */
  constructor({
    socketPath,
    sessionId,
    workspaceSource = null,
    create = createSessionSandbox,
    log = () => {},
    requireAssurance = null,
  }) {
    this.socketPath = socketPath;
    this.sessionId = sessionId;
    this.workspaceSource = workspaceSource;
    this.create = create;
    this.log = log;
    this.requireAssurance = requireAssurance;
    this.sandbox = null;
    this.readyPromise = null;
    this.turn = Promise.resolve();
    this.closing = false;
  }

  /** Boot the ONE session sandbox (lazy, once). Returns it, or throws. */
  async ensure() {
    if (this.sandbox) return this.sandbox;
    if (!this.readyPromise) {
      this.readyPromise = this.create({
        socketPath: this.socketPath,
        sessionId: this.sessionId,
        ...(this.workspaceSource ? { workspaceSource: this.workspaceSource } : {}),
      }).then((sandbox) => this.#checkAssurance(sandbox));
      this.readyPromise.then(
        (sandbox) => {
          const info = safeBind(sandbox);
          this.log(
            `session sandbox ${info.sandbox_id} booted: backend=${info.backend} ` +
              `boot_ms=${info.boot_ms} enforcing=${info.enforcing}`,
          );
        },
        () => {},
      );
    }
    const sandbox = await this.readyPromise;
    this.sandbox = sandbox;
    return sandbox;
  }

  /** Boot ahead of the first call; returns bindInfo or null (fail-closed). */
  async warm() {
    if (this.closing) return null;
    try {
      return safeBind(await this.ensure());
    } catch (e) {
      this.readyPromise = null;
      this.log(`session sandbox prewarm failed: ${e.message}`);
      return null;
    }
  }

  /** Runs one admitted command in the session sandbox under the acting lease's
   *  policy. Same result shape as the host runInSandbox, plus sandbox* fields. */
  async exec({ command, policyContent = null, cwd = null, timeoutMs = 120_000 }) {
    if (this.closing) return refusedResult("closing", "the session is ending");
    const startedAt = Date.now();
    let sandbox;
    try {
      sandbox = await this.ensure();
    } catch (e) {
      // Nothing booted; the next call retries.
      this.readyPromise = null;
      this.log(`session sandbox not created: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    const run = this.turn.then(() =>
      this.#run(sandbox, { command, policyContent, cwd, timeoutMs, startedAt }),
    );
    this.turn = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  async #run(sandbox, { command, policyContent, cwd, timeoutMs, startedAt }) {
    let result;
    try {
      result = await sandbox.exec({ command, policyContent, cwd, timeoutMs });
    } catch (e) {
      if (DEAD_KINDS.has(e.kind)) {
        // The helper tore it down or we lost it: drop the handle so the next
        // call re-boots a fresh session sandbox.
        this.sandbox = null;
        this.readyPromise = null;
      }
      this.log(`session sandbox refused: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    const info = safeBind(sandbox);
    return {
      ...result,
      durationMs: Date.now() - startedAt,
      sandboxId: info.sandbox_id ?? sandbox.handle?.sandbox_id ?? null,
      sandboxBackend: info.backend ?? null,
      sandboxAssurance: info.assurance ?? null,
    };
  }

  /** The session sandbox handle, for the audit record (null until booted). */
  bindInfo() {
    return this.sandbox ? safeBind(this.sandbox) : null;
  }

  /** Destroy the session sandbox at session end. */
  async close({ exportWorkspace = false } = {}) {
    this.closing = true;
    const sandbox = this.sandbox;
    this.sandbox = null;
    if (!sandbox) return null;
    try {
      return await sandbox.close({ exportWorkspace });
    } catch (e) {
      this.log(`session sandbox close: ${e.message}`);
      return null;
    }
  }

  async #checkAssurance(sandbox) {
    if (!this.requireAssurance) return sandbox;
    const info = safeBind(sandbox);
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
}
