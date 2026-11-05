// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Node client for the host sandbox-helper.
//
// One sandbox per agent session: create it when the session starts, send
// every tool call to it, close it when the session ends. `exec` returns the
// same shape as gateway/tool_plane/axis.js's runInSandbox ({ code, stdout, stderr,
// timedOut, durationMs }) so the gateway can swap one for the other.
//
// The helper identifies this process by its kernel uid; nothing here is an
// identity claim. Lease and admission decisions stay in the gateway.

import { createHash } from "node:crypto";
import net from "node:net";

export const CONTROL_PROTOCOL_VERSION = 1;
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;

/** `sha256:<hex>` of what a start_harness runs: argv, env, cwd and MCP config
 *  as `startHarness` sends them, and whether it runs on a terminal, not the
 *  terminal's size, which changes while it runs. Each field is length-prefixed,
 *  so no two specs share a digest. The helper computes the same (broker.rs
 *  `harness_digest`) and the broker matches the two. */
export function harnessDigest({ argv, env = {}, cwd, mcpJson, tty } = {}) {
  const fields = ["harness-v1", String(argv.length), ...argv];
  const keys = Object.keys(env).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  fields.push(String(keys.length));
  for (const key of keys) fields.push(key, String(env[key]));
  for (const part of [cwd, mcpJson]) {
    if (part) fields.push("1", String(part));
    else fields.push("0");
  }
  if (tty) fields.push("tty");
  const hash = createHash("sha256");
  for (const field of fields) {
    const bytes = Buffer.from(field, "utf8");
    hash.update(`${bytes.length}:`);
    hash.update(bytes);
  }
  return `sha256:${hash.digest("hex")}`;
}

export class SandboxError extends Error {
  constructor(kind, message) {
    super(`${kind}: ${message}`);
    this.name = "SandboxError";
    this.kind = kind;
  }
}

/** Sends one control request and resolves with the response `body`. */
export function controlRequest(socketPath, op, { timeoutMs = 60_000, signal } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    const chunks = [];
    let size = 0;
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal && onAbort) {
        try {
          signal.removeEventListener("abort", onAbort);
        } catch {
          /* already removed */
        }
      }
      socket.destroy();
      fn(value);
    };
    const timer = setTimeout(
      () => finish(reject, new SandboxError("timeout", `helper did not answer in ${timeoutMs} ms`)),
      timeoutMs,
    );
    const onAbort = () =>
      finish(reject, new SandboxError("killed", "lease expired; in-flight exec aborted"));
    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }
    socket.on("connect", () => {
      socket.write(JSON.stringify({ version: CONTROL_PROTOCOL_VERSION, op }) + "\n");
    });
    socket.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) {
        finish(reject, new SandboxError("protocol", "helper response too large"));
        return;
      }
      chunks.push(chunk);
      const text = Buffer.concat(chunks).toString("utf8");
      const newline = text.indexOf("\n");
      if (newline === -1) return;
      let response;
      try {
        response = JSON.parse(text.slice(0, newline));
      } catch (e) {
        finish(reject, new SandboxError("protocol", `bad helper response: ${e.message}`));
        return;
      }
      if (response.status === "ok") finish(resolve, response.body);
      else finish(reject, new SandboxError(response.error?.kind || "unknown", response.error?.message || ""));
    });
    socket.on("error", (e) => finish(reject, new SandboxError("unavailable", e.message)));
    socket.on("end", () =>
      finish(reject, new SandboxError("protocol", "helper closed the connection without a response")),
    );
  });
}

/** Same filter as gateway/tool_plane/axis.js's stripAxisLogs: AXIS logs its own
 *  tracing and banners to the tool's stdout/stderr. */
export function stripAxisLogs(text) {
  // eslint-disable-next-line no-control-regex
  return String(text ?? "")
    .replace(/\x1B\[[0-9;]*m/g, "")
    .split("\n")
    .filter(
      (l) =>
        !/axis_sandbox::|axis_proxy::/.test(l) &&
        !/^AXIS:/.test(l) &&
        !/sandbox will run without network isolation/.test(l) &&
        !/bash: .*\.bashrc: Permission denied/.test(l),
    )
    .join("\n")
    .trim();
}

export class SessionSandbox {
  constructor(socketPath, handle) {
    this.socketPath = socketPath;
    this.handle = handle;
    this.closed = false;
  }

  /** Runs `command` via `bash -c` inside this session's sandbox, under AXIS.
   *  `cwd` may be relative to the workspace; it is AXIS's `{workspace}`.
   *  `policy` is AXIS policy YAML for this call only (default: the baked one).
   *  `limits` ({ tasks, memory_mb, cpu_millis }) bound the call's processes;
   *  a runner that cannot apply them refuses the call. `receipt` is the
   *  broker's command_id for this call; a helper configured with a broker
   *  redeems it, and refuses the call without one. */
  async exec({ command, cwd, timeoutMs = 120_000, env = {}, policy, limits, receipt, signal }) {
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    const startedAt = Date.now();
    const body = await controlRequest(
      this.socketPath,
      {
        operation: "exec",
        spec: {
          sandbox_id: this.handle.sandbox_id,
          argv: ["bash", "-c", command],
          ...(cwd ? { cwd } : {}),
          env,
          timeout_ms: timeoutMs,
          ...(policy ? { policy } : {}),
          ...(limits ? { limits } : {}),
          ...(receipt ? { receipt } : {}),
        },
      },
      { timeoutMs: timeoutMs + 15_000, signal },
    );
    const r = body.result;
    return {
      code: r.exit_code,
      stdout: stripAxisLogs(r.stdout),
      stderr: stripAxisLogs(r.stderr),
      stdoutRaw: r.stdout,
      stderrRaw: r.stderr,
      timedOut: r.timed_out,
      durationMs: Date.now() - startedAt,
      degraded: r.degraded,
      reportedBy: r.reported_by,
    };
  }

  /** Spawn uid 10000 in the guest without AXIS. Completions go through guest-proxy.
   *  `wait: true` runs a probe to completion; default detaches the long-lived harness.
   *  `receipt` is the broker's command_id for this start (harnessDigest of the
   *  same argv, env, cwd and mcpJson); a helper configured with a broker
   *  redeems it, and refuses the start without one. `tty` ({ rows, cols })
   *  starts a detached harness on a pty, which the sandbox's owner reaches
   *  with attachTerminal (terminal.js). */
  async startHarness({ argv, env = {}, cwd, wait = false, timeoutMs = 0, mcpJson, receipt, tty } = {}) {
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    if (!Array.isArray(argv) || argv.length === 0) {
      throw new SandboxError("invalid_request", "startHarness needs argv");
    }
    const body = await controlRequest(
      this.socketPath,
      {
        operation: "start_harness",
        spec: {
          sandbox_id: this.handle.sandbox_id,
          argv,
          env,
          wait: Boolean(wait),
          timeout_ms: timeoutMs,
          ...(cwd ? { cwd } : {}),
          ...(mcpJson ? { mcp_json: mcpJson } : {}),
          ...(receipt ? { receipt } : {}),
          ...(tty ? { tty: { rows: tty.rows, cols: tty.cols } } : {}),
        },
      },
      { timeoutMs: (wait ? timeoutMs : 15_000) + 15_000 },
    );
    return body.result;
  }

  /** What this session is bound to, for the audit record. */
  bindInfo() {
    const h = this.handle;
    return {
      sandbox_id: h.sandbox_id,
      session_id: h.session_id,
      backend: h.backend,
      assurance: h.assurance ?? null,
      kernel_sha256: h.image.kernel_sha256 ?? null,
      rootfs_sha256: h.image.rootfs_sha256 ?? null,
      axis_sha256: h.enforcement.axis_sha256,
      policy_sha256: h.enforcement.policy_sha256,
      enforcing: Boolean(
        h.enforcement.probed && h.enforcement.canary_blocked && h.enforcement.degraded.length === 0,
      ),
      boot_ms: h.boot_ms,
      lease: h.lease ?? null,
      receipts: h.receipts === true,
    };
  }

  /** Copies the workspace to a fresh host directory; returns its path and what was refused. */
  async exportWorkspace() {
    const body = await controlRequest(
      this.socketPath,
      { operation: "export", sandbox_id: this.handle.sandbox_id },
      { timeoutMs: 330_000 },
    );
    return body.export;
  }

  /** Copies `<workspaceSource>/<path>` (a directory) into the sandbox. */
  async importPath(path) {
    const body = await controlRequest(
      this.socketPath,
      { operation: "import", sandbox_id: this.handle.sandbox_id, path },
      { timeoutMs: 330_000 },
    );
    return body.import;
  }

  /** Replaces the host workspaceSource (or its `path` subdirectory) with the
   *  same directory of the sandbox; `keep` entries directly below it stay as
   *  they are on the host. */
  async syncBack({ keep = [], path } = {}) {
    const body = await controlRequest(
      this.socketPath,
      { operation: "sync_back", sandbox_id: this.handle.sandbox_id, keep, ...(path ? { path } : {}) },
      { timeoutMs: 330_000 },
    );
    return body.export;
  }

  /** Destroys the sandbox, optionally exporting the workspace first. */
  async close({ exportWorkspace = false } = {}) {
    if (this.closed) return null;
    let exported = null;
    try {
      if (exportWorkspace) exported = await this.exportWorkspace();
    } finally {
      this.closed = true;
      try {
        await controlRequest(this.socketPath, {
          operation: "destroy",
          sandbox_id: this.handle.sandbox_id,
        });
      } catch (e) {
        // Still running as far as we know: let a later close() retry.
        if (e.kind !== "not_found") this.closed = false;
        throw e;
      }
    }
    return exported;
  }
}

/** Boots a sandbox for `sessionId`. `lease` uses the gateway's lineage fields.
 *  With `emptyWorkspace`, nothing is copied at boot: `workspaceSource` is only
 *  where `importPath` reads and `syncBack` writes. */
export async function createSessionSandbox({
  socketPath,
  sessionId,
  lease,
  workspaceSource,
  emptyWorkspace = false,
  timeoutMs = 60_000,
}) {
  const spec = { session_id: sessionId };
  if (lease) spec.lease = lease;
  if (workspaceSource) spec.workspace_source = workspaceSource;
  if (emptyWorkspace) spec.empty_workspace = true;
  const body = await controlRequest(socketPath, { operation: "create", spec }, { timeoutMs });
  return new SessionSandbox(socketPath, body.handle);
}
