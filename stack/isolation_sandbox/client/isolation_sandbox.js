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
//
// With `treeBin` (the helper binary, run as this process's own account), the
// helper never opens this process's files: importPath packs the directory
// here and sends the tar, and syncBack fetches the sandbox's tar and applies
// it here, with the helper's own filter and in-place apply.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import net from "node:net";

import { digestText } from "../../shared/policy_digest.js";
import { executionMode } from "../../shared/profile_env.js";

export const CONTROL_PROTOCOL_VERSION = 1;
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;
const MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024;
const ARCHIVE_TIMEOUT_MS = 330_000;
// The runner kills a cancelled call at once; this covers its cleanup.
const CANCEL_CONFIRM_MS = 15_000;

/** `sha256:<hex>` of what a start_harness runs: argv, env, cwd and MCP config
 *  as `startHarness` sends them, whether it runs on a terminal (not the
 *  terminal's size, which changes while it runs), the first-run state it
 *  starts with, if any, and whether it works in the view. Each field is
 *  length-prefixed, so no two specs share a digest. The helper computes the
 *  same (broker.rs `harness_digest`) and the broker matches the two. */
export function harnessDigest({ argv, env = {}, cwd, mcpJson, tty, claudeJson, view } = {}) {
  const fields = ["harness-v1", String(argv.length), ...argv];
  const keys = Object.keys(env).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  fields.push(String(keys.length));
  for (const key of keys) fields.push(key, String(env[key]));
  for (const part of [cwd, mcpJson]) {
    if (part) fields.push("1", String(part));
    else fields.push("0");
  }
  if (tty) fields.push("tty");
  if (claudeJson) fields.push("claude-json", String(claudeJson));
  if (view) fields.push("view");
  const hash = createHash("sha256");
  for (const field of fields) {
    const bytes = Buffer.from(field, "utf8");
    hash.update(`${bytes.length}:`);
    hash.update(bytes);
  }
  return `sha256:${hash.digest("hex")}`;
}

/** `sha256:<hex>` of the argv an exec runs, each field length-prefixed. The
 *  helper computes the same (broker.rs `exec_digest`) when it redeems, and a
 *  receipt bound to one command redeems only for it. */
export function execDigest(argv) {
  const hash = createHash("sha256");
  for (const field of ["exec-v1", String(argv.length), ...argv]) {
    const bytes = Buffer.from(String(field), "utf8");
    hash.update(`${bytes.length}:`);
    hash.update(bytes);
  }
  return `sha256:${hash.digest("hex")}`;
}

/** `sha256:<hex>` of what a start_service starts: its id, argv and env, each
 *  field length-prefixed. The helper computes the same (broker.rs
 *  `service_digest`) when it redeems the service receipt. */
export function serviceDigest({ serviceId, argv, env = {} } = {}) {
  const fields = ["service-v1", String(serviceId), String(argv.length), ...argv.map(String)];
  const keys = Object.keys(env).sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  fields.push(String(keys.length));
  for (const key of keys) fields.push(key, String(env[key]));
  const hash = createHash("sha256");
  for (const field of fields) {
    const bytes = Buffer.from(field, "utf8");
    hash.update(`${bytes.length}:`);
    hash.update(bytes);
  }
  return `sha256:${hash.digest("hex")}`;
}

/** The argv `exec` sends for `command`. */
export const execArgv = (command) => ["bash", "-c", command];

export class SandboxError extends Error {
  constructor(kind, message) {
    super(`${kind}: ${message}`);
    this.name = "SandboxError";
    this.kind = kind;
  }
}

function fields(object, names, what) {
  if (!object || typeof object !== "object" || Array.isArray(object)
      || Object.keys(object).some((key) => !names.includes(key))) {
    throw new SandboxError("protocol", `missing or unknown ${what} fields`);
  }
}

function checkPin(env, socket, requested) {
  if (executionMode(env) !== requested || (requested !== "per_call" && socket !== env.SANDBOX_SOCKET)
      || (env !== process.env && Object.hasOwn(process.env, "GAS_EXPERIMENTAL_AXIS_MODE") && executionMode() !== requested)) {
    throw new SandboxError("invalid_request", "AXIS mode or helper socket differs from startup");
  }
}

function checkLeaseId(leaseId) {
  if (typeof leaseId !== "string" || !/^[A-Za-z0-9_:-][A-Za-z0-9_.:-]{0,127}$/.test(leaseId)) {
    throw new SandboxError("invalid_request", "an explicit leaseId is required");
  }
}

function checkImage(image) {
  fields(image, ["kernel_sha256", "rootfs_sha256", "skills_digest", "skills_refused", "developer_skills",
    "developer_skills_digest", "developer_skills_refused"], "image");
}

function checkHandle(handle, mode) {
  fields(handle, ["sandbox_id", "session_id", "axis_mode", "helper_axis_mode", "runner_axis_mode",
    "backend", "assurance", "owner_uid", "created_at_ms", "boot_ms", "image", "enforcement", "lease",
    "workspace_source", "receipts"], "handle");
  checkImage(handle.image);
  if (handle.lease != null) fields(handle.lease, ["lease_id", "campaign_id", "lease_epoch"], "handle lease");
  const e = handle.enforcement;
  fields(e, ["probed", "canary_blocked", "degraded", "axis_sha256", "policy_sha256", "detail"], "mode enforcement");
  if (!handle.sandbox_id || handle.axis_mode !== mode || handle.helper_axis_mode !== mode
      || handle.runner_axis_mode !== mode || !Array.isArray(e.degraded)
      || typeof e.probed !== "boolean" || typeof e.canary_blocked !== "boolean"
      || (mode !== "per_call" && (handle.backend !== "firecracker" || handle.assurance !== "high" || handle.receipts !== true))
      || (mode === "none" && (e.probed || e.canary_blocked || e.degraded.length || e.axis_sha256 !== "" || e.policy_sha256 !== ""))
      || (mode === "per_lease" && (!e.probed || !e.canary_blocked || e.degraded.length
        || ![e.axis_sha256, e.policy_sha256].every((digest) => typeof digest === "string" && /^[a-f0-9]{64}$/i.test(digest))))) {
    throw new SandboxError("protocol", "AXIS mode, helper, runner or enforcement mismatch");
  }
}

/** A tool result is not evidence unless it names this exact operation. */
export function checkExecution(execution, { mode, leaseId, policy, enforcing, degraded }) {
  fields(execution, ["lease_id", "axis_mode", "policy_digest", "axis_invoked", "axis_enforced", "axis_starts"], "execution");
  if (execution.lease_id !== leaseId || execution.axis_mode !== mode || !/^sha256:[a-f0-9]{64}$/.test(execution.policy_digest)
      || (policy != null && execution.policy_digest !== digestText(policy))
      || typeof execution.axis_invoked !== "boolean" || execution.axis_starts !== Number(execution.axis_invoked)
      || (mode !== "per_lease" && execution.axis_invoked !== (mode === "per_call"))
      || !Array.isArray(degraded) || (mode !== "per_call" && degraded.length !== 0)
      || execution.axis_enforced !== (mode !== "none" && enforcing === true && degraded.length === 0)) {
    throw new SandboxError("protocol", "execution identity, policy or AXIS measurements differ");
  }
}

// A success with an error alongside it is not a release acknowledgement.
// Archive transfers have the same control envelope as every other reply.
function controlBody(line) {
  let response;
  try {
    response = JSON.parse(line);
  } catch (error) {
    throw new SandboxError("protocol", `bad helper response: ${error.message}`);
  }
  if (response?.version !== CONTROL_PROTOCOL_VERSION) throw new SandboxError("protocol", "helper version mismatch");
  if (response.status === "error") {
    fields(response, ["version", "status", "error"], "control error");
    fields(response.error, ["kind", "message"], "helper error");
    const { kind, message } = response.error;
    if (typeof kind !== "string" || !kind || typeof message !== "string") throw new SandboxError("protocol", "invalid helper error");
    throw new SandboxError(kind, message);
  }
  fields(response, ["version", "status", "body"], "control response");
  if (response.status !== "ok" || typeof response.body?.kind !== "string") throw new SandboxError("protocol", "invalid helper reply");
  return response.body;
}

function transferResult(body, kind) {
  const key = kind === "imported" ? "import" : "export";
  fields(body, ["kind", key], kind);
  const result = body[key];
  fields(result, key === "import" ? ["files", "bytes", "skipped"] : ["path", "files", "bytes", "skipped", "retries"], key);
  if (body.kind !== kind || ![result.files, result.bytes].every((n) => Number.isSafeInteger(n) && n >= 0)
      || !Array.isArray(result.skipped) || (key === "export" && (typeof result.path !== "string" || !result.path))) {
    throw new SandboxError("protocol", `invalid ${kind} acknowledgement`);
  }
  return result;
}

/** Sends one control request and resolves with the response `body`. A
 *  `payload` (the tar of import_archive) follows the request line, and this
 *  side then ends its writing. With `cancelOnAbort` (an exec), an abort once
 *  the request is sent asks the helper to kill the call, and the response,
 *  which comes once it is dead, still resolves; one that does not come in
 *  `cancelConfirmMs` rejects as a timeout, the call perhaps still running. */
export function controlRequest(socketPath, op, { timeoutMs = 60_000, signal, payload = null, cancelOnAbort = false, cancelConfirmMs = CANCEL_CONFIRM_MS } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    const chunks = [];
    let size = 0;
    let settled = false;
    let sent = false;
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
    let timer = setTimeout(
      () => finish(reject, new SandboxError("timeout", `helper did not answer in ${timeoutMs} ms`)),
      timeoutMs,
    );
    const onAbort = () => {
      if (!cancelOnAbort || !sent || settled) {
        finish(reject, new SandboxError("killed", "lease expired; in-flight exec aborted"));
        return;
      }
      socket.write(JSON.stringify({ cancel: true }) + "\n");
      clearTimeout(timer);
      timer = setTimeout(
        () => finish(reject, new SandboxError("timeout", `helper did not confirm the kill in ${cancelConfirmMs} ms; the command may still run`)),
        cancelConfirmMs,
      );
    };
    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });
    }
    socket.on("connect", () => {
      socket.write(JSON.stringify({ version: CONTROL_PROTOCOL_VERSION, op }) + "\n");
      sent = true;
      if (payload) socket.end(payload);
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
      try {
        finish(resolve, controlBody(text.slice(0, newline)));
      } catch (e) {
        finish(reject, e);
      }
    });
    socket.on("error", (e) => finish(reject, new SandboxError("unavailable", e.message)));
    socket.on("end", () =>
      finish(reject, new SandboxError("protocol", "helper closed the connection without a response")),
    );
  });
}

/** Sends fetch_archive and resolves with the tar after the response line. */
export function controlArchive(socketPath, op, { timeoutMs = ARCHIVE_TIMEOUT_MS, maxBytes = MAX_ARCHIVE_BYTES } = {}) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    let buffered = Buffer.alloc(0);
    let header = null;
    let parts = [];
    let received = 0;
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      fn(value);
    };
    const timer = setTimeout(
      () => finish(reject, new SandboxError("timeout", `helper did not answer in ${timeoutMs} ms`)),
      timeoutMs,
    );
    const take = (chunk) => {
      parts.push(chunk);
      received += chunk.length;
      if (received >= header.bytes) finish(resolve, { archive: Buffer.concat(parts).subarray(0, header.bytes), retries: header.retries });
    };
    socket.on("connect", () => {
      socket.write(JSON.stringify({ version: CONTROL_PROTOCOL_VERSION, op }) + "\n");
    });
    socket.on("data", (chunk) => {
      if (header) return take(chunk);
      buffered = Buffer.concat([buffered, chunk]);
      const newline = buffered.indexOf(0x0a);
      if (newline === -1) {
        if (buffered.length > MAX_RESPONSE_BYTES) finish(reject, new SandboxError("protocol", "helper response too large"));
        return;
      }
      try {
        const body = controlBody(buffered.subarray(0, newline).toString("utf8"));
        fields(body, ["kind", "bytes", "retries"], "archive");
        const { bytes, retries = [] } = body;
        if (body.kind !== "archive" || !Number.isSafeInteger(bytes) || bytes < 0 || bytes > maxBytes || !Array.isArray(retries)) {
          throw new SandboxError("protocol", "bad archive header");
        }
        header = { bytes, retries };
      } catch (e) {
        finish(reject, e);
        return;
      }
      parts = [];
      take(buffered.subarray(newline + 1));
    });
    socket.on("error", (e) => finish(reject, new SandboxError("unavailable", e.message)));
    socket.on("end", () => finish(reject, new SandboxError("protocol", "helper closed the connection before the archive ended")));
  });
}

/** Runs `<treeBin> tree <args>` as this process's own account, with `input`
 *  on its stdin. A failure carries the helper's error kind. */
export function runTree(treeBin, args, { input = null, timeoutMs = ARCHIVE_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(treeBin, ["tree", ...args], { stdio: ["pipe", "pipe", "pipe"], env: {} });
    const out = [];
    const err = [];
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.stdout.on("data", (c) => out.push(c));
    child.stderr.on("data", (c) => err.push(c));
    child.stdin.on("error", () => {});
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(new SandboxError("unavailable", `${treeBin}: ${e.message}`));
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      const stdout = Buffer.concat(out);
      const stderr = Buffer.concat(err).toString("utf8").trim();
      if (code === 0) {
        resolve({ stdout, stderr });
        return;
      }
      let error = null;
      try {
        error = JSON.parse(stderr);
      } catch {
        /* not the helper's JSON */
      }
      const kind = error?.kind || (signal ? "timeout" : "internal");
      reject(new SandboxError(kind, error?.message || stderr || `exit ${code ?? signal}`));
    });
    child.stdin.end(input || undefined);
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
  #mode;
  // An attempted command holds the export barrier even if the reply was
  // lost. Only a checked result proves the supervisor has started.
  #active = new Map();
  #poisoned = new Set();
  #released = new Set();

  /** `tree`: { bin, root } when this process keeps the workspace source itself. */
  constructor(socketPath, handle, { tree = null, env = process.env, axisMode = executionMode(env) } = {}) {
    checkPin(env, socketPath, axisMode);
    checkHandle(handle, axisMode);
    this.#mode = axisMode;
    this.socketPath = socketPath;
    this.handle = Object.freeze(handle);
    this.tree = tree;
    this.closed = false;
  }

  #perCallOnly() {
    if (this.#mode !== "per_call") throw new SandboxError("rejected", `unsupported operation in AXIS mode ${this.#mode}`);
  }

  #exportable(path) {
    const id = path?.split("/").find((name) => name && name !== ".");
    if (id ? this.#active.has(id) || this.#poisoned.has(id) : this.#active.size || this.#poisoned.size) {
      throw new SandboxError("rejected", "lease release unconfirmed; export refused");
    }
  }

  async releaseLease(leaseId) {
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    checkLeaseId(leaseId);
    if (this.#poisoned.has(leaseId)) throw new SandboxError("rejected", "lease poisoned; cannot confirm release");
    try {
      const body = await controlRequest(this.socketPath, {
        operation: "release_lease", sandbox_id: this.handle.sandbox_id, lease_id: leaseId, axis_mode: this.#mode,
      });
      fields(body, ["kind", "lease_id", "axis_mode"], "release");
      if (body.kind !== "lease_released" || body.lease_id !== leaseId || body.axis_mode !== this.#mode) {
        throw new SandboxError("protocol", "lease release mismatch");
      }
      if (this.#mode === "per_lease") this.#released.add(leaseId);
      this.#active.delete(leaseId);
    } catch (error) {
      this.#poisoned.add(leaseId);
      throw error;
    }
  }

  /** Runs `command` via `bash -c` in the pinned mode. `leaseId` is mandatory.
   *  `cwd` may be relative to the workspace; it is AXIS's `{workspace}`.
   *  `policy` is AXIS policy YAML for this call only (default: the baked one).
   *  `limits` ({ tasks, memory_mb, cpu_millis }) bound the call's processes;
   *  a runner that cannot apply them refuses the call. `receipt` is the
   *  broker's command_id for this call; a helper configured with a broker
   *  redeems it, and refuses the call without one. `stablePath` runs the
   *  call with its lease at /work/project, in a mount namespace of its own;
   *  `cwd` must then be in a lease. */
  async exec({ command, leaseId, axisMode = this.#mode, cwd, timeoutMs = 120_000, env = {}, policy, limits, receipt, stablePath = false, signal, ...other }) {
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    checkLeaseId(leaseId);
    fields(other, [], "execution request");
    if (axisMode !== this.#mode) throw new SandboxError("invalid_request", "AXIS mode cannot change");
    if (this.#poisoned.has(leaseId)) throw new SandboxError("rejected", "lease poisoned");
    if (this.#released.has(leaseId)) throw new SandboxError("rejected", "lease already released");
    if (this.handle.receipts && (leaseId !== cwd || !receipt?.trim() || !policy?.trim())) {
      throw new SandboxError("invalid_request", "receipted exec requires matching lease, policy and receipt");
    }
    const firstAttempt = !this.#active.has(leaseId);
    if (axisMode !== "per_call") {
      if (!limits) throw new SandboxError("invalid_request", "lease limits required");
      if (firstAttempt) this.#active.set(leaseId, "pending");
    }
    const startedAt = Date.now();
    const body = await controlRequest(
      this.socketPath,
      {
        operation: "exec",
        spec: {
          sandbox_id: this.handle.sandbox_id,
          lease_id: leaseId,
          axis_mode: this.#mode,
          argv: execArgv(command),
          ...(cwd ? { cwd } : {}),
          env,
          timeout_ms: timeoutMs,
          ...(policy ? { policy } : {}),
          ...(limits ? { limits } : {}),
          ...(receipt ? { receipt } : {}),
          ...(stablePath ? { stable_path: true } : {}),
        },
      },
      { timeoutMs: timeoutMs + 15_000, signal, cancelOnAbort: true },
    ).catch((error) => {
      if (error.kind === "protocol" || /lease poisoned/i.test(error.message)) this.#poisoned.add(leaseId);
      throw error;
    });
    const r = body?.result;
    try {
      fields(body, ["kind", "result"], "execution");
      fields(r, ["execution", "exit_code", "stdout", "stderr", "timed_out", "degraded", "duration_ms", "reported_by"], "execution");
      if (body.kind !== "executed" || r.reported_by !== "sandbox" || !Number.isInteger(r.exit_code)
          || typeof r.timed_out !== "boolean" || typeof r.stdout !== "string" || typeof r.stderr !== "string") {
        throw new SandboxError("protocol", "invalid execution result");
      }
      checkExecution(r.execution, { mode: this.#mode, leaseId, policy, enforcing: this.bindInfo().enforcing, degraded: r.degraded });
      if (axisMode === "per_lease") {
        const started = r.execution.axis_invoked;
        if ((firstAttempt && !started) || (this.#active.get(leaseId) === "started" && started)) {
          throw new SandboxError("protocol", "missing or repeated supervisor start");
        }
        this.#active.set(leaseId, "started");
      }
    } catch (error) {
      this.#poisoned.add(leaseId);
      throw error;
    }
    const clean = this.#mode === "per_call" ? stripAxisLogs : (text) => text.trim();
    return {
      execution: r.execution,
      code: r.exit_code,
      stdout: clean(r.stdout),
      stderr: clean(r.stderr),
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
   *  same argv, env, cwd, mcpJson, tty, claudeJson and view); a helper
   *  configured with a broker redeems it, and refuses the start without one.
   *  `tty` ({ rows, cols }) starts a detached harness on a pty, which the
   *  sandbox's owner reaches with attachTerminal (terminal.js). `claudeJson`
   *  is Claude Code's first-run state, which the runner writes before the
   *  start if Claude Code has none there yet. `view` runs it in the view, at
   *  /work/project (the default cwd then), with the leases out of its sight;
   *  the helper must have the view drive. */
  async startHarness({ argv, env = {}, cwd, wait = false, timeoutMs = 0, mcpJson, claudeJson, receipt, tty, view = false } = {}) {
    if (view) this.#perCallOnly();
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
          ...(claudeJson ? { claude_json: claudeJson } : {}),
          ...(receipt ? { receipt } : {}),
          ...(tty ? { tty: { rows: tty.rows, cols: tty.cols } } : {}),
          ...(view ? { view: true } : {}),
        },
      },
      { timeoutMs: (wait ? timeoutMs : 15_000) + 15_000 },
    );
    return body.result;
  }

  /** Starts a service (README, "Services"): `argv` from the lease directory
   *  `lease`, under the AXIS `policy` text (required), as the service's own
   *  uid. `receipt` is the broker's command_id (serviceDigest of the same
   *  id, argv and env); a helper configured with a broker redeems it, and
   *  refuses the start without one. Resolves the helper's report once the
   *  service listens on its socket, within `readyMs`. */
  async startService({ serviceId, lease, argv, env = {}, policy, limits, readyMs = 30_000, receipt } = {}) {
    this.#perCallOnly();
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    if (!Array.isArray(argv) || argv.length === 0 || typeof policy !== "string" || !policy.trim()) {
      throw new SandboxError("invalid_request", "startService needs argv and the policy it runs under");
    }
    const body = await controlRequest(
      this.socketPath,
      {
        operation: "start_service",
        spec: {
          sandbox_id: this.handle.sandbox_id,
          service_id: serviceId,
          lease,
          argv,
          env,
          policy,
          ready_ms: readyMs,
          ...(limits ? { limits } : {}),
          ...(receipt ? { receipt } : {}),
        },
      },
      { timeoutMs: readyMs + 15_000 },
    );
    return body.service;
  }

  /** Stops a service: every process of its uid. */
  async stopService(serviceId) {
    this.#perCallOnly();
    const body = await controlRequest(
      this.socketPath,
      { operation: "stop_service", sandbox_id: this.handle.sandbox_id, service_id: serviceId },
      { timeoutMs: 15_000 },
    );
    return body.service;
  }

  /** One connection to a running service. Resolves the socket, paused, once
   *  the helper's `ok` line is read: from there it carries the service's
   *  bytes both ways, until the server's side ends. */
  connectService(serviceId, { timeoutMs = 15_000 } = {}) {
    this.#perCallOnly();
    if (this.closed) return Promise.reject(new SandboxError("closed", "sandbox already closed"));
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(this.socketPath);
      let answer = Buffer.alloc(0);
      let settled = false;
      const fail = (error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        socket.destroy();
        reject(error);
      };
      const timer = setTimeout(() => fail(new SandboxError("timeout", `helper did not answer in ${timeoutMs} ms`)), timeoutMs);
      const onData = (chunk) => {
        answer = Buffer.concat([answer, chunk]);
        const newline = answer.indexOf(0x0a);
        if (newline === -1) {
          if (answer.length > MAX_RESPONSE_BYTES) fail(new SandboxError("protocol", "helper response too large"));
          return;
        }
        let response;
        try {
          response = JSON.parse(answer.subarray(0, newline).toString("utf8"));
        } catch (e) {
          fail(new SandboxError("protocol", `bad helper response: ${e.message}`));
          return;
        }
        if (response.status !== "ok" || response.body?.kind !== "service_connected") {
          fail(new SandboxError(response.error?.kind || "protocol", response.error?.message || "not a service connection"));
          return;
        }
        settled = true;
        clearTimeout(timer);
        socket.off("data", onData);
        socket.off("end", onEnd);
        socket.pause();
        const rest = answer.subarray(newline + 1);
        if (rest.length) socket.unshift(rest);
        resolve(socket);
      };
      const onEnd = () => fail(new SandboxError("protocol", "helper closed the connection without a response"));
      socket.on("connect", () => {
        const op = { operation: "connect_service", sandbox_id: this.handle.sandbox_id, service_id: serviceId };
        socket.write(JSON.stringify({ version: CONTROL_PROTOCOL_VERSION, op }) + "\n");
      });
      socket.on("data", onData);
      socket.on("error", (e) => fail(new SandboxError("unavailable", e.message)));
      socket.on("end", onEnd);
    });
  }

  /** What this session is bound to, for the audit record. */
  bindInfo() {
    const h = this.handle;
    checkHandle(h, this.#mode);
    return {
      sandbox_id: h.sandbox_id,
      axis_mode: h.axis_mode,
      helper_axis_mode: h.helper_axis_mode,
      runner_axis_mode: h.runner_axis_mode,
      session_id: h.session_id,
      backend: h.backend,
      assurance: h.assurance ?? null,
      kernel_sha256: h.image.kernel_sha256 ?? null,
      rootfs_sha256: h.image.rootfs_sha256 ?? null,
      skills_digest: h.image.skills_digest ?? null,
      skills_refused: h.image.skills_refused ?? null,
      developer_skills_digest: h.image.developer_skills_digest ?? null,
      developer_skills_refused: h.image.developer_skills_refused ?? null,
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
    this.#exportable();
    const body = await controlRequest(
      this.socketPath,
      { operation: "export", sandbox_id: this.handle.sandbox_id },
      { timeoutMs: 330_000 },
    );
    return transferResult(body, "exported");
  }

  /** Copies `<workspaceSource>/<path>` (a directory) into the sandbox. */
  async importPath(path) {
    if (this.tree) {
      const { stdout, stderr } = await runTree(this.tree.bin, ["pack", this.tree.root, path]);
      const body = await controlRequest(
        this.socketPath,
        { operation: "import_archive", sandbox_id: this.handle.sandbox_id, dest: path },
        { timeoutMs: ARCHIVE_TIMEOUT_MS, payload: stdout },
      );
      fields(body, ["kind", "bytes"], "import archive");
      if (body.kind !== "imported_archive" || body.bytes !== stdout.length) {
        throw new SandboxError("protocol", "archive import acknowledgement mismatch");
      }
      return JSON.parse(stderr);
    }
    const body = await controlRequest(
      this.socketPath,
      { operation: "import", sandbox_id: this.handle.sandbox_id, path },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return transferResult(body, "imported");
  }

  /** Makes the view (a helper with a view drive) hold what the lease
   *  directory `lease` holds, in place: { files, bytes, written, removed,
   *  hashed, skipped, duration_ms }. Paths GAS never syncs stay as they
   *  are. `hashed` counts the files read, their stat having changed. */
  async viewFill({ lease } = {}) {
    this.#perCallOnly();
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    const body = await controlRequest(
      this.socketPath,
      { operation: "view_fill", sandbox_id: this.handle.sandbox_id, lease },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return body.fill;
  }

  /** Copies into the view what a tool call changed in `lease`, the lease
   *  it was filled from: { files, hashed, changes, skipped, duration_ms }.
   *  Never a mirror: what is only in the view stays. */
  async viewCopyBack({ lease } = {}) {
    this.#perCallOnly();
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    const body = await controlRequest(
      this.socketPath,
      { operation: "view_copy_back", sandbox_id: this.handle.sandbox_id, lease },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return body.copy;
  }

  /** What a commit's check reads, for paths scan `scanId` (the last) saw
   *  change: [{ path, after?, lease?: { hash, bytes? } }], bytes base64.
   *  `after` is what the scan kept; `lease` is the lease's file now, which
   *  an Edit was based on while its hash is the scan's `before`. */
  async viewRead({ lease, scanId, paths = [] } = {}) {
    this.#perCallOnly();
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    const body = await controlRequest(
      this.socketPath,
      { operation: "view_read", sandbox_id: this.handle.sandbox_id, lease, scan_id: scanId, paths },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return body.files;
  }

  /** Applies to `lease`, the lease the view holds, changes scan `scanId`
   *  (the last) saw: `entries` [{ path, expect, after }], each with the hash
   *  of the lease file it was based on (null: none) and the hash the scan
   *  saw (null: deleted). Written as the tool user under `policy` (the
   *  lease's AXIS policy text, required: the baked one is never used). `baseline` paths are
   *  taken as the view's own, never applied; `reset` paths, changes the
   *  gateway refused, have their view copy reset to the lease's. { applied,
   *  conflicts: [{ path, expected, found }], baseline, reset, duration_ms };
   *  a write AXIS refuses fails with `rejected` and a message starting
   *  `apply_refused`. */
  async viewApply({ lease, scanId, entries = [], baseline = [], reset = [], policy } = {}) {
    this.#perCallOnly();
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    if (typeof policy !== "string" || !policy.trim()) throw new SandboxError("invalid_request", "viewApply needs the lease's policy");
    const body = await controlRequest(
      this.socketPath,
      {
        operation: "view_apply",
        sandbox_id: this.handle.sandbox_id,
        lease,
        scan_id: scanId,
        entries: entries.map(({ path, expect, after }) => ({
          path,
          ...(expect ? { expect } : {}),
          ...(after ? { after } : {}),
        })),
        ...(baseline.length ? { baseline } : {}),
        ...(reset.length ? { reset } : {}),
        policy,
      },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return body.apply;
  }

  /** Hashes the view against its last fill: { scan_id, files, bytes,
   *  changes: [{ path, before?, after?, refused? }], irregular: [{ path,
   *  kind }], duration_ms }. A file's state is { hash, size, executable? }. */
  async viewScan() {
    this.#perCallOnly();
    if (this.closed) throw new SandboxError("closed", "sandbox already closed");
    const body = await controlRequest(
      this.socketPath,
      { operation: "view_scan", sandbox_id: this.handle.sandbox_id },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return body.scan;
  }

  /** Replaces the host workspaceSource (or its `path` subdirectory) with the
   *  same directory of the sandbox; `keep` entries directly below it stay as
   *  they are on the host. */
  async syncBack({ keep = [], path } = {}) {
    this.#exportable(path);
    if (this.tree) {
      if (!path) throw new SandboxError("invalid_request", "sync_back of a kept tree needs a path");
      const { archive, retries } = await controlArchive(this.socketPath, {
        operation: "fetch_archive",
        sandbox_id: this.handle.sandbox_id,
        path,
      });
      const keepArgs = keep.flatMap((name) => ["--keep", name]);
      const { stdout } = await runTree(this.tree.bin, ["unpack", this.tree.root, path, ...keepArgs], { input: archive });
      const synced = JSON.parse(stdout.toString("utf8"));
      return retries.length ? { ...synced, retries } : synced;
    }
    const body = await controlRequest(
      this.socketPath,
      { operation: "sync_back", sandbox_id: this.handle.sandbox_id, keep, ...(path ? { path } : {}) },
      { timeoutMs: ARCHIVE_TIMEOUT_MS },
    );
    return transferResult(body, "synced");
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
 *  where `importPath` reads and `syncBack` writes. With `treeBin`, that is
 *  done here and the helper is never told the path. `developerSkills`
 *  ({ digest, entries }, sandbox-protocol SkillSetSpec) goes on the skills
 *  drive under /skills/.developer; the handle's image says whether it did. */
export async function createSessionSandbox({
  socketPath,
  sessionId,
  env = process.env,
  axisMode = executionMode(env),
  lease,
  workspaceSource,
  emptyWorkspace = false,
  treeBin = null,
  developerSkills = null,
  timeoutMs = 60_000,
  ...other
}) {
  fields(other, [], "create request");
  if (treeBin && !(emptyWorkspace && workspaceSource)) {
    throw new SandboxError("invalid_request", "treeBin needs emptyWorkspace and a workspaceSource");
  }
  checkPin(env, socketPath, axisMode);
  const spec = { session_id: sessionId, axis_mode: axisMode };
  if (lease) spec.lease = lease;
  if (workspaceSource && !treeBin) spec.workspace_source = workspaceSource;
  if (emptyWorkspace) spec.empty_workspace = true;
  if (developerSkills) spec.developer_skills = developerSkills;
  const body = await controlRequest(socketPath, { operation: "create", spec }, { timeoutMs });
  try {
    fields(body, ["kind", "handle"], "create");
    if (body.kind !== "created" || body.handle?.session_id !== sessionId) throw new SandboxError("protocol", "create identity mismatch");
    return new SessionSandbox(socketPath, body.handle, {
      tree: treeBin ? { bin: treeBin, root: workspaceSource } : null, env, axisMode,
    });
  } catch (error) {
    if (body?.handle?.session_id === sessionId && body.handle.sandbox_id) {
      await controlRequest(socketPath, { operation: "destroy", sandbox_id: body.handle.sandbox_id }).catch(() => {});
    }
    throw error;
  }
}

/** What every sandbox of the helper at `socketPath` boots, before any exists:
 *  { backend, assurance, image }. image.skills_digest names its skill set;
 *  image.skills_refused says why a helper configured with one has none;
 *  image.developer_skills is true when its sandboxes take a developer set. */
export async function describeHelper({ socketPath, env = process.env, axisMode = executionMode(env), timeoutMs = 5_000 }) {
  checkPin(env, socketPath, axisMode);
  const body = await controlRequest(socketPath, { operation: "describe" }, { timeoutMs });
  fields(body, ["kind", "helper"], "description");
  fields(body?.helper, ["axis_mode", "backend", "assurance", "image"], "helper mode");
  checkImage(body.helper.image);
  if (body.kind !== "described" || body.helper.axis_mode !== axisMode
      || (axisMode !== "per_call" && (body.helper.assurance !== "high" || body.helper.backend !== "firecracker"))) {
    throw new SandboxError("protocol", "helper AXIS mode mismatch");
  }
  return body.helper;
}
