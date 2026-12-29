// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// AXIS sandbox layer for the client-side connector.
//
// AXIS is an in-process sandbox (seccomp + landlock + netns) applied as an argv
// prefix: `axis run --policy <p> -- bash -c "<cmd>"`. It is the sole enforcement
// layer in this deployment — it actually isolates and, via landlock/seccomp, can
// make a forbidden action fail with a non-zero exit.
//
// Ported from rocm-cpu-2010/mcp_connector/src/lib.js (buildAxisArgv /
// runInSandbox / stripAxisLogs / formatToolResult), kept dependency-free so the
// unit tests can inject a fake execFile.

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, rmSync, unlinkSync } from "node:fs";
import { basename } from "node:path";

import { PROVIDER_KEY_SHAPES } from "../../shared/credential_shapes.js";
import { axisMode } from "../../shared/profile_env.js";

/** Host AXIS starts from this set. Secrets (GITHUB_*, FRONTIER_*, GH_TOKEN)
 *  are not in it. Extra keys via SANDBOX_ENV_ALLOW; drops via SANDBOX_ENV_DENY. */
export const SANDBOX_ENV_ALLOW = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TZ",
  "TERM",
  "TMPDIR",
  "TMP",
  "TEMP",
];

function splitEnvList(raw) {
  return String(raw || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function sandboxEnvAllowlist(env = process.env, extra = {}) {
  const deny = new Set(splitEnvList(env.SANDBOX_ENV_DENY));
  const allow = new Set([...SANDBOX_ENV_ALLOW, ...splitEnvList(env.SANDBOX_ENV_ALLOW)]);
  const out = {};
  for (const key of allow) {
    if (deny.has(key)) continue;
    if (env[key] !== undefined) out[key] = env[key];
  }
  return { ...out, ...extra };
}

/** Userspace resource caps applied inside the sandbox shell via `ulimit`, for
 *  environments where AXIS's cgroups-based process limits can't be enforced
 *  (e.g. an unprivileged Strix Halo box with no writable cgroups v2). Opt-in via
 *  env so privileged nodes that rely on the policy's own limits are unaffected:
 *    AXIS_ULIMIT_NPROC  -> ulimit -u  (max user processes; caps fork bombs)
 *    AXIS_ULIMIT_AS_KB  -> ulimit -v  (max virtual memory KB; caps memory bombs)
 *  Prefer NPROC: `ulimit -v` caps *virtual* address space, which can break
 *  legit runtimes that reserve large VA regardless of real usage (Go, the JVM,
 *  ASan) — only set AS_KB when you know the workload tolerates it.
 */
export function ulimitPrefix(env = process.env) {
  const parts = [];
  const nproc = env.AXIS_ULIMIT_NPROC;
  const asKb = env.AXIS_ULIMIT_AS_KB;
  if (nproc && /^\d+$/.test(nproc)) parts.push(`ulimit -u ${nproc}`);
  if (asKb && /^\d+$/.test(asKb)) parts.push(`ulimit -v ${asKb}`);
  return parts.length ? parts.join("; ") + "; " : "";
}

/** Build the argv that runs `command` inside an AXIS sandbox. Non-login
 *  `bash -c` (not `-lc`) so the sandbox doesn't trip on profile scripts the
 *  landlock policy forbids. */
export function buildAxisArgv({ axisBin, policy, command, env, requestedMode = "per_call" }) {
  const e = env ?? process.env;
  if (requestedMode !== "per_call" || axisMode(e) !== "per_call" || axisMode() !== "per_call") {
    throw new Error("GAS_EXPERIMENTAL_AXIS_MODE forbids host AXIS");
  }
  const wrapped = ulimitPrefix(e) + command;
  // This AXIS CLI talks to axisd first. `axis run` then waits for Ctrl+C.
  // A dead --socket forces standalone: Landlock the command, exit with it.
  const socket = String(e.AXIS_SOCKET || "").trim();
  if (socket) {
    return [axisBin, "--socket", socket, "run", "--policy", policy, "--", "bash", "-c", wrapped];
  }
  return [axisBin, "run", "--policy", policy, "--", "bash", "-c", wrapped];
}

/** AXIS creates `{tmpdir}` exclusively and removes it on a clean stop. A call
 *  cut short leaves it, and every later call of the lease fails with EEXIST.
 *  Only once no call of the lease runs (HostLeaseCalls); a link the tool left
 *  there is unlinked, not followed. */
export function clearAxisTmpdir(tmpdir) {
  if (typeof tmpdir !== "string" || basename(tmpdir) !== ".axis-tmp") return;
  try {
    if (lstatSync(tmpdir).isDirectory()) rmSync(tmpdir, { recursive: true, force: true });
    else unlinkSync(tmpdir);
  } catch {
    // Nothing there, or nothing this process may remove: the next call says so.
  }
}

/** A killed `axis run`'s sandboxed command outlives it by about a second
 *  (AXIS's parent-death monitor ends it); measured on Halo, AXIS 0.4.0. */
export const AXIS_ORPHAN_GRACE_MS = 2000;

/**
 * The host AXIS calls this gateway runs, per lease. Calls of one lease may
 * overlap, and each AXIS holds the lease's `.axis-tmp` while it runs. When the
 * last running call of a lease returns and its `.axis-tmp` is still there (a
 * call was cut short), it is removed once the cut call's command is gone:
 * after `graceMs`, and once `idle()` (the lease's cgroup is empty, where it
 * has one) says so within `settleMs`. The lease's next call waits for that,
 * so it neither fails on the leftover nor loses its own. A lease that ended
 * while its call waited (`end`) starts nothing more: its successor may hold
 * a copy of its files already. While the lease is held (`hold`), as while
 * its files are copied, its next call waits too.
 */
export class HostLeaseCalls {
  #running = new Map();
  #clearing = new Map();
  #holds = new Map();
  #ended = new Set();

  constructor({ graceMs = AXIS_ORPHAN_GRACE_MS, settleMs = 5000, pollMs = 100 } = {}) {
    this.graceMs = graceMs;
    this.settleMs = settleMs;
    this.pollMs = pollMs;
  }

  /** `leaseId` was retired or released here: no call of it starts again. */
  end(leaseId) {
    if (leaseId) this.#ended.add(leaseId);
  }

  /** Runs `call()` as a call of `leaseId`, whose `.axis-tmp` is `tmpdir`;
   *  `ended()`, without running it, once the lease ended. */
  async run({ leaseId, tmpdir, idle = () => true, call, ended }) {
    let wait;
    while ((wait = this.#clearing.get(leaseId) ?? this.#holds.get(leaseId)?.released)) await wait;
    if (this.#ended.has(leaseId)) return ended();
    this.#running.set(leaseId, (this.#running.get(leaseId) ?? 0) + 1);
    try {
      return await call();
    } finally {
      const left = this.#running.get(leaseId) - 1;
      if (left) this.#running.set(leaseId, left);
      else this.#running.delete(leaseId);
      if (!left && tmpdir && !this.#clearing.has(leaseId) && present(tmpdir)) {
        const cleared = this.#clear(leaseId, tmpdir, idle).finally(() => this.#clearing.delete(leaseId));
        this.#clearing.set(leaseId, cleared);
      }
    }
  }

  /** Whether a call of `leaseId` is running. */
  running(leaseId) {
    return this.#running.has(leaseId);
  }

  /** Settles once a pending removal of `leaseId`'s `.axis-tmp` is done. */
  cleared(leaseId) {
    return this.#clearing.get(leaseId) ?? Promise.resolve();
  }

  /** Holds `leaseId`: no call of it starts until every hold is released.
   *  Returns the release. */
  hold(leaseId) {
    let held = this.#holds.get(leaseId);
    if (!held) {
      let release;
      held = { count: 0, released: new Promise((resolve) => (release = resolve)), release };
      this.#holds.set(leaseId, held);
    }
    held.count += 1;
    let done = false;
    return () => {
      if (done) return;
      done = true;
      held.count -= 1;
      if (held.count) return;
      this.#holds.delete(leaseId);
      held.release();
    };
  }

  async #clear(leaseId, tmpdir, idle) {
    await sleep(this.graceMs);
    for (let waited = 0; ; waited += this.pollMs) {
      if (this.#running.has(leaseId)) return;
      if (idle()) {
        clearAxisTmpdir(tmpdir);
        return;
      }
      if (waited >= this.settleMs) return;
      await sleep(this.pollMs);
    }
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Whether anything, a link included, is at `path`. */
function present(path) {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

/** `argv` started in the cgroup whose cgroup.procs is `procs`: the shell joins
 *  it, then execs, so the process and everything it forks start there. */
export function inCgroup(argv, procs) {
  return ["/bin/sh", "-c", 'echo $$ > "$0" && exec "$@"', procs, ...argv];
}

/** Run `command` inside AXIS, capturing stdout/stderr/exit. `execFileImpl` is
 *  injectable for tests; defaults to node's execFile. Both streams are run
 *  through stripAxisLogs to leave only the command's real output. With
 *  `cgroupProcs`, AXIS starts in that cgroup (a lease's, lease_cgroups.js). */
export function runInSandbox(
  { axisBin, policy, command, cwd, env, ulimitEnv, timeoutMs = 120_000, signal, cgroupProcs = null, requestedMode = axisMode(env) },
  execFileImpl = execFile,
) {
  const argv = buildAxisArgv({
    axisBin,
    policy,
    command,
    requestedMode,
    env: ulimitEnv || env || {},
  });
  const [bin, ...args] = cgroupProcs ? inCgroup(argv, cgroupProcs) : argv;
  const startedAt = Date.now();
  return new Promise((resolve) => {
    const opts = {
      cwd: cwd || process.cwd(),
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      env: sandboxEnvAllowlist(env || {}),
      ...(signal ? { signal } : {}),
    };
    execFileImpl(
      bin,
      args,
      opts,
      (err, stdout, stderr) => {
        const stdoutRaw = stdout || "";
        const stderrRaw = stderr || "";
        // A failed spawn never invoked AXIS. With the cgroup trampoline
        // a failing shell may not have reached exec; a process start alone
        // never attests that enforcement was active.
        const invoked = err?.syscall?.startsWith("spawn") ? false : cgroupProcs && err ? null : true;
        resolve({
          code: err && typeof err.code === "number" ? err.code : err ? 1 : 0,
          hostAxis: { invoked, enforced: invoked === false ? false : null, starts: invoked == null ? null : Number(invoked) },
          stdout: stripAxisLogs(stdoutRaw),
          stderr: stripAxisLogs(stderrRaw),
          // Unstripped streams — classifySandboxHint only. Not returned to the agent.
          stdoutRaw,
          stderrRaw,
          timedOut: Boolean(err && err.killed),
          durationMs: Date.now() - startedAt,
        });
      },
    );
  });
}

/** Drop AXIS's own structured log lines (landlock/seccomp/sandbox banners,
 *  proxy/netns tracing, bashrc-denied noise) so the tool result shows the
 *  command's real output. ANSI codes are stripped first so the tracing regex
 *  matches. */
export function stripAxisLogs(stderr) {
  // eslint-disable-next-line no-control-regex
  const noAnsi = stderr.replace(/\x1B\[[0-9;]*m/g, "");
  return noAnsi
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

export function sha256Text(s) {
  return createHash("sha256").update(String(s ?? ""), "utf8").digest("hex");
}

/** Why a call's output is not in its result, and what the model can do: a
 *  fixed text with only catalog labels in it, never anything of the output.
 *  `row`: the row the call ran under; `turnRow`, `turnEnvelope`: the turn's
 *  own row and its envelope, null when the turn has none. */
export function withheldNote({ row = null, turnRow = null, turnEnvelope = null } = {}) {
  const ran = row ? `row "${row}"` : "a row";
  const under = row ? `"${row}"` : "that row";
  if (!turnRow || turnRow === row) {
    return `[output hidden: this ran under ${ran}, and a catalog row's output does not come into this conversation. ` +
      `Running it again under ${under} will not show it.]`;
  }
  const readOnly = (turnEnvelope ?? "ReadOnly") === "ReadOnly";
  return `[output hidden: this ran under ${ran}, not this turn's own row "${turnRow}", and another row's output does not come into this conversation. ` +
    `To see a command's output, run it again with authority "${turnRow}"` +
    (readOnly ? ` (ReadOnly: only a command that does not write can run there). A command that writes needs ${under}` : ` if that row can run it. A command that only ${under} may run needs ${under}`) +
    `, whose output is never shown here: running it again under ${under} will not show it.]`;
}

/** Format a sandbox result for model context. By default the output itself.
 *  With bodies false (a call bound to a catalog child, whose output must not
 *  reach the conversation its siblings share): exit, duration, hashes only,
 *  and `note`, which says why. */
export function formatToolResult({ code, stdout, stderr, timedOut, durationMs, files } = {}, { bodies = true, note = null } = {}) {
  if (bodies) {
    const out = [];
    if (stdout) out.push(stdout.trimEnd());
    if (stderr) out.push(`[stderr]\n${stderr.trimEnd()}`);
    if (timedOut) out.push("[command timed out]");
    out.push(`[exit ${code}]`);
    return out.join("\n");
  }
  const parts = [`[exit ${code ?? ""}]`];
  if (durationMs != null) parts.push(`[duration_ms ${durationMs}]`);
  if (timedOut) parts.push("[command timed out]");
  parts.push(`[stdout_sha256 ${sha256Text(stdout)}]`);
  parts.push(`[stderr_sha256 ${sha256Text(stderr)}]`);
  if (Array.isArray(files)) {
    for (const f of files) {
      if (!f?.path || !f.sha256) continue;
      parts.push(`[file ${f.path} sha256 ${f.sha256}]`);
    }
  }
  if (note) parts.push(note);
  return parts.join("\n");
}

/** Redact obvious secret-bearing argv for the audit record. The path the agent
 *  reached for is kept (audit needs it); only inline secret *values* are masked,
 *  so the secret reach stays visible in the audit record but the secret content
 *  is not. AXIS performs no command-string inspection, so this redaction is the
 *  only thing standing between an inline secret and the audit DB — keep the
 *  token shapes in shared/credential_shapes.js in sync with well-known
 *  credential formats. */
export function redactCommand(command) {
  const masked = command
    // Flag-style secrets: --password / --token / --secret / --api-key VALUE
    .replace(/(--?(?:password|token|secret|api[-_]?key)[=\s]+)(\S+)/gi, "$1<redacted>")
    // Env-assignment secrets: FOO_TOKEN=..., FOO_SECRET=..., FOO_KEY=...,
    // FOO_PASSWORD=..., *_API_KEY=... (covers AWS_SECRET_ACCESS_KEY and friends)
    .replace(/\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API[_-]?KEY|ACCESS_KEY)=)(\S+)/gi, "$1<redacted>")
    // Credential headers: -H 'Authorization: Bearer VALUE', X-Api-Key: VALUE, ...
    .replace(/\b((?:proxy-)?authorization:\s*(?:bearer|basic|token|digest)?\s*)([^\s'"]+)/gi, "$1<redacted>")
    .replace(/\b((?:x-api-key|api-key|x-auth-token|private-token):\s*)([^\s'"]+)/gi, "$1<redacted>")
    // User credentials on the command line: curl -u user:pass, --user, --proxy-user
    .replace(/((?:^|\s)(?:-u|--user|--proxy-user)[=\s]+['"]?)([^\s:'"]+):([^\s'"]+)/g, "$1$2:<redacted>")
    // Credentials in URLs: scheme://user:pass@host
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/[^\s/:@'"]+):([^\s/@'"]+)@/gi, "$1:<redacted>@");
  // Known provider key shapes, wherever they appear in the command:
  return PROVIDER_KEY_SHAPES.reduce((text, shape) => text.replace(shape.re, shape.label), masked);
}
