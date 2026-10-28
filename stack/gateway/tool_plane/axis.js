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
export function buildAxisArgv({ axisBin, policy, command, env }) {
  const e = env ?? process.env;
  const wrapped = ulimitPrefix(e) + command;
  // This AXIS CLI talks to axisd first. `axis run` then waits for Ctrl+C.
  // A dead --socket forces standalone: Landlock the command, exit with it.
  const socket = String(e.AXIS_SOCKET || "").trim();
  if (socket) {
    return [axisBin, "--socket", socket, "run", "--policy", policy, "--", "bash", "-c", wrapped];
  }
  return [axisBin, "run", "--policy", policy, "--", "bash", "-c", wrapped];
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
  { axisBin, policy, command, cwd, env, ulimitEnv, timeoutMs = 120_000, signal, cgroupProcs = null },
  execFileImpl = execFile,
) {
  const argv = buildAxisArgv({
    axisBin,
    policy,
    command,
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
        resolve({
          code: err && typeof err.code === "number" ? err.code : err ? 1 : 0,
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

/** Format a sandbox result for model context. By default the output itself.
 *  With bodies false (a call bound to a catalog child, whose output must not
 *  reach the conversation its siblings share): exit, duration, hashes only. */
export function formatToolResult({ code, stdout, stderr, timedOut, durationMs, files } = {}, { bodies = true } = {}) {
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
  return parts.join("\n");
}

/** Redact obvious secret-bearing argv for the audit record. The path the agent
 *  reached for is kept (audit needs it); only inline secret *values* are masked,
 *  so the secret reach stays visible in the audit record but the secret content
 *  is not. AXIS performs no command-string inspection, so this redaction is the
 *  only thing standing between an inline secret and the audit DB — keep the
 *  token shapes below in sync with well-known credential formats. */
export function redactCommand(command) {
  return command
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
    .replace(/\b([a-z][a-z0-9+.-]*:\/\/[^\s/:@'"]+):([^\s/@'"]+)@/gi, "$1:<redacted>@")
    // Known provider key shapes, wherever they appear in the command:
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "<redacted-aws-key>")
    .replace(/\bgh[pousr]_[A-Za-z0-9._-]{20,}\b/g, "<redacted-github-token>")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "<redacted-github-token>")
    .replace(/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, "<redacted-anthropic-key>")
    .replace(/\bsk-[A-Za-z0-9]{20,}\b/g, "<redacted-openai-key>")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "<redacted-slack-token>");
}
