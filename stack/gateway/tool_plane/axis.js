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

/** Names AXIS may see. Provider keys and the /mcp bearer stay on the gateway. */
export const SANDBOX_ENV_ALLOW = Object.freeze([
  "PATH",
  "HOME",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "USER",
  "LOGNAME",
  "SHELL",
]);

/** Never copied into the sandbox, even if a caller puts them in `extra`. */
export const SANDBOX_ENV_DENY = Object.freeze([
  "FRONTIER_AUTH_KEY",
  "GATEWAY_KEY",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_AUTH_TOKEN",
  "GATEWAY_MCP_TOKEN",
  "TYPESAFE_API_KEY",
  "OPENAI_API_KEY",
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_ACCESS_KEY_ID",
]);

const DENY = new Set(SANDBOX_ENV_DENY);
const LEASE_EXTRAS = ["TMPDIR", "TMP", "TEMP", "AXIS_DEPLOY"];

function present(value) {
  return value != null && String(value) !== "";
}

/** Host AXIS env — same floor as the SANDBOX_SOCKET guest (no provider keys). */
export function sandboxEnvAllowlist(source = {}, extra = {}) {
  const out = {};
  for (const key of SANDBOX_ENV_ALLOW) {
    if (present(source[key])) out[key] = String(source[key]);
  }
  for (const [key, value] of Object.entries(extra)) {
    if (DENY.has(key) || !present(value)) continue;
    out[key] = String(value);
  }
  return out;
}

function leaseExtrasFrom(env = {}) {
  const extra = {};
  for (const key of LEASE_EXTRAS) {
    if (present(env[key])) extra[key] = env[key];
  }
  return extra;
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
export function buildAxisArgv({ axisBin, policy, command, env, ulimitEnv }) {
  const wrapped = ulimitPrefix(ulimitEnv ?? env) + command;
  return [axisBin, "run", "--policy", policy, "--", "bash", "-c", wrapped];
}

/** Run `command` inside AXIS, capturing stdout/stderr/exit. `execFileImpl` is
 *  injectable for tests; defaults to node's execFile. Both streams are run
 *  through stripAxisLogs to leave only the command's real output.
 *  Child env is always allowlisted. `ulimitEnv` (full gateway env) may carry
 *  AXIS_ULIMIT_* for the command prefix without putting those or provider
 *  keys into the sandbox. */
export function runInSandbox(
  { axisBin, policy, command, cwd, env, ulimitEnv, timeoutMs = 120_000 },
  execFileImpl = execFile,
) {
  const source = env || {};
  const childEnv = sandboxEnvAllowlist(source, leaseExtrasFrom(source));
  const [bin, ...args] = buildAxisArgv({
    axisBin,
    policy,
    command,
    env: childEnv,
    ulimitEnv: ulimitEnv ?? env,
  });
  const startedAt = Date.now();
  return new Promise((resolve) => {
    const opts = {
      cwd: cwd || process.cwd(),
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      env: childEnv,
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

/** Format a sandbox result into the text returned to the agent. */
export function formatToolResult({ code, stdout, stderr, timedOut }) {
  const parts = [];
  if (stdout) parts.push(stdout.trimEnd());
  if (stderr) parts.push(`[stderr]\n${stderr.trimEnd()}`);
  if (timedOut) parts.push("[command timed out]");
  parts.push(`[exit ${code}]`);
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
    // Known provider key shapes, wherever they appear in the command:
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "<redacted-aws-key>")
    .replace(/\bghp_[A-Za-z0-9]{20,}\b/g, "<redacted-github-token>")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "<redacted-github-token>")
    .replace(/\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, "<redacted-anthropic-key>")
    .replace(/\bsk-[A-Za-z0-9]{20,}\b/g, "<redacted-openai-key>")
    .replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "<redacted-slack-token>");
}
