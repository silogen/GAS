// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The governed `delegate` tool (GAS_DELEGATE=on): the model hands a task to a
// subagent, which runs in a harness of its own against a gateway of its own,
// on a lease the broker minted under the delegating turn. This module holds
// what needs none of the gateway's state: the configuration, the env of the
// subagent's gateway and of its harness, and running the harness.

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export const DEFAULT_HARNESS = fileURLToPath(new URL("../scripts/subagent_claude.sh", import.meta.url));
const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;
const DEFAULT_ANSWER_CHARS = 64 * 1024;
const STDERR_TAIL = 8 * 1024;

const positiveInt = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

/**
 * GAS_DELEGATE (off|on), GAS_DELEGATE_HARNESS (the executable a subagent runs
 * in, or a .js/.mjs file run under this Node; default
 * scripts/subagent_claude.sh), GAS_DELEGATE_TIMEOUT_MS (default 10 min),
 * GAS_DELEGATE_ANSWER_CHARS (how much of its answer comes back; default 64 KiB).
 */
export function delegationConfig(env = {}) {
  const mode = String(env.GAS_DELEGATE ?? "").trim() || "off";
  if (mode !== "off" && mode !== "on") throw new Error(`GAS_DELEGATE must be off|on, got ${mode}`);
  return {
    enabled: mode === "on",
    harness: String(env.GAS_DELEGATE_HARNESS ?? "").trim() || DEFAULT_HARNESS,
    timeoutMs: positiveInt(env.GAS_DELEGATE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS),
    answerChars: positiveInt(env.GAS_DELEGATE_ANSWER_CHARS, DEFAULT_ANSWER_CHARS),
  };
}

// The parent session's own: its identity and lease, its launcher's task and
// conversation, its listener and token, and the outside MCP servers it runs.
const PARENT_ONLY = [
  "AXIS_SESSION",
  "AXIS_LEASE_ID",
  "AXIS_LEASE_EPOCH",
  "AXIS_PARENT_LEASE_ID",
  "AXIS_CAMPAIGN_ID",
  "AXIS_NODE_ID",
  "AXIS_PARENT_NODE_ID",
  "AXIS_ENVELOPE",
  "AXIS_NEW_WORK",
  "AXIS_COMPLETE",
  "AXIS_TASK",
  "GAS_HARNESS_CONVERSATION_ID",
  "GATEWAY_PORT",
  "GATEWAY_MCP_TOKEN",
  "GAS_MCP_SERVERS",
];

/** The env of a subagent's gateway: the parent's, without that session's own
 *  fields, presenting the minted lease. A subagent does not delegate, and the
 *  parent's sampler keeps sampling the node. */
export function subagentGatewayEnv(env, { session, lease, parentLease, envelope, token }) {
  const out = { ...env };
  for (const key of PARENT_ONLY) delete out[key];
  return {
    ...out,
    AXIS_SESSION: session,
    AXIS_LEASE_ID: lease,
    AXIS_PARENT_LEASE_ID: parentLease,
    AXIS_ENVELOPE: envelope,
    GATEWAY_MCP_TOKEN: token,
    GAS_DELEGATE: "off",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
}

const HARNESS_KEEP = ["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "NVM_DIR", "SHELL", "TERM"];

/** The env a subagent's harness runs with: where its gateway is and what it
 *  was asked. None of the gateway's credentials. */
export function harnessEnv(env, { baseUrl, mcpUrl, token, task, session, lease, model = null }) {
  const out = {};
  for (const key of HARNESS_KEEP) if (env[key] !== undefined) out[key] = env[key];
  return {
    ...out,
    GAS_SUBAGENT_BASE_URL: baseUrl,
    GAS_SUBAGENT_MCP_URL: mcpUrl,
    GAS_SUBAGENT_MCP_TOKEN: token,
    GAS_SUBAGENT_TASK: task,
    GAS_SUBAGENT_SESSION: session,
    GAS_SUBAGENT_LEASE: lease,
    ...(model ? { GAS_SUBAGENT_MODEL: model } : {}),
  };
}

/**
 * Runs the harness until it exits, the deadline passes, or `signal` aborts,
 * then kills its process group. Never rejects.
 * @returns {Promise<{code:number|null, signal:string|null, timedOut:boolean,
 *   aborted:string|null, stdout:string, truncated:boolean, stderr:string,
 *   durationMs:number, error:string|null}>}
 */
export function runHarness({ command, env, cwd = undefined, timeoutMs = DEFAULT_TIMEOUT_MS, maxChars = DEFAULT_ANSWER_CHARS, signal = null }) {
  return new Promise((resolve) => {
    const started = Date.now();
    const done = { code: null, signal: null, timedOut: false, aborted: null, stdout: "", truncated: false, stderr: "", error: null };
    let settled = false;
    let timer = null;
    let onAbort = null;
    const finish = (extra = {}) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (onAbort) signal?.removeEventListener("abort", onAbort);
      resolve({ ...done, ...extra, durationMs: Date.now() - started });
    };
    let child;
    try {
      // A JavaScript harness runs under this Node.
      const [file, args] = /\.m?js$/.test(command) ? [process.execPath, [command]] : [command, []];
      child = spawn(file, args, { env, cwd, stdio: ["ignore", "pipe", "pipe"], detached: process.platform !== "win32" });
    } catch (e) {
      finish({ error: e.message });
      return;
    }
    const kill = (sig) => {
      try {
        if (process.platform !== "win32" && child.pid) process.kill(-child.pid, sig);
        else child.kill(sig);
      } catch {
        // already gone
      }
    };
    const stop = () => {
      kill("SIGTERM");
      setTimeout(() => kill("SIGKILL"), 5000).unref();
    };
    timer = setTimeout(() => {
      done.timedOut = true;
      stop();
    }, timeoutMs);
    onAbort = () => {
      done.aborted = String(signal?.reason ?? "aborted");
      stop();
    };
    if (signal?.aborted) onAbort();
    else signal?.addEventListener("abort", onAbort, { once: true });
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (c) => {
      if (done.stdout.length < maxChars) done.stdout += c;
      if (done.stdout.length > maxChars) {
        done.stdout = done.stdout.slice(0, maxChars);
        done.truncated = true;
      }
    });
    child.stderr.on("data", (c) => {
      done.stderr = (done.stderr + c).slice(-STDERR_TAIL);
    });
    child.on("error", (e) => {
      done.error = e.message;
      // It never started (ENOENT, EACCES): no close follows.
      if (!child.pid) finish();
    });
    child.on("close", (code, sig) => finish({ code, signal: sig }));
  });
}
