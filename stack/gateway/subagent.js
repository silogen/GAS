// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The governed `delegate` tool (GAS_DELEGATE=on): the model hands a task to a
// subagent, which runs in a harness of its own against a gateway of its own,
// on a lease the broker minted under the delegating turn. This module holds
// what needs none of the gateway's state: the configuration, the env of the
// subagent's gateway and of its harness, running the harness, and what the
// result says about the files the subagent changed.

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { subagentLimits } from "../shared/subagent_limits.js";
import { DEFAULT_CHANGES_BYTES } from "./tool_plane/workspace_changes.js";

export const DEFAULT_HARNESS = fileURLToPath(new URL("../scripts/subagent_claude.sh", import.meta.url));
const DEFAULT_TIMEOUT_MS = 10 * 60 * 1000;
const DEFAULT_ANSWER_CHARS = 64 * 1024;
const STDERR_TAIL = 8 * 1024;
/** A subagent's own subagent is not started with less time than this. */
export const MIN_SUBAGENT_MS = 2000;
/** A subagent's lease expires this long after its deadline: a subagent is
 *  revoked when it ends, so its expiry only matters if its gateway died. */
export const SUBAGENT_LEASE_GRACE_SEC = 60;

const positiveInt = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

/**
 * GAS_DELEGATE (off|on), GAS_DELEGATE_HARNESS (the executable a subagent runs
 * in, or a .js/.mjs file run under this Node; default
 * scripts/subagent_claude.sh), GAS_DELEGATE_TIMEOUT_MS (default 10 min),
 * GAS_DELEGATE_ANSWER_CHARS (how much of its answer comes back; default 64 KiB),
 * GAS_DELEGATE_CHANGES_BYTES (how much of the files it changed come back;
 * default 64 MiB), and the limits of shared/subagent_limits.js. A subagent's
 * own gateway also has GAS_SUBAGENT_DEPTH (its level, 1 under a top-level
 * turn), GAS_DELEGATE_DEADLINE (epoch ms when it is stopped) and
 * GAS_SUBAGENT_ROOT_SESSION, and offers delegate while its level is under
 * GAS_DELEGATE_DEPTH.
 */
export function delegationConfig(env = {}) {
  const mode = String(env.GAS_DELEGATE ?? "").trim() || "off";
  if (mode !== "off" && mode !== "on") throw new Error(`GAS_DELEGATE must be off|on, got ${mode}`);
  const depth = positiveInt(env.GAS_SUBAGENT_DEPTH, 0);
  const limits = subagentLimits(env);
  return {
    enabled: mode === "on",
    offered: mode === "on" && depth < limits.depth,
    harness: String(env.GAS_DELEGATE_HARNESS ?? "").trim() || DEFAULT_HARNESS,
    timeoutMs: positiveInt(env.GAS_DELEGATE_TIMEOUT_MS, DEFAULT_TIMEOUT_MS),
    answerChars: positiveInt(env.GAS_DELEGATE_ANSWER_CHARS, DEFAULT_ANSWER_CHARS),
    changesBytes: positiveInt(env.GAS_DELEGATE_CHANGES_BYTES, DEFAULT_CHANGES_BYTES),
    depth,
    limits,
    deadline: positiveInt(env.GAS_DELEGATE_DEADLINE, null),
    rootSession: String(env.GAS_SUBAGENT_ROOT_SESSION ?? "").trim() || null,
  };
}

/** How long a subagent started now may run: the configured timeout, within
 *  nine tenths of what is left of this gateway's own deadline less a second,
 *  so the delegating subagent has time to use the answer. Null when that is
 *  under MIN_SUBAGENT_MS. */
export function subagentTimeout(cfg, now = Date.now()) {
  if (!cfg.deadline) return cfg.timeoutMs;
  const left = Math.floor((cfg.deadline - now) * 0.9) - 1000;
  return left >= MIN_SUBAGENT_MS ? Math.min(cfg.timeoutMs, left) : null;
}

// The parent session's own: its identity and lease, its launcher's
// conversation, its listener and token, its session door, the outside MCP
// servers it runs, and the terminal its developer attaches to. A subagent's
// gateway with the door would wait for a start there that never comes, and
// remove the parent's socket when it closed.
const PARENT_ONLY = [
  "AXIS_SESSION",
  "AXIS_PARENT_SESSION",
  "AXIS_LEASE_ID",
  "AXIS_LEASE_EPOCH",
  "AXIS_PARENT_LEASE_ID",
  "AXIS_CAMPAIGN_ID",
  "AXIS_NODE_ID",
  "AXIS_PARENT_NODE_ID",
  "AXIS_ENVELOPE",
  "AXIS_NEW_WORK",
  "AXIS_COMPLETE",
  "GAS_HARNESS_CONVERSATION_ID",
  "GATEWAY_PORT",
  "GATEWAY_MCP_TOKEN",
  "GATEWAY_SESSION_DOOR",
  "GATEWAY_SESSION_DOOR_GID",
  "GAS_MCP_SERVERS",
  "HARNESS_TTY",
  "HARNESS_TTY_ROWS",
  "HARNESS_TTY_COLS",
  "HARNESS_TERM",
  "TRACEPARENT",
];

/** The env of a subagent's gateway: the parent's, without that session's own
 *  fields, presenting the minted lease, at its level and with its deadline,
 *  and naming the delegating session as its parent (DefenseClaw's
 *  parent_session_id). The parent's sampler keeps sampling the node, and the
 *  parent's checkpointer keeps checkpointing the ledger: a second one on the
 *  same ledger would fork the chain the witness holds. It does not stage
 *  (GAS_TURN_STAGING): what it changes comes back to the delegating turn's
 *  inbox/, and only that turn's staging releases into the work.
 *  `traceparent` names the axis.subagent.start span its session links to. */
export function subagentGatewayEnv(env, { session, parentSession, lease, parentLease, envelope, token, depth, deadline, rootSession, traceparent = null }) {
  const out = { ...env };
  for (const key of PARENT_ONLY) delete out[key];
  return {
    ...out,
    ...(traceparent ? { TRACEPARENT: traceparent } : {}),
    AXIS_SESSION: session,
    AXIS_PARENT_SESSION: parentSession,
    AXIS_LEASE_ID: lease,
    AXIS_PARENT_LEASE_ID: parentLease,
    AXIS_ENVELOPE: envelope,
    GATEWAY_MCP_TOKEN: token,
    GAS_SUBAGENT_DEPTH: String(depth),
    GAS_DELEGATE_DEADLINE: String(deadline),
    GAS_SUBAGENT_ROOT_SESSION: rootSession,
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    LEDGER_CHECKPOINTS: "off",
    GAS_TURN_STAGING: "off",
  };
}

const HARNESS_KEEP = ["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "NVM_DIR", "SHELL", "TERM"];

/** The env a subagent's harness runs with: where its gateway is, what it was
 *  asked, its level, whether its gateway offers delegate, and whether it
 *  serves the file tools and install_packages, so the harness's allow list
 *  and GAS's prompt name what it serves. None of the gateway's credentials. */
export function harnessEnv(env, { baseUrl, mcpUrl, token, task, session, lease, depth = 1, canDelegate = false, model = null, fileTools = false, installPackages = false }) {
  const out = {};
  for (const key of HARNESS_KEEP) if (env[key] !== undefined) out[key] = env[key];
  return {
    ...out,
    GAS_FILE_TOOLS: fileTools ? "on" : "off",
    GAS_REGISTRY_HOP: installPackages ? "on" : "off",
    GAS_SUBAGENT_BASE_URL: baseUrl,
    GAS_SUBAGENT_MCP_URL: mcpUrl,
    GAS_SUBAGENT_MCP_TOKEN: token,
    GAS_SUBAGENT_TASK: task,
    GAS_SUBAGENT_SESSION: session,
    GAS_SUBAGENT_LEASE: lease,
    GAS_SUBAGENT_DEPTH: String(depth),
    GAS_SUBAGENT_CAN_DELEGATE: canDelegate ? "on" : "off",
    ...(model ? { GAS_SUBAGENT_MODEL: model } : {}),
  };
}

const LISTED = 20;
const shellQuote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

/** What a delegate result says about the files the subagent changed
 *  (workspace_changes.js) and how to take them. */
export function describeChanges(changes, delivered, changedHere = []) {
  const all = changes
    ? [
        ...changes.added.map((p) => `${p} (added)`),
        ...changes.modified.map((p) => `${p} (modified)`),
        ...changes.deleted.map((p) => `${p} (deleted)`),
      ]
    : [];
  if (!all.length) return "It changed no files.";
  const more = (n) => (n > LISTED ? `, and ${n - LISTED} more` : "");
  const parts = [`It changed ${all.length} file(s) in its own workspace: ${all.slice(0, LISTED).join(", ")}${more(all.length)}.`];
  if (!delivered) {
    parts.push("They could not be handed over.");
    return parts.join(" ");
  }
  if (!delivered.included) {
    parts.push(`They are too many or too large to hand over (${delivered.files} file(s), ${delivered.bytes} bytes).`);
  } else if (delivered.files) {
    parts.push(`The added and modified files are in ${delivered.dir}/files/. To take them: cp -R ${delivered.dir}/files/. .`);
  }
  if (changes.deleted.length && changes.deleted.length <= LISTED) {
    parts.push(`To delete what it deleted: rm -f -- ${changes.deleted.map(shellQuote).join(" ")}`);
  }
  parts.push(`${delivered.dir}/CHANGES.json lists them all.`);
  if (changedHere.length) {
    parts.push(
      `This turn has changed ${changedHere.slice(0, LISTED).join(", ")}${more(changedHere.length)} too since the sub-agent started: ` +
        "compare before taking those.",
    );
  }
  return parts.join(" ");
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
