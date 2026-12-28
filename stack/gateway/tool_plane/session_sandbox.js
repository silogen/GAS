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
//     released (revoke, stale epoch, unknown lease, turn end, session end),
//     after a named export (`syncLease`, without release), or after every
//     call with SANDBOX_SYNC=each. inbox/ is never synced back: a lease
//     cannot forge its own deliveries.
// Other sessions' leases never enter the sandbox, and only directories of
// leases this session ran are written back.
//
// The helper deletes a sandbox idle for its idle_timeout_ms (30 min by
// default), and with it whatever was not synced. Before that,
// SANDBOX_IDLE_CLOSE_MS (25 min by default; 0 never) after the last call,
// every lease is synced back and the sandbox destroyed; the next call boots
// a new one. A lease that does not sync keeps the sandbox, and the failure is
// recorded; so does session end. Every release records whether the lease's
// directory reached the host.
//
// A sandbox that cannot be created or refuses (not_enforcing), and any other
// failure, fails the call closed with an AXIS-stamped refusal, which
// classifies as sandbox_error. Calls run one at a time: the leases share the
// sandbox's tool uid.
//
// SANDBOX_PROFILE=high_assurance (see sandboxProfile) also refuses a sandbox
// whose backend is weaker than a microVM or that does not report AXIS
// enforcing, and never falls back to host AXIS.
//
// A launch that listed GAS's skill set at /skills (the launch record,
// shared/skills.js) refuses a sandbox whose read-only skills drive is not
// that set (handle image.skills_digest): the model would read files nobody
// screened for this launch, or find none. A launch that listed the developer's
// own skills (shared/developer_skills.js) sends the set it staged with the
// create request, and refuses a sandbox whose drive does not show that set
// at /skills/.developer (handle image.developer_skills_digest).

import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import { ulimitPrefix } from "./axis.js";
import { GUEST_HARNESS_HOME, GUEST_PROJECT_PATH } from "./native_files.js";
import { axisMode as configuredMode, executionMode, isProduction } from "../../shared/gas_profile.js";
import { harnessLaunchFromEnv as launchRecordFromEnv } from "../../shared/harness_launch.js";
import { SESSION_VM_DEVELOPER_SKILLS, readStagedSet, skillSetSpec } from "../../shared/developer_skills.js";
import { SESSION_VM_SKILLS } from "../../shared/skills.js";
import { safeLeaseId } from "../../shared/state_namespace.js";
import { ENVELOPE, verifyEnvelopePolicyDigest } from "../../shared/envelope_policy.js";
import {
  checkExecution,
  createSessionSandbox,
  execArgv,
  execDigest,
  harnessDigest,
  SandboxError,
} from "../../isolation_sandbox/client/isolation_sandbox.js";

export const SANDBOX_REFUSED_CODE = 125;
/** Pack-walk refusals the gateway stamps as block_reason, not a tar error. */
export const PACK_BLOCK_REASONS = new Set(["export_escape", "export_symlink", "export_too_many"]);
/** Refusals after which the lease can never run again: release it. */
export const RELEASE_ON = new Set([
  "lease_revoked",
  "dependency_not_active",
  "dependency_limit",
  "authority_changed",
  "row_withdrawn",
  "lease_expired",
  "lease_completed",
  "stale_epoch",
  "unknown_lease",
]);
/** The refusals after which a lease never runs again. A stale epoch is not
 *  one: the lease stays ACTIVE, and runs again once it is granted anew. */
export const LEASE_ENDED_ON = new Set([...RELEASE_ON].filter((reason) => reason !== "stale_epoch"));

export function packBlockReason(error) {
  const text = `${error?.kind || ""} ${error?.message || ""}`;
  for (const reason of PACK_BLOCK_REASONS) {
    if (text.includes(reason)) return reason;
  }
  return null;
}

const HOST_AUTHORITATIVE = ["inbox"];
const DEAD_KINDS = new Set(["unavailable", "not_found"]);
/** Five minutes before the helper's default idle_timeout_ms. */
export const DEFAULT_IDLE_CLOSE_MS = 25 * 60 * 1000;

/** SANDBOX_IDLE_CLOSE_MS: unset is the default, 0 never closes. */
export function idleCloseMsFromEnv(env) {
  const raw = String(env.SANDBOX_IDLE_CLOSE_MS ?? "").trim();
  if (!raw) return DEFAULT_IDLE_CLOSE_MS;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 0 ? n : DEFAULT_IDLE_CLOSE_MS;
}

function syncError(e) {
  return packBlockReason(e) || e?.message || "sync_failed";
}

/** Holds `<lease id>` from a lease's first import into a session sandbox
 *  until its directory came back. While it does, the host copy may be behind
 *  the sandbox's, even once that sandbox, or the gateway, is gone. Beside
 *  the state root, so no sandbox sees it. */
export function inSandboxDir(stateRoot) {
  return `${resolve(stateRoot)}.in-sandbox`;
}

/** Whether `leaseId` holds an in-sandbox mark under `stateRoot`. */
export function markedInSandbox(stateRoot, leaseId) {
  const id = safeLeaseId(leaseId);
  return Boolean(id) && existsSync(join(inSandboxDir(stateRoot), id));
}

/** Why a lease whose host copy is behind a lost sandbox does not run. */
export const SANDBOX_LOST = "sandbox_lost";
export const SANDBOX_LOST_TEXT =
  "the sandbox that ran this lease is gone and its latest files never reached the host, so nothing ran";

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
 * value not understood: microVM sandboxes only, nothing else runs. Windows
 * has no host AXIS, so it is always high_assurance. microvmBackend is the one
 * backend high_assurance accepts: OpenVMM on Windows, Firecracker elsewhere.
 */
export function sandboxProfile(env, platform = process.platform) {
  executionMode(env, platform);
  const value = env.SANDBOX_PROFILE || "standard";
  if (platform === "win32") {
    return { name: "high_assurance", requireAssurance: "high", microvmBackend: "openvmm", hostFallback: false };
  }
  if (value === "standard") return { name: value, requireAssurance: null, hostFallback: true };
  return {
    name: "high_assurance", requireAssurance: "high", microvmBackend: "firecracker", hostFallback: false, requested: value,
  };
}

/**
 * Why a sandbox cannot serve a launch that listed the skill set `required`
 * ({ digest, root }), given the set its drive holds (`shown`, the handle's
 * image.skills_digest); null when it can. The model was told where the set
 * is, so the sandbox must show exactly that set there.
 */
export function skillsMismatch(required, shown) {
  if (required.root !== SESSION_VM_SKILLS) {
    return `the launch listed the skill set at ${required.root ?? "no path"}, which the session sandbox does not show`;
  }
  if (!shown) return `the session sandbox has no skill set; the launch listed ${required.digest} at ${SESSION_VM_SKILLS}`;
  if (String(shown).toLowerCase() !== String(required.digest ?? "").toLowerCase()) {
    return `the session sandbox shows skill set ${shown}, not ${required.digest}, the one the launch screened`;
  }
  return null;
}

/**
 * Why a sandbox cannot serve a launch that listed the developer's skill set
 * `required` ({ digest, root }), given the handle's image (its
 * developer_skills_digest, or developer_skills_refused); null when it can.
 */
export function developerSkillsMismatch(required, image) {
  if (required.root !== SESSION_VM_DEVELOPER_SKILLS) {
    return `the launch listed the developer's skills at ${required.root ?? "no path"}, which the session sandbox does not show`;
  }
  const shown = image?.developer_skills_digest;
  if (!shown) {
    const why = image?.developer_skills_refused ? `: ${String(image.developer_skills_refused).slice(0, 300)}` : "";
    return `the session sandbox has no developer skill set${why}; the launch listed ${required.digest} at ${SESSION_VM_DEVELOPER_SKILLS}`;
  }
  if (String(shown).toLowerCase() !== String(required.digest ?? "").toLowerCase()) {
    return `the session sandbox shows developer skill set ${shown}, not ${required.digest}, the one the launch screened`;
  }
  return null;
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

/** What the session sandbox hands `bash -c` for `command`. AXIS_ULIMIT_NPROC
 *  is sized from the host's processes, above the guest's hard limit: bash
 *  would refuse it and say so on every call. The lease's call cgroup caps
 *  the call's tasks here. */
export function sandboxCommand(command, env = process.env) {
  return ulimitPrefix({ ...env, AXIS_ULIMIT_NPROC: "" }) + command;
}

/** execDigest of the argv the session sandbox runs for `command`: what a
 *  receipt bound to that command redeems for. */
export function sandboxArgvDigest(command, env = process.env) {
  return execDigest(execArgv(sandboxCommand(command, env)));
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
 *  include the state root, unless SANDBOX_TREE_BIN (the helper binary) makes
 *  this process read and write the state root itself: a helper under its own
 *  account cannot open it. */
export function envFlagOn(value) {
  return /^(1|true|on|yes)$/i.test(String(value || "").trim());
}

/** Why a gateway started with `env` would refuse to start: what HARNESS_IN_VM=1
 *  needs and does not have. Empty with HARNESS_IN_VM=0 (the harness on the
 *  host). An unset HARNESS_IN_VM or GATEWAY_CHANNEL is on, as the gateway's
 *  product defaults make it. The gateway's start and install_service_accounts.sh
 *  (scripts/harness_env_check.mjs) both ask this. */
export function harnessStartReasons(env = process.env) {
  const flag = (v) => String(v || "").trim();
  if (/^(0|false|off|no)$/i.test(flag(env.HARNESS_IN_VM))) return [];
  const reasons = [];
  if (flag(env.GATEWAY_CHANNEL) && !envFlagOn(env.GATEWAY_CHANNEL) && !flag(env.GATEWAY_PIPE)) {
    reasons.push("HARNESS_IN_VM=1 needs GATEWAY_CHANNEL=1 (GATEWAY_PIPE on Windows)");
  }
  if (!flag(env.SANDBOX_SOCKET)) reasons.push("HARNESS_IN_VM=1 needs SANDBOX_SOCKET, a session microVM helper");
  for (const check of [channelGidFromEnv, harnessLaunchFromEnv]) {
    try {
      check(env);
    } catch (e) {
      reasons.push(e.message);
    }
  }
  return reasons;
}

const NATIVE_TOOLS = ["Read", "Edit", "Write", "Bash"];

/** Why a gateway started with `env` would refuse GAS_NATIVE_FILE_TOOLS=staged:
 *  Claude Code's own Read, Edit and Write run only on its view in a session
 *  microVM, in its own interface (where rewind and the diff view are), and
 *  its Bash only as GAS runs it, with every other native tool stripped,
 *  launched with the flags that keep a
 *  project's hooks, settings and MCP servers out (Phase 0, batch C). Empty
 *  when the setting is off. */
export function nativeFileToolsStartReasons(env = process.env) {
  const mode = String(env.GAS_NATIVE_FILE_TOOLS ?? "").trim() || "off";
  if (mode === "off") return [];
  if (mode !== "staged") return [`GAS_NATIVE_FILE_TOOLS must be off or staged, got ${mode}`];
  const reasons = [];
  const needs = (what) => reasons.push(`GAS_NATIVE_FILE_TOOLS=staged needs ${what}`);
  if (/^(0|false|off|no)$/i.test(String(env.HARNESS_IN_VM ?? "").trim())) needs("HARNESS_IN_VM=1: the harness works on its view in the session VM");
  if (!envFlagOn(env.HARNESS_TTY)) needs("HARNESS_TTY=1: rewind and the diff view are only in Claude Code's own interface");
  const harness = String(env.GAS_HARNESS ?? "").trim() || "claude-code";
  if (harness !== "claude-code") needs(`GAS_HARNESS=claude-code: Read, Edit and Write are Claude Code's own tools (GAS_HARNESS is ${harness})`);
  const profile = sandboxProfile(env);
  if (profile.requireAssurance !== "high" || profile.microvmBackend !== "firecracker") {
    needs("SANDBOX_PROFILE=high_assurance on Firecracker: the container backend runs on the host's kernel");
  }
  if (!String(env.SANDBOX_SOCKET ?? "").trim()) needs("SANDBOX_SOCKET, a session microVM helper with the view drive");
  if (!["strip-all", "refuse"].includes(String(env.GAS_UNGOVERNED_TOOLS ?? "").trim())) {
    needs("GAS_UNGOVERNED_TOOLS=strip-all or refuse: every other native tool, Task among them, stays stripped");
  }
  if (String(env.GAS_RESPONSES_UPSTREAM ?? "").trim()) {
    needs("no GAS_RESPONSES_UPSTREAM: the hold judges native calls in Anthropic messages only");
  }
  const cwd = String(env.HARNESS_CWD ?? "").trim();
  if (cwd && cwd !== GUEST_PROJECT_PATH) needs(`the harness at ${GUEST_PROJECT_PATH}, its view (HARNESS_CWD is ${cwd})`);
  let argv = null;
  try {
    argv = JSON.parse(String(env.HARNESS_ARGV ?? ""));
  } catch {
    argv = null;
  }
  if (Array.isArray(argv)) {
    const listed = (value) => String(value ?? "").split(",").map((s) => s.trim()).filter(Boolean);
    const flags = [];
    // Each flag once: a later occurrence may be the one Claude Code takes.
    const once = (flag) => {
      const values = flagValues(argv, flag);
      if (values.length > 1) flags.push(`${flag} once`);
      return values[0];
    };
    if (argv.includes("--bare")) flags.push("no --bare, which offers no Write");
    if (once("--setting-sources") !== "") flags.push('--setting-sources ""');
    if (!argv.includes("--strict-mcp-config")) flags.push("--strict-mcp-config");
    const tools = listed(once("--tools"));
    if (tools.length !== NATIVE_TOOLS.length || !NATIVE_TOOLS.every((t) => tools.includes(t))) flags.push("--tools Read,Edit,Write,Bash");
    const disallowed = listed(once("--disallowedTools")).filter((t) => NATIVE_TOOLS.includes(t));
    if (disallowed.length) flags.push(`--disallowedTools without ${disallowed.join(", ")}`);
    const settings = once("--settings");
    if (settings !== undefined && !envOnlySettings(settings)) flags.push('--settings with only "env" (no hooks, permissions or other settings)');
    if (flags.length) needs(`a HARNESS_ARGV with ${flags.join(", ")} (axis_guest_claude_tty_argv builds it under the setting)`);
  }
  return reasons;
}

/** Each value `flag` takes in `argv`, as `--flag value` or `--flag=value`. */
function flagValues(argv, flag) {
  const values = [];
  argv.forEach((a, i) => {
    if (a === flag) values.push(argv[i + 1]);
    else if (typeof a === "string" && a.startsWith(`${flag}=`)) values.push(a.slice(flag.length + 1));
  });
  return values;
}

/** A --settings value that is inline JSON holding environment variables and
 *  nothing else: a file path, hooks or permissions would come from outside
 *  what the gate checked. */
function envOnlySettings(value) {
  let parsed;
  try {
    parsed = JSON.parse(String(value ?? ""));
  } catch {
    return false;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return false;
  const keys = Object.keys(parsed);
  if (keys.some((k) => k !== "env")) return false;
  const env = parsed.env ?? {};
  return typeof env === "object" && !Array.isArray(env) && env !== null && Object.values(env).every((v) => typeof v === "string");
}

/** HARNESS_TTY_ROWS and HARNESS_TTY_COLS, each 1..1000: the pty the harness
 *  starts on, until a client attaches and sends its own size. */
function harnessTerminalSize(env) {
  const side = (name, dflt) => {
    const raw = String(env[name] ?? "").trim();
    if (!raw) return dflt;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 1 || n > 1000) throw new Error(`${name} must be a whole number from 1 to 1000, got ${raw}`);
    return n;
  };
  return { rows: side("HARNESS_TTY_ROWS", 40), cols: side("HARNESS_TTY_COLS", 120) };
}

// Claude -p will not send /v1/messages without a key. This is not frontier
// authority: the host gateway stamps FRONTIER_AUTH on escalate.
const GUEST_API_KEY = "sk-ant-guest-proxy";

/** Claude Code's first-run state for its own interface, which the runner
 *  writes before the start if Claude Code has none there yet: onboarding
 *  done, the key it is handed (by its last 20 characters, as Claude Code
 *  keeps it) and the working directory accepted, the gateway's MCP server
 *  approved. */
function firstRunState(cwd, mcp, apiKey) {
  return JSON.stringify({
    hasCompletedOnboarding: true,
    theme: "dark",
    customApiKeyResponses: { approved: [apiKey.slice(-20)], rejected: [] },
    projects: { [cwd]: { hasTrustDialogAccepted: true, ...(mcp ? { enabledMcpjsonServers: ["axis"] } : {}) } },
  });
}

/** GATEWAY_CHANNEL_GID: the group that may connect to the channel's http.sock,
 *  the installed sandbox helper's (gas-channel-socket, which holds gas and
 *  gas-sandbox). Null when unset: the channel directory is the gateway's alone.
 *  Throws on a gid that is not one. */
export function channelGidFromEnv(env = process.env) {
  const raw = String(env.GATEWAY_CHANNEL_GID || "").trim();
  if (!raw) return null;
  if (!/^\d+$/.test(raw)) throw new Error(`GATEWAY_CHANNEL_GID ${raw} is not a gid`);
  return Number(raw);
}

/** Guest harness launch for `HARNESS_IN_VM=1`. `HARNESS_ARGV` is what the VM
 *  starts as uid 10000: the RO-drive `claude` (scripts/tool_gating.env.sh
 *  axis_guest_claude_argv), or a probe the caller names. There is no default;
 *  an unnamed harness is refused, not replaced by a probe. MCP is HTTP to the
 *  same origin; no stdio child. `token` is the session's (the unified gateway
 *  passes its own, however it was set): MCP carries it, and with `modelAuth`
 *  "token" so do the harness's model calls. `HARNESS_TTY=1` starts it detached
 *  on a pty, the harness's own interface, which the sandbox's owner attaches to
 *  (scripts/gas_terminal.mjs, or the session door); a `-p` run has no
 *  interface to attach to. On a terminal Claude Code starts at its prompt:
 *  its first-run state seeded, its IDE auto-connect and its plugin
 *  marketplace's install off. */
export function harnessLaunchFromEnv(env = process.env, { token = String(env.GATEWAY_MCP_TOKEN || "").trim(), modelAuth = "off" } = {}) {
  const raw = String(env.HARNESS_ARGV || "").trim();
  if (!raw) throw new Error("HARNESS_IN_VM=1 needs HARNESS_ARGV, the harness the session VM starts");
  let argv;
  try {
    argv = JSON.parse(raw);
  } catch {
    argv = null;
  }
  if (!Array.isArray(argv) || argv.length === 0 || !argv.every((a) => typeof a === "string")) {
    throw new Error("HARNESS_ARGV must be a JSON array of strings");
  }
  const wait = envFlagOn(env.HARNESS_WAIT);
  const tty = envFlagOn(env.HARNESS_TTY) ? harnessTerminalSize(env) : null;
  if (tty && wait) throw new Error("HARNESS_TTY=1 starts the harness detached, on a terminal: unset HARNESS_WAIT");
  if (tty && argv.some((a) => a === "-p" || a === "--print")) {
    throw new Error("HARNESS_TTY=1 starts the harness's own interface: HARNESS_ARGV must not be a -p run");
  }
  const bypass = (a, i) =>
    /^--(allow-)?dangerously-skip-permissions$/.test(a) ||
    a === "--permission-mode=bypassPermissions" ||
    (a === "--permission-mode" && argv[i + 1] === "bypassPermissions");
  if (tty && argv.some(bypass)) {
    throw new Error("HARNESS_TTY=1: the harness's own interface never runs in bypassPermissions");
  }
  if (tty && String(env.GAS_UNGOVERNED_TOOLS ?? "").trim() !== "refuse") {
    throw new Error(
      "HARNESS_TTY=1 needs GAS_UNGOVERNED_TOOLS=refuse: a person types to the harness's own interface, " +
        "so its model calls stop at a tool the gateway did not offer",
    );
  }
  const mcpJson = token
    ? JSON.stringify({
        mcpServers: {
          axis: {
            type: "http",
            url: "http://127.0.0.1:13400/mcp",
            headers: { Authorization: `Bearer ${token}` },
          },
        },
      })
    : undefined;
  // GAS_NATIVE_FILE_TOOLS=staged: the harness works on its view, at the
  // project path, where the runner mounts it (native_view.js fills it).
  const view = String(env.GAS_NATIVE_FILE_TOOLS ?? "").trim() === "staged";
  const cwd = String(env.HARNESS_CWD || (view ? GUEST_PROJECT_PATH : GUEST_HARNESS_HOME)).trim() || GUEST_HARNESS_HOME;
  // Claude -p will not send /v1/messages without a key. The session's token
  // is the key only when the gateway checks it, since only then does it take
  // the key off before the call goes upstream. The stand-in is not frontier
  // authority: the host gateway stamps FRONTIER_AUTH on escalate.
  const apiKey = modelAuth === "token" && token ? token : GUEST_API_KEY;
  return {
    argv,
    wait,
    timeoutMs: wait ? Number(env.HARNESS_TIMEOUT_MS || 30_000) : 0,
    cwd,
    env: {
      ANTHROPIC_BASE_URL: "http://127.0.0.1:13400",
      ANTHROPIC_API_KEY: apiKey,
      CLAUDE_CONFIG_DIR: `${GUEST_HARNESS_HOME}/.claude`,
      HOME: GUEST_HARNESS_HOME,
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      DISABLE_AUTOUPDATER: "1",
      CLAUDE_CODE_DISABLE_TERMINAL_TITLE: "1",
      // CI tells a CLI nobody is at the keyboard, which is so only without a
      // terminal. The three Claude Code settings are for its interface alone,
      // and a runner before them refuses them. Its install checks look for a
      // native install in ~/.local, which the session VM never has.
      ...(tty
        ? {
            TERM: String(env.HARNESS_TERM || "").trim() || "xterm-256color",
            COLORTERM: "truecolor",
            CLAUDE_CODE_AUTO_CONNECT_IDE: "false",
            CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL: "1",
            DISABLE_INSTALLATION_CHECKS: "1",
          }
        : { CI: "1" }),
      // Its PATH check runs even so, until ~/.local/bin is on PATH. Last, and
      // inert: /home/harness is noexec, and the harness can start no process.
      PATH: `/harness/bin:/usr/local/bin:/usr/bin:/bin${tty ? `:${GUEST_HARNESS_HOME}/.local/bin` : ""}`,
    },
    mcpJson,
    ...(view ? { view: true } : {}),
    ...(tty ? { tty, claudeJson: firstRunState(cwd, Boolean(mcpJson), apiKey) } : {}),
  };
}

export function sessionSandboxFromEnv(env, { sessionId, stateRoot, log, onRelease, onSyncFailed, onViewCopyBack, onSynced, authorizeHarness = null, harnessToken, modelAuth, harness = true }) {
  const axisMode = executionMode(env);
  const profile = sandboxProfile(env);
  if (profile.requested && profile.requested !== "high_assurance") {
    log(`unknown SANDBOX_PROFILE=${profile.requested}; using high_assurance`);
  }
  if (!profile.hostFallback && !env.SANDBOX_SOCKET) {
    log("SANDBOX_PROFILE=high_assurance without SANDBOX_SOCKET: every run is refused");
  }
  // harness: false for a session that only runs calls (the start gate's
  // policy probe), whatever HARNESS_IN_VM says; it has no receipt for one.
  const harnessInVm = harness && envFlagOn(env.HARNESS_IN_VM);
  const record = launchRecordFromEnv(env);
  const skills = record?.skills;
  const developer = record?.developer_skills;
  // Under staged a native Bash runs only on its receipt: a helper that does
  // not redeem it never checks the command's exec_digest.
  const staged = String(env.GAS_NATIVE_FILE_TOOLS ?? "").trim() === "staged";
  const executor = env.SANDBOX_SOCKET
    ? new SessionSandboxExecutor({
        axisMode,
        create: (options) => createSessionSandbox({ ...options, env }),
        socketPath: env.SANDBOX_SOCKET,
        sessionId,
        stateRoot,
        treeBin: String(env.SANDBOX_TREE_BIN || "").trim() || null,
        syncEach: env.SANDBOX_SYNC === "each",
        floorPolicyPath: readOnlyPolicyPath(env),
        requireAssurance: profile.requireAssurance,
        microvmBackend: profile.microvmBackend,
        idleCloseMs: idleCloseMsFromEnv(env),
        requireReceipts: isProduction(env) || staged || axisMode !== "per_call",
        requireSkills: skills?.state === "loaded" ? { digest: skills.digest ?? null, root: skills.root ?? null } : null,
        requireDeveloperSkills:
          developer?.state === "loaded" ? { digest: developer.digest ?? null, root: developer.root ?? null, dir: developer.dir ?? null } : null,
        log,
        onRelease,
        onSyncFailed,
        onViewCopyBack,
        onSynced,
        stablePath: staged,
        harnessInVm,
        harnessLaunch: harnessInVm ? harnessLaunchFromEnv(env, { token: harnessToken, modelAuth }) : null,
        authorizeHarness,
      })
    : null;
  return Object.freeze({ profile, executor, axisMode });
}

/** Where an admitted command runs: the session sandbox, a refusal (no
 *  verified policy for the lease, limits that cannot be read, or
 *  high_assurance without a helper), or `host()` (host AXIS). `limits` is
 *  leaseLimitsFor's answer for the call (lease_cgroups.js): its values go to
 *  the session sandbox with the call, and `host` applies them. `receipt` is
 *  the broker's for this call; a helper configured with a broker redeems it
 *  before it execs. */
export function routeExec({ profile, executor, axisMode = configuredMode() }, { command, cwd, lease, policyPath, limits = null, receipt = null, timeoutMs = null, host, signal }) {
  if ((axisMode !== "per_call" && (!executor || profile.hostFallback || profile.microvmBackend !== "firecracker"))
      || (executor && executor.axisMode !== axisMode)
      || (Object.hasOwn(process.env, "GAS_EXPERIMENTAL_AXIS_MODE") && configuredMode() !== axisMode)) {
    return Promise.resolve(refusedResult("axis_mode", "AXIS mode does not match the session sandbox"));
  }
  if (!policyPath) {
    return Promise.resolve(
      refusedResult("policy_unavailable", "no AXIS policy for this lease matches its pin"),
    );
  }
  if (limits?.refused) return Promise.resolve(limits.refused);
  if (executor) {
    return executor.exec({ command, workspace: cwd, lease, policyPath, limits: limits?.values ?? null, receipt, signal, ...(timeoutMs ? { timeoutMs } : {}) });
  }
  if (!profile.hostFallback) {
    return Promise.resolve(
      refusedResult("no_sandbox", "SANDBOX_PROFILE=high_assurance needs SANDBOX_SOCKET"),
    );
  }
  return host();
}

export class SessionSandboxExecutor {
  #axisMode;
  // These outlive a lost VM. A fresh sandbox may serve a *different*
  // lease but cannot recreate the same persistent supervisor.
  #released = new Set();
  #poisoned = new Map();

  get axisMode() {
    return this.#axisMode;
  }

  /**
   * @param {{ socketPath: string, sessionId: string, stateRoot: string,
   *   treeBin?: string | null, syncEach?: boolean, create?: typeof createSessionSandbox,
   *   readPolicy?: (path: string) => string, log?: (...a: unknown[]) => void,
   *   requireAssurance?: string | null, microvmBackend?: string, idleCloseMs?: number,
   *   requireReceipts?: boolean,
   *   onRelease?: (r: { leaseId: string, sandboxId: string, backend: string, assurance: string,
   *     reason: string, synced: any, syncError: string | null }) => void,
   *   onSyncFailed?: (r: { leaseId: string, sandboxId: string, backend: string, assurance: string,
   *     reason: string, syncError: string }) => void,
   *   onViewCopyBack?: (r: { leaseId: string, copy: object }) => void,
   *   onSynced?: (r: { leaseId: string, dir: string, skipped: string[] }) => void }} opts
   *   synced is the helper's sync-back result, null when the directory did not
   *   reach the host; syncError then says why. requireReceipts refuses a helper
   *   that does not redeem receipts with the broker. authorizeHarness(digest)
   *   asks the broker for the harness receipt ({ ok, reason, command_id }).
   *   onViewCopyBack gets what a call on the view's lease changed, copied
   *   into the view (fillView). onSynced gets each sync-back that reached the
   *   host, with the directory it wrote and what it left in the sandbox. stablePath runs every call with its lease at
   *   /work/project, where the harness sees its view
   *   (GAS_NATIVE_FILE_TOOLS=staged), so a path and a traceback name the
   *   file the harness edits.
   *   requireSkills ({ digest, root }, the skill set the launch listed)
   *   refuses a sandbox that does not show that set at /skills, before any
   *   harness starts in it. requireDeveloperSkills ({ digest, root, dir },
   *   the developer's set the launch listed and where it staged it) sends
   *   that set with the create request, and refuses a sandbox that does not
   *   show it.
   */
  constructor({
    socketPath,
    axisMode = executionMode(),
    sessionId,
    stateRoot,
    treeBin = null,
    syncEach = false,
    floorPolicyPath = null,
    create = createSessionSandbox,
    readPolicy = (path) => readFileSync(path, "utf8"),
    log = () => {},
    requireAssurance = null,
    microvmBackend = "firecracker",
    idleCloseMs = 0,
    requireReceipts = false,
    requireSkills = null,
    requireDeveloperSkills = null,
    onRelease = () => {},
    onSyncFailed = () => {},
    onViewCopyBack = () => {},
    onSynced = () => {},
    stablePath = false,
    harnessInVm = false,
    harnessLaunch = null,
    authorizeHarness = null,
  }) {
    if (axisMode !== "per_call" && (!["none", "per_lease"].includes(axisMode) || !socketPath
        || process.platform !== "linux" || requireAssurance !== "high" || microvmBackend !== "firecracker"
        || !requireReceipts || harnessLaunch?.view || (syncEach && axisMode === "per_lease"))) {
      throw new SandboxError("axis_mode", "invalid AXIS mode or missing high-assurance Firecracker controls");
    }
    this.#axisMode = axisMode;
    this.socketPath = socketPath;
    this.sessionId = sessionId;
    this.stateRoot = resolve(stateRoot);
    this.treeBin = treeBin;
    this.syncEach = syncEach;
    this.floorPolicyPath = floorPolicyPath;
    this.create = create;
    this.readPolicy = readPolicy;
    this.log = log;
    this.requireAssurance = requireAssurance;
    this.microvmBackend = microvmBackend;
    this.idleCloseMs = idleCloseMs;
    this.requireReceipts = requireReceipts;
    this.requireSkills = requireSkills;
    this.requireDeveloperSkills = requireDeveloperSkills;
    this.onRelease = onRelease;
    this.onSyncFailed = onSyncFailed;
    this.onViewCopyBack = onViewCopyBack;
    this.onSynced = onSynced;
    this.stablePath = stablePath;
    this.harnessInVm = harnessInVm;
    this.harnessLaunch = harnessLaunch;
    this.authorizeHarness = authorizeHarness;
    /** @type {Promise<any> | null} */
    this.ready = null;
    /** @type {Map<string, { dir: string, inboxSeen: string }>} leases imported into the sandbox */
    this.leases = new Map();
    /** @type {Map<string, string>} released leases whose sync-back failed: lease id → dir */
    this.unsynced = new Map();
    /** The lease the view was last filled from, while it is in the sandbox. */
    this.viewLeaseId = null;
    this.turn = Promise.resolve();
    this.closing = false;
    this.lastActivity = Date.now();
    this.idleTimer = null;
    /** @type {Map<string, string>} running services: service id → the lease it runs from */
    this.services = new Map();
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
  exec({ command, workspace, lease, policyPath = null, limits = null, receipt = null, timeoutMs = 120_000, env = process.env, signal }) {
    const dir = this.#leaseDir(lease, workspace);
    if (!dir) {
      return Promise.resolve(
        refusedResult("no_lease_workspace", "the session sandbox needs the lease's directory"),
      );
    }
    if (this.closing) return Promise.resolve(refusedResult("closing", "the session is ending"));
    if (Object.hasOwn(env, "GAS_EXPERIMENTAL_AXIS_MODE") && configuredMode(env) !== this.axisMode) {
      return Promise.resolve(refusedResult("axis_mode", "requested mode differs from startup"));
    }
    if (this.axisMode !== "per_call" && (!receipt?.command_id || !limits
        || !Number.isSafeInteger(limits.tasks) || limits.tasks <= 0 || !Number.isSafeInteger(limits.memory_mb)
        || limits.memory_mb <= 0 || !Number.isFinite(limits.cpus) || limits.cpus < 0.01)) {
      return Promise.resolve(refusedResult("axis_mode", "a broker receipt and lease limits are required"));
    }
    const policy = this.#policyText(policyPath);
    if (policy === null) {
      return Promise.resolve(
        refusedResult("policy_unavailable", `no readable AXIS policy (${policyPath ?? "none"}, ReadOnly floor)`),
      );
    }
    const startedAt = Date.now();
    return this.#serial(() =>
      this.#run({ leaseId: lease.lease_id, dir, command, policy, limits: callLimits(limits), receipt, timeoutMs, env, startedAt, signal }),
    );
  }

  /** The lease's policy text, else the ReadOnly floor's, else null. */
  #policyText(policyPath) {
    for (const path of this.axisMode === "per_call" ? [policyPath, this.floorPolicyPath] : [policyPath]) {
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

  async #run({ leaseId, dir, command, policy, limits, receipt, timeoutMs, env, startedAt, signal }) {
    if (this.#poisoned.has(leaseId)) {
      const poisonReason = this.#poisoned.get(leaseId);
      return { ...refusedResult("lease_poisoned", poisonReason), poisonReason };
    }
    if (this.#released.has(leaseId)) return refusedResult("lease_released", "lease supervisor already released");
    const sandboxStarts = this.ready ? 0 : 1;
    let sandbox;
    try {
      sandbox = await this.#sandbox();
    } catch (e) {
      // Nothing booted; the next call tries again.
      this.ready = null;
      this.log(`session sandbox not created: ${e.message}`);
      return refusedResult(errorKind(e), e.message);
    }
    if (!this.leases.has(leaseId) && !this.unsynced.has(leaseId) && this.#held(leaseId)) {
      return refusedResult(
        SANDBOX_LOST,
        SANDBOX_LOST_TEXT,
      );
    }
    let result;
    try {
      await this.#bringIn(sandbox, leaseId, dir);
      result = await sandbox.exec({
        leaseId,
        axisMode: this.axisMode,
        command: sandboxCommand(command, env),
        cwd: dir,
        policy,
        limits,
        timeoutMs,
        signal,
        ...(this.stablePath ? { stablePath: true } : {}),
        ...(receipt?.command_id ? { receipt: receipt.command_id } : {}),
      });
      checkExecution(result.execution, { mode: this.axisMode, leaseId, policy, enforcing: sandbox.bindInfo().enforcing, degraded: result.degraded });
    } catch (e) {
      if (e.kind === "protocol" || /lease poisoned/i.test(e.message)
          || (this.axisMode === "per_lease" && (DEAD_KINDS.has(e.kind) || e.kind === "timeout"))) {
        this.#poisoned.set(leaseId, e.message);
      }
      if (DEAD_KINDS.has(e.kind)) await this.#lost(sandbox);
      this.log(`session sandbox refused ${leaseId}: ${e.message}`);
      return {
        ...refusedResult(errorKind(e), e.message), durationMs: Date.now() - startedAt, sandboxStarts,
        requestedAxisMode: this.axisMode, effectiveAxisMode: this.#info(sandbox).axis_mode,
        poisonReason: this.#poisoned.get(leaseId), executionUnknown: true,
      };
    }
    if (leaseId === this.viewLeaseId) await this.#copyBack(sandbox, leaseId, dir);
    if (this.syncEach) {
      const { error, durationMs } = await this.#syncBack(sandbox, leaseId, dir);
      if (error) {
        this.#emitSyncFailed(sandbox, leaseId, "each", error, durationMs);
        if (this.#poisoned.has(leaseId)) {
          result = { ...result, ...refusedResult("lease_poisoned", error), poisonReason: error };
        }
      }
    }
    const info = this.#info(sandbox);
    return {
      ...result,
      sandboxStarts,
      requestedAxisMode: this.axisMode,
      effectiveAxisMode: info.axis_mode,
      durationMs: Date.now() - startedAt,
      sandboxId: info.sandbox_id ?? sandbox.handle?.sandbox_id ?? null,
      sandboxBackend: info.backend ?? null,
      sandboxAssurance: info.assurance ?? null,
    };
  }

  /** Imports the lease's directory on its first call, and its inbox/ again
   *  whenever it changed on the host. A released lease whose sync-back
   *  failed keeps its sandbox copy, which has work the host copy lacks. */
  async #bringIn(sandbox, leaseId, dir) {
    const inbox = treeFingerprint(join(this.stateRoot, dir, "inbox"));
    const seen = this.leases.get(leaseId);
    if (!seen && this.unsynced.has(leaseId)) {
      // Until the inbox is in, the lease stays unsynced, so a failure here
      // neither loses track of its sandbox copy nor lets close() destroy it.
      await sandbox.importPath(`${dir}/inbox`);
      this.unsynced.delete(leaseId);
      this.leases.set(leaseId, { dir, inboxSeen: inbox });
    } else if (!seen) {
      const heldBefore = this.#held(leaseId);
      this.#hold(leaseId);
      try {
        await sandbox.importPath(dir);
      } catch (e) {
        // No command has run: the host copy is still the lease's only copy,
        // so a transient failure must not leave a mark that reads as a lost
        // sandbox. A mark an earlier sandbox left stays: its copy may be ahead.
        if (!heldBefore) this.#handBack(leaseId);
        throw e;
      }
      this.leases.set(leaseId, { dir, inboxSeen: inbox });
    } else if (inbox !== seen.inboxSeen) {
      await sandbox.importPath(`${dir}/inbox`);
      seen.inboxSeen = inbox;
    }
  }

  /** The sandbox whose harness runs on a terminal, once it has started; null
   *  when the harness runs without one. */
  async terminalSandbox() {
    if (this.closing || !this.harnessInVm || !this.harnessLaunch?.tty) return null;
    return (await this.#sandbox())?.handle?.sandbox_id ?? null;
  }

  /**
   * Starts a service from `lease`'s directory (`workspace`) in the session
   * sandbox, under the policy file `policyPath`, which must be readable: a
   * service never falls back to the floor. `receipt` is the broker's. Resolves
   * { ok: true, report } or { ok: false, kind, message }.
   */
  startService({ serviceId, lease, workspace, command, env = {}, policyPath, limits = null, readyMs, receipt = null }) {
    if (this.axisMode !== "per_call") return Promise.resolve({ ok: false, kind: "axis_mode", message: "no services in this AXIS mode" });
    const startedAt = Date.now();
    const dir = this.#leaseDir(lease, workspace);
    if (!dir) return Promise.resolve({ ok: false, kind: "no_lease_workspace", message: "the service needs its lease's directory" });
    if (this.closing) return Promise.resolve({ ok: false, kind: "closing", message: "the session is ending" });
    let policy = null;
    try {
      policy = policyPath ? this.readPolicy(policyPath) : null;
    } catch (e) {
      this.log(`cannot read AXIS policy ${policyPath}: ${e.message}`);
    }
    if (!policy) return Promise.resolve({ ok: false, kind: "policy_unavailable", message: "the lease's AXIS policy is not readable" });
    return this.#serial(async () => {
      let sandbox;
      const sandboxStarts = this.ready ? 0 : 1;
      try {
        sandbox = await this.#sandbox();
        if (!this.leases.has(lease.lease_id) && !this.unsynced.has(lease.lease_id) && this.#held(lease.lease_id)) {
          return { ok: false, kind: SANDBOX_LOST, message: SANDBOX_LOST_TEXT };
        }
        await this.#bringIn(sandbox, lease.lease_id, dir);
        const report = await sandbox.startService({
          serviceId,
          lease: dir,
          argv: execArgv(command),
          env,
          policy,
          limits: callLimits(limits),
          readyMs,
          ...(receipt?.command_id ? { receipt: receipt.command_id } : {}),
        });
        this.services.set(serviceId, lease.lease_id);
        return { ok: true, report, effectiveAxisMode: sandbox.bindInfo().axis_mode, sandboxStarts, durationMs: Date.now() - startedAt };
      } catch (e) {
        if (sandbox && DEAD_KINDS.has(e.kind)) await this.#lost(sandbox);
        this.log(`service ${serviceId} not started: ${e.message}`);
        return { ok: false, kind: errorKind(e), message: e.message };
      }
    });
  }

  /** Stops a service, if the sandbox still has it. Not queued behind calls. */
  async stopService(serviceId) {
    if (!this.services.delete(serviceId)) return false;
    const sandbox = this.ready ? await this.ready.catch(() => null) : null;
    if (!sandbox) return false;
    try {
      await sandbox.stopService(serviceId);
      return true;
    } catch (e) {
      this.log(`service ${serviceId} stop: ${e.message}`);
      return false;
    }
  }

  /** One connection to a running service (SessionSandbox.connectService).
   *  Not queued behind calls: a browser's request does not wait for a tool. */
  async connectService(serviceId) {
    if (!this.services.has(serviceId) || !this.ready) throw new SandboxError("not_found", `no service ${serviceId}`);
    const sandbox = await this.ready;
    return sandbox.connectService(serviceId);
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
      if (this.harnessInVm || this.axisMode !== "per_call" || e.kind === "protocol") throw e;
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

  /** Whether this sandbox runs the lease: its directory may be ahead of the host's. */
  holds(leaseId) {
    return this.leases.has(leaseId);
  }

  /** Whether the lease's next call brings its directory in from the host's
   *  copy, which holds nothing sync-back refuses (a .venv). */
  fresh(leaseId) {
    return !this.leases.has(leaseId) && !this.unsynced.has(leaseId) && !this.#held(leaseId);
  }

  /** Syncs back without surrendering GAS's lease. The inner supervisor,
   *  when present, must be released and cannot be started again. */
  syncLease(leaseId) {
    return this.#serial(() => this.#syncLease(leaseId));
  }

  /** `fn(sandbox, dir)` on the session's sandbox and `leaseId`'s directory
   *  in it, in the same one-at-a-time queue as every call: the view's
   *  operations (GAS_NATIVE_FILE_TOOLS=staged; native_view.js) and the
   *  calls that write the lease never overlap. Null while the lease has not
   *  been in the sandbox. */
  view(leaseId, fn) {
    if (this.axisMode !== "per_call") return Promise.reject(new SandboxError("axis_mode", "no view in this AXIS mode"));
    return this.#serial(async () => {
      const seen = this.leases.get(leaseId);
      if (!seen) return null;
      return fn(await this.#sandbox(), seen.dir);
    });
  }

  /** Fills the harness's view from `leaseId`, imported first if this
   *  sandbox has not had it: the view changes where the lease differs. From
   *  then on each call on that lease is copied back into the view, until
   *  the lease leaves the sandbox. Returns the runner's fill report. */
  fillView(leaseId) {
    if (this.axisMode !== "per_call") return Promise.reject(new SandboxError("axis_mode", "no view in this AXIS mode"));
    const dir = safeLeaseId(leaseId);
    if (!dir) return Promise.reject(new SandboxError("invalid_request", "the view needs a lease"));
    if (this.closing) return Promise.reject(new SandboxError("closing", "the session is ending"));
    return this.#serial(async () => {
      const sandbox = await this.#sandbox();
      await this.#bringIn(sandbox, leaseId, dir);
      this.viewLeaseId = null;
      const fill = await sandbox.viewFill({ lease: dir });
      this.viewLeaseId = leaseId;
      return fill;
    });
  }

  /** What a call changed in the view's lease, into the view. A copy that
   *  fails leaves the view behind the lease: an edit made on it then meets
   *  the apply's expected hash, a conflict, never a lost update. */
  async #copyBack(sandbox, leaseId, dir) {
    let copy;
    try {
      copy = await sandbox.viewCopyBack({ lease: dir });
    } catch (e) {
      this.log(`copy back of ${leaseId} into the view failed: ${e.message}`);
      return;
    }
    try {
      this.onViewCopyBack({ leaseId, copy });
    } catch (e) {
      this.log(`copy-back hook for ${leaseId}: ${e.message}`);
    }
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
    const { synced, error, gone, durationMs } = await this.#syncBack(sandbox, leaseId, lease.dir);
    if (synced) {
      return {
        ok: true,
        synced,
        skipped: Array.isArray(synced?.skipped) ? synced.skipped : [],
      };
    }
    if (gone) {
      await this.#lost(sandbox);
      return { ok: false, reason: SANDBOX_LOST };
    }
    if (this.#poisoned.has(leaseId)) this.#emitSyncFailed(sandbox, leaseId, "sync", error, durationMs);
    return { ok: false, reason: error };
  }

  /** Syncs the lease's directory back to the host and stops using it. The
   *  sandbox stays up for the session's other leases. */
  release(leaseId, { reason = "release" } = {}) {
    return this.#serial(() => this.#release(leaseId, reason));
  }

  async #release(leaseId, reason) {
    return (await this.#releaseLease(leaseId, reason)).synced;
  }

  async #releaseLease(leaseId, reason) {
    const lease = this.leases.get(leaseId);
    if (!lease || !this.ready) return { released: false, synced: null, error: null };
    this.leases.delete(leaseId);
    if (this.viewLeaseId === leaseId) this.viewLeaseId = null;
    let sandbox;
    try {
      sandbox = await this.ready;
    } catch {
      return { released: false, synced: null, error: null };
    }
    const { synced, error, gone, durationMs } = await this.#syncBack(sandbox, leaseId, lease.dir);
    if (gone) {
      this.#emitRelease(sandbox, leaseId, SANDBOX_LOST, null, SANDBOX_LOST, durationMs);
      await this.#lost(sandbox);
      return { released: true, synced: null, error: SANDBOX_LOST };
    }
    if (synced) this.#handBack(leaseId);
    else this.unsynced.set(leaseId, lease.dir);
    this.log(`released ${leaseId} from sandbox ${sandbox.handle?.sandbox_id} (${reason})`);
    this.#emitRelease(sandbox, leaseId, reason, synced, error, durationMs);
    return { released: true, synced, error };
  }

  async #syncBack(sandbox, leaseId, dir) {
    const startedAt = Date.now();
    // All exports, including mid-turn, idle and retries, cross this barrier.
    // An ambiguous release is terminal, even if the helper later reconnects.
    if (!this.#poisoned.has(leaseId)) {
      try {
        await sandbox.releaseLease(leaseId);
        if (this.axisMode === "per_lease") this.#released.add(leaseId);
      } catch (error) {
        this.#poisoned.set(leaseId, `lease release failed: ${error.message}`);
      }
    }
    if (this.#poisoned.has(leaseId)) {
      return { synced: null, error: this.#poisoned.get(leaseId), gone: false, dead: false, durationMs: Date.now() - startedAt };
    }
    try {
      const synced = await sandbox.syncBack({ path: dir, keep: HOST_AUTHORITATIVE });
      this.#synced(leaseId, dir, synced);
      return { synced: synced ?? { files: 0, bytes: 0, skipped: [] }, error: null, dead: false, gone: false, durationMs: Date.now() - startedAt };
    } catch (e) {
      this.log(`sync-back of ${leaseId} failed: ${e.message}`);
      // The helper no longer has the sandbox (reaped, or it restarted);
      // unavailable may pass, so the lease waits for a retry instead.
      return { synced: null, error: syncError(e), dead: DEAD_KINDS.has(e.kind), gone: e.kind === "not_found", durationMs: Date.now() - startedAt };
    }
  }

  /** Before another lease copies this lease's directory: releases it with
   *  sync-back if this sandbox ran it. `current` is false when the sandbox
   *  holds work of the lease that did not reach the host. With `keep`, a
   *  lease the sandbox runs is synced back but not released: it may run on. */
  settle(leaseId, { reason = "turn_end", keep = false } = {}) {
    return this.#serial(async () => {
      if (this.leases.has(leaseId) && keep) {
        const synced = await this.#syncLease(leaseId);
        return synced.ok ? { current: true, inSandbox: true } : { current: false, inSandbox: true, error: synced.reason };
      }
      if (this.leases.has(leaseId)) {
        const { synced, error } = await this.#releaseLease(leaseId, reason);
        return synced ? { current: true, inSandbox: true } : { current: false, inSandbox: true, error };
      }
      if (this.unsynced.has(leaseId)) {
        const sandbox = this.ready ? await this.ready.catch(() => null) : null;
        if (sandbox) await this.#retryUnsynced(sandbox, reason, [leaseId]);
        if (this.unsynced.has(leaseId)) return { current: false, inSandbox: true, error: "sync_failed" };
        if (this.#held(leaseId)) return { current: false, inSandbox: true, error: SANDBOX_LOST };
        return { current: true, inSandbox: true };
      }
      if (this.#held(leaseId)) return { current: false, inSandbox: true, error: SANDBOX_LOST };
      return { current: true, inSandbox: false };
    });
  }

  /** Syncs back released leases whose sync-back failed; a success is
   *  recorded as a release, a failure as such. */
  async #retryUnsynced(sandbox, reason, ids = [...this.unsynced.keys()]) {
    for (const leaseId of ids) {
      const dir = this.unsynced.get(leaseId);
      if (!dir) continue;
      const { synced, error, gone, durationMs } = await this.#syncBack(sandbox, leaseId, dir);
      if (gone) {
        await this.#lost(sandbox);
        return;
      }
      if (synced) {
        this.unsynced.delete(leaseId);
        this.#handBack(leaseId);
        this.#emitRelease(sandbox, leaseId, reason, synced, null, durationMs);
      } else {
        this.#emitSyncFailed(sandbox, leaseId, reason, error, durationMs);
      }
    }
  }

  /** Session end: syncs every lease back, then destroys the sandbox. A lease
   *  that did not sync keeps the sandbox for the helper's idle reap, which
   *  exports the workspace before it deletes it. */
  close({ reason = "session_end" } = {}) {
    this.closing = true;
    this.services.clear();
    this.#disarmIdle();
    return this.#serial(async () => {
      const ready = this.ready;
      let sandbox = null;
      if (ready) sandbox = await ready.catch(() => null);
      if (sandbox) await this.#retryUnsynced(sandbox, reason);
      for (const leaseId of [...this.leases.keys()]) await this.#release(leaseId, reason);
      const lost = !this.ready;
      this.ready = null;
      if (!sandbox || lost) return;
      if (this.unsynced.size) {
        this.log(
          `keeping session sandbox ${sandbox.handle?.sandbox_id} for the helper: ` +
            `${[...this.unsynced.keys()].join(", ")} did not sync back`,
        );
        return;
      }
      try {
        await sandbox.close();
      } catch (e) {
        this.log(`destroy session sandbox: ${e.message}`);
      }
    });
  }

  /** SANDBOX_IDLE_CLOSE_MS after the last call: every lease synced back, then
   *  the sandbox destroyed, before the helper reaps it. Any lease that does
   *  not sync keeps the sandbox and its leases. */
  async #idleClose() {
    this.idleTimer = null;
    if (this.closing || !this.ready) return;
    // A running service is the session's own: the service tool closes it when idle.
    if (this.services.size) {
      this.#armIdle(this.idleCloseMs);
      return;
    }
    const idle = Date.now() - this.lastActivity;
    if (idle < this.idleCloseMs) {
      this.#armIdle(this.idleCloseMs - idle);
      return;
    }
    const sandbox = await this.ready.catch(() => null);
    if (!sandbox) return;
    const results = [];
    for (const [leaseId, { dir }] of this.leases) results.push([leaseId, await this.#syncBack(sandbox, leaseId, dir)]);
    for (const [leaseId, dir] of this.unsynced) results.push([leaseId, await this.#syncBack(sandbox, leaseId, dir)]);
    if (results.some(([, r]) => r.dead)) {
      await this.#lost(sandbox);
      return;
    }
    const failed = results.filter(([, r]) => !r.synced);
    if (failed.length) {
      for (const [leaseId, r] of results) {
        if (r.synced && this.unsynced.delete(leaseId)) {
          this.#handBack(leaseId);
          this.#emitRelease(sandbox, leaseId, "idle", r.synced, null, r.durationMs);
        }
      }
      for (const [leaseId, r] of failed) this.#emitSyncFailed(sandbox, leaseId, "idle", r.error, r.durationMs);
      this.log(
        `idle: keeping session sandbox ${sandbox.handle?.sandbox_id}: ` +
          `${failed.map(([id]) => id).join(", ")} did not sync back`,
      );
      return;
    }
    for (const [leaseId, r] of results) {
      this.#handBack(leaseId);
      this.#emitRelease(sandbox, leaseId, "idle", r.synced, null, r.durationMs);
    }
    this.leases.clear();
    this.unsynced.clear();
    this.viewLeaseId = null;
    this.ready = null;
    await sandbox.close().catch((e) => this.log(`destroy idle session sandbox: ${e.message}`));
    this.log(`idle: synced ${results.length} lease(s) back, destroyed session sandbox ${sandbox.handle?.sandbox_id}`);
  }

  #armIdle(ms) {
    if (!this.idleCloseMs || this.closing || !this.ready) return;
    clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => void this.#serial(() => this.#idleClose(), { activity: false }), ms);
    this.idleTimer.unref?.();
  }

  #disarmIdle() {
    clearTimeout(this.idleTimer);
    this.idleTimer = null;
  }

  /** Approver stop: destroys the sandbox now, without waiting for the running
   *  command and without sync-back, so nothing the stopped work wrote lands on
   *  the host. The next call boots a fresh sandbox. The stopped leases' host
   *  copies are their work as the approver left it; a lease released earlier
   *  whose sync-back failed stays behind. */
  async stop({ reason = "approver_stop" } = {}) {
    const ready = this.ready;
    if (!ready) return false;
    this.ready = null;
    this.viewLeaseId = null;
    this.services.clear();
    this.#disarmIdle();
    let sandbox;
    try {
      sandbox = await ready;
    } catch {
      return false;
    }
    for (const leaseId of [...this.leases.keys()]) {
      this.leases.delete(leaseId);
      if (this.axisMode === "per_lease") this.#released.add(leaseId);
      this.#handBack(leaseId);
      this.#emitRelease(sandbox, leaseId, reason, null, "discarded");
    }
    this.unsynced.clear();
    await sandbox.close().catch((e) => this.log(`stop session sandbox: ${e.message}`));
    return true;
  }

  /** The sandbox holds `leaseId`'s directory, which the host may lack. */
  #hold(leaseId) {
    const id = safeLeaseId(leaseId);
    if (!id) throw new Error(`no in-sandbox mark for lease id ${JSON.stringify(leaseId)}`);
    const dir = inSandboxDir(this.stateRoot);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = join(dir, id);
    writeFileSync(`${file}.tmp`, `${JSON.stringify({ session_id: this.sessionId, at: Date.now() / 1000 })}\n`, {
      mode: 0o600,
    });
    renameSync(`${file}.tmp`, file);
  }

  #held(leaseId) {
    return markedInSandbox(this.stateRoot, leaseId);
  }

  /** `leaseId`'s directory came back, or the approver discarded it. */
  #handBack(leaseId) {
    const id = safeLeaseId(leaseId);
    if (!id) return;
    try {
      rmSync(join(inSandboxDir(this.stateRoot), id), { force: true });
    } catch (e) {
      this.log(`in-sandbox mark of ${leaseId}: ${e.message}`);
    }
  }

  /** The helper tore the sandbox down (crash, idle reap) or cannot reach it.
   *  Its leases are released without sync-back; the next call boots anew.
   *  Their in-sandbox marks stay: their host copies may be behind, so they
   *  neither run nor seed another lease. */
  async #lost(sandbox) {
    if (!this.ready) return;
    this.ready = null;
    this.viewLeaseId = null;
    this.services.clear();
    this.#disarmIdle();
    for (const leaseId of [...this.leases.keys()]) {
      this.leases.delete(leaseId);
      if (this.axisMode === "per_lease" && !this.#poisoned.has(leaseId)) this.#poisoned.set(leaseId, SANDBOX_LOST);
      this.#emitRelease(sandbox, leaseId, "sandbox_lost", null, "sandbox_lost");
    }
    this.unsynced.clear();
    await sandbox.close().catch(() => {});
  }

  #emitRelease(sandbox, leaseId, reason, synced, error, durationMs = null) {
    try {
      this.onRelease({
        leaseId,
        ...this.#where(sandbox, leaseId, durationMs),
        reason,
        synced,
        syncError: synced ? null : error || "sync_failed",
      });
    } catch (e) {
      this.log(`release hook for ${leaseId}: ${e.message}`);
    }
  }

  #synced(leaseId, dir, synced) {
    const skipped = Array.isArray(synced?.skipped) ? synced.skipped : [];
    if (!skipped.length) return;
    try {
      this.onSynced({ leaseId, dir: resolve(this.stateRoot, dir), skipped });
    } catch (e) {
      this.log(`synced hook for ${leaseId}: ${e.message}`);
    }
  }

  #emitSyncFailed(sandbox, leaseId, reason, error, durationMs) {
    this.log(`sync-back of ${leaseId} failed (${reason}); the sandbox keeps its work: ${error}`);
    try {
      this.onSyncFailed({ leaseId, ...this.#where(sandbox, leaseId, durationMs), reason, syncError: error || "sync_failed" });
    } catch (e) {
      this.log(`sync-failed hook for ${leaseId}: ${e.message}`);
    }
  }

  #where(sandbox, leaseId, durationMs) {
    const info = this.#info(sandbox);
    return {
      requestedAxisMode: this.axisMode,
      effectiveAxisMode: info.axis_mode ?? null,
      poisonReason: this.#poisoned.get(leaseId) ?? null,
      durationMs,
      sandboxId: info.sandbox_id ?? sandbox.handle?.sandbox_id ?? null,
      backend: info.backend ?? null,
      assurance: info.assurance ?? null,
    };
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

  /** One sandbox operation at a time. Each but the idle close itself counts
   *  as activity and restarts the idle clock. */
  #serial(fn, { activity = true } = {}) {
    const run = this.turn.then(fn);
    const settled = () => {
      if (!activity) return;
      this.lastActivity = Date.now();
      this.#armIdle(this.idleCloseMs);
    };
    this.turn = run.then(settled, settled);
    return run;
  }

  /** The developer's set as the launch staged it, checked against its digest; null when the launch listed none. */
  #developerSkillSet() {
    const want = this.requireDeveloperSkills;
    if (!want) return null;
    const staged = want.dir ? readStagedSet(want.dir, want.digest) : { reason: "not_staged" };
    if (staged.reason) {
      throw new SandboxError(
        "developer_skills_mismatch",
        `the launch listed the developer's skill set ${want.digest}, but ${want.dir ?? "its store"} does not hold it (${staged.reason})`,
      );
    }
    return skillSetSpec(want.digest, staged.entries);
  }

  #sandbox() {
    if (!this.ready) {
      let developerSkills = null;
      try {
        developerSkills = this.#developerSkillSet();
      } catch (e) {
        this.ready = Promise.reject(e);
        return this.ready;
      }
      this.ready = this.create({
        socketPath: this.socketPath,
        axisMode: this.axisMode,
        sessionId: this.sessionId,
        workspaceSource: this.stateRoot,
        emptyWorkspace: true,
        ...(this.treeBin ? { treeBin: this.treeBin } : {}),
        ...(developerSkills ? { developerSkills } : {}),
      }).then(async (sandbox) => {
        const checked = await this.#checkSandbox(sandbox);
        if (this.harnessInVm) {
          this.log("starting guest harness (uid 10000, no AXIS wrap)");
          // Detach: a wait=true probe inside ensureSession deadlocks on /v1/messages.
          const launch = { ...(this.harnessLaunch || harnessLaunchFromEnv()), wait: false, timeoutMs: 0 };
          const receipt = await this.#harnessReceipt(checked, launch);
          const started = await checked.startHarness({ ...launch, receipt });
          if (launch.tty) {
            this.log(
              `guest harness pid ${started?.pid ?? "?"} on a ${launch.tty.rows}x${launch.tty.cols} terminal in ` +
                `${checked.handle?.sandbox_id}: attach with node scripts/gas_terminal.mjs attach`,
            );
          }
        }
        return checked;
      });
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

  /** The broker's receipt for this harness start. A broker refusal stops the
   *  start; so does a helper that redeems receipts when there is none. Only a
   *  helper without a broker, with no ledger to ask, starts without one. */
  async #harnessReceipt(sandbox, launch) {
    const redeems = sandbox.bindInfo().receipts === true;
    const answer = this.authorizeHarness ? await this.authorizeHarness(harnessDigest(launch)) : null;
    if (answer?.ok && answer.command_id) return answer.command_id;
    if (!redeems && (!answer || answer.reason === "store_unavailable")) return null;
    await sandbox.close().catch(() => {});
    throw new SandboxError("rejected", `no broker receipt for the harness: ${answer?.reason ?? "no broker to ask"}`);
  }

  async #checkSandbox(sandbox) {
    const info = sandbox.bindInfo();
    let refusal = null;
    let kind = "assurance";
    if (![info, sandbox.handle].every((source) =>
      source?.axis_mode === this.axisMode && source.helper_axis_mode === this.axisMode && source.runner_axis_mode === this.axisMode)) {
      refusal = "missing or inconsistent AXIS mode on sandbox, helper or runner";
      kind = "protocol";
    } else if (this.requireAssurance && info.assurance !== this.requireAssurance) {
      refusal = `backend ${info.backend} (assurance ${info.assurance ?? "unknown"}) is not ${this.requireAssurance}`;
    } else if (this.requireAssurance === "high" && info.backend !== this.microvmBackend) {
      // Host attributes backend/assurance. A guest Hello cannot raise oci to high.
      refusal = `guest cannot raise assurance: backend ${info.backend} is not ${this.microvmBackend}`;
    } else if (this.requireAssurance && info.enforcing !== (this.axisMode !== "none")) {
      refusal = this.axisMode === "none" ? "none mode cannot report AXIS enforcement" : `backend ${info.backend} does not report AXIS enforcing`;
    } else if (this.requireReceipts && info.receipts !== true) {
      refusal = "the helper does not redeem receipts with the broker";
    } else if (this.requireSkills && skillsMismatch(this.requireSkills, sandbox.handle?.image?.skills_digest)) {
      kind = "skills_mismatch";
      refusal = skillsMismatch(this.requireSkills, sandbox.handle?.image?.skills_digest);
    } else if (this.requireDeveloperSkills) {
      kind = "developer_skills_mismatch";
      refusal = developerSkillsMismatch(this.requireDeveloperSkills, sandbox.handle?.image);
    }
    if (!refusal) return sandbox;
    await sandbox.close().catch(() => {});
    throw new SandboxError(kind, refusal);
  }
}
