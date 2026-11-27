// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// HARNESS_ARGV for Claude Code's own interface in the session VM on Windows,
// which has no python3: the argv axis_guest_claude_tty_argv in
// scripts/tool_gating.env.sh builds, from the same inputs. gas.ps1 gets the
// inputs from tool_gating.env.sh and harness_launch.mjs; guest_argv.test.js
// holds the two builders to the same output.
//
//   node guest_argv.js INPUTS.json OUT   writes the argv, as JSON, to OUT
//   node guest_argv.js --isolation LAUNCH.json OUT
//                                        writes a host launch's isolation
//                                        flags, as a JSON array, to OUT
//
// Both launches take their isolation flags from isolationFlags, which
// guest_argv.test.js holds to tool_gating.env.sh's axis_isolation_flags.
//
// Files, not pipes: Windows PowerShell passes a pipe in the console's code
// page, which mangles a prompt that is not ASCII.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const MODEL_ENV = [
  "ANTHROPIC_MODEL",
  "ANTHROPIC_SMALL_FAST_MODEL",
  "ANTHROPIC_DEFAULT_OPUS_MODEL",
  "ANTHROPIC_DEFAULT_SONNET_MODEL",
  "ANTHROPIC_DEFAULT_HAIKU_MODEL",
];
// Linux caps one argument, and one environment string, at 128 KiB with its NUL.
const LIMIT = 128 * 1024 - 1;

/** As Python's json.dumps(ensure_ascii=False): ", " and ": " separators. */
function pyJson(value) {
  if (Array.isArray(value)) return `[${value.map(pyJson).join(", ")}]`;
  if (value && typeof value === "object") {
    return `{${Object.entries(value).map(([k, v]) => `${JSON.stringify(k)}: ${pyJson(v)}`).join(", ")}}`;
  }
  return JSON.stringify(value);
}

const today = () => {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};

/**
 * How Claude Code is kept from settings, MCP servers and built-in tools the
 * launch did not choose, as axis_isolation_flags builds it: --bare when the
 * launch offers no built-in tool and keeps --bare's minimal prompt, else flag
 * by flag with the prompt GAS_HARNESS_PROMPT names (minimal: --bare's; native:
 * Claude Code's own; gas: GAS's). gas.ps1 refuses the project memory and the
 * skills, which would also need the flags.
 * @param {object} o
 * @param {string} o.tools AXIS_HARNESS_TOOLS
 * @param {string} o.prompt AXIS_HARNESS_PROMPT: minimal, native or gas
 * @param {string} o.cwd the directory Claude Code runs in
 * @param {string} [o.date] YYYY-MM-DD (default: today)
 * @param {string} [o.promptText] GAS's prompt, for gas
 * @returns {string[]}
 */
export function isolationFlags(o) {
  if (!["minimal", "native", "gas"].includes(o.prompt)) {
    throw new Error(`GAS_HARNESS_PROMPT must be minimal, native or gas, got ${o.prompt}`);
  }
  if (!o.tools && o.prompt === "minimal") return ["--bare"];
  const flags = ["--setting-sources", "", "--strict-mcp-config", "--tools", o.tools || ""];
  if (o.prompt === "minimal") flags.push("--system-prompt", `CWD: ${o.cwd}\nDate: ${o.date || today()}`);
  if (o.prompt === "gas") {
    if (!o.promptText) throw new Error("GAS_HARNESS_PROMPT=gas, and GAS's prompt was not planned");
    flags.push("--system-prompt", o.promptText);
  }
  return flags;
}

/** A planned prompt as bash's "$(cat FILE)" reads it: without trailing newlines. */
export function readPrompt(file) {
  return readFileSync(file, "utf8").replace(/\n+$/, "");
}

/** isolationFlags for a launch as gas.ps1 writes it: GAS's prompt in promptFile. */
function launchIsolation(l) {
  const promptText = l.prompt === "gas" && l.promptFile && existsSync(l.promptFile) ? readPrompt(l.promptFile) : "";
  return isolationFlags({ tools: l.tools, prompt: l.prompt, cwd: l.cwd, promptText });
}

/**
 * @param {object} o
 * @param {string} [o.permissionMode] the interface's mode (default: default)
 * @param {string} o.allowed AXIS_ALLOWED_TOOLS
 * @param {string} o.disallowed AXIS_DISALLOWED_TOOLS
 * @param {string} [o.session] AXIS_GUEST_SESSION
 * @param {string} [o.timeout] AXIS_GUEST_TIMEOUT
 * @param {string} [o.model]
 * @param {string[]} [o.env] AXIS_CLAUDE_ENV and AXIS_HARNESS_ENV, NAME=value
 * @param {string[]} o.isolation AXIS_GUEST_ISOLATION (from isolationFlags)
 * @param {string[]} [o.permissionPrompt] AXIS_PERMISSION_PROMPT
 * @param {string} [o.append] AXIS_GUEST_APPEND
 * @returns {string} HARNESS_ARGV
 */
export function guestClaudeTtyArgv(o) {
  const mode = o.permissionMode || "default";
  if (mode === "bypassPermissions") throw new Error("the harness's own interface never runs in bypassPermissions");
  const env = {};
  for (const kv of o.env || []) {
    const i = kv.indexOf("=");
    if (i < 0) throw new Error(`env entry ${JSON.stringify(kv)} has no =`);
    env[kv.slice(0, i)] = kv.slice(i + 1);
  }
  const argv = ["/harness/bin/claude", ...o.isolation, ...(o.permissionPrompt || [])];
  if (o.model) {
    argv.push("--model", o.model);
    for (const k of MODEL_ENV) env[k] = o.model;
  }
  if (o.append) argv.push("--append-system-prompt", o.append);
  if (o.session) argv.push("--session-id", o.session);
  if (o.timeout) env.MCP_TOOL_TIMEOUT = o.timeout;
  argv.push("--settings", pyJson({ env }), "--mcp-config", "/home/harness/.mcp.json");
  if (!argv.includes("--strict-mcp-config")) argv.push("--strict-mcp-config");
  argv.push("--allowedTools", o.allowed, "--disallowedTools", o.disallowed, "--permission-mode", mode);
  const out = pyJson(argv);
  const longest = Math.max(...argv.map((a) => Buffer.byteLength(a, "utf8")));
  const whole = Buffer.byteLength(`HARNESS_ARGV=${out}`, "utf8");
  if (Math.max(longest, whole) > LIMIT) {
    throw new Error(
      `the guest launch is ${whole} bytes as HARNESS_ARGV, its longest argument ${longest}: ` +
        `past the ${LIMIT + 1} bytes Linux allows one argument or environment string`,
    );
  }
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const args = process.argv.slice(2);
    const host = args[0] === "--isolation";
    const [input, output] = host ? args.slice(1) : args;
    if (!input || !output) throw new Error("usage: node guest_argv.js [--isolation] INPUTS.json OUT");
    const o = JSON.parse(readFileSync(input, "utf8").replace(/^\uFEFF/, ""));
    if (host) writeFileSync(output, JSON.stringify(launchIsolation(o)));
    else writeFileSync(output, guestClaudeTtyArgv({ ...o, isolation: launchIsolation(o.launch) }));
  } catch (e) {
    console.error(`[gas] FAIL: ${e.message}`);
    process.exit(2);
  }
}
