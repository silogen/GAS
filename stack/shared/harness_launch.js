// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a launch opens of Claude Code itself, beside the gateway's tools. Both
// settings are off by default, and the launch is then what it always was:
//
//   GAS_HARNESS_TOOLS   none | bookkeeping: Claude Code's own TodoWrite,
//                       ExitPlanMode and AskUserQuestion (HARNESS_BOOKKEEPING_TOOLS
//                       in shared/ingress.js, the same list the gateway's strict
//                       modes let through). They hold the model's own notes and
//                       the user's answers; none of them runs, writes or sends
//                       anything outside the harness.
//   GAS_PROJECT_MEMORY  off | on: the repository's CLAUDE.md, which the launcher
//                       reads from the work's pinned commit and screens, in the
//                       system prompt (shared/project_memory.js). Claude Code's
//                       own loader stays off.
//
// The launcher records what it opened as GAS_HARNESS_LAUNCH (JSON), in the env
// of a stdio connector or of the unified gateway it starts, and the gateway
// writes it on axis.session_start as harness_launch. Like the conversation id,
// it is the launcher's word: the gateway keeps it, it does not verify it.

import { HARNESS_BOOKKEEPING_TOOLS } from "./ingress.js";

export const HARNESS_TOOL_MODES = Object.freeze(["none", "bookkeeping"]);
export const PROJECT_MEMORY_MODES = Object.freeze(["off", "on"]);
export const HARNESS_LAUNCH_VERSION = 1;

export const MEMORY_STATES = Object.freeze(["loaded", "withheld", "unscreened", "refused", "absent"]);
const PINNED_BY = new Set(["env", "work", "work_start"]);

/** GAS_HARNESS_TOOLS: which of Claude Code's own tools a launch offers. */
export function harnessTools(env = {}) {
  const mode = String(env.GAS_HARNESS_TOOLS ?? "").trim() || "none";
  if (!HARNESS_TOOL_MODES.includes(mode)) {
    throw new Error(`GAS_HARNESS_TOOLS must be ${HARNESS_TOOL_MODES.join(" or ")}, got ${mode}`);
  }
  return { mode, tools: mode === "bookkeeping" ? [...HARNESS_BOOKKEEPING_TOOLS] : [] };
}

/** GAS_PROJECT_MEMORY: off (default) or on. */
export function projectMemoryMode(env = {}) {
  const mode = String(env.GAS_PROJECT_MEMORY ?? "").trim() || "off";
  if (!PROJECT_MEMORY_MODES.includes(mode)) {
    throw new Error(`GAS_PROJECT_MEMORY must be ${PROJECT_MEMORY_MODES.join(" or ")}, got ${mode}`);
  }
  return mode;
}

/** True when the launch opens anything; false keeps today's launch. */
export function launchOpens(env = {}) {
  return harnessTools(env).tools.length > 0 || projectMemoryMode(env) === "on";
}

const SHA256 = /^[0-9a-f]{64}$/;
const COMMIT = /^[0-9a-f]{40}([0-9a-f]{24})?$/;
const MAX_LIST = 32;

const str = (v, max = 256) => (typeof v === "string" && v !== "" ? v.slice(0, max) : null);
const num = (v) => (Number.isFinite(v) && v >= 0 ? Math.floor(v) : null);
const hex = (v, re) => (typeof v === "string" && re.test(v) ? v : null);
const compact = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== null && v !== undefined));

function memoryFile(f) {
  return compact({ path: str(f?.path, 512), sha256: hex(f?.sha256, SHA256), bytes: num(f?.bytes) });
}

function refusedImport(r) {
  return compact({ from: str(r?.from, 512), import: str(r?.import, 512), reason: str(r?.reason, 64) });
}

function consultBlock(c) {
  if (!c || typeof c !== "object") return null;
  return compact({
    producer: str(c.producer, 64),
    class: str(c.class, 32),
    verdict: str(c.verdict, 32),
    reachable: typeof c.reachable === "boolean" ? c.reachable : null,
    severity: str(c.severity, 32),
    rule_ids: Array.isArray(c.rule_ids) ? c.rule_ids.slice(0, MAX_LIST).map((r) => str(r, 128)).filter(Boolean) : [],
    ignored_rule_ids: Array.isArray(c.ignored_rule_ids)
      ? c.ignored_rule_ids.slice(0, MAX_LIST).map((r) => str(r, 128)).filter(Boolean)
      : null,
    latency_ms: Number.isFinite(c.latency_ms) ? c.latency_ms : null,
    policy_digest: str(c.policy_digest, 128),
    reason: str(c.reason, 256),
  });
}

/** The record as the gateway keeps it: known fields only, each clipped. */
export function cleanHarnessLaunch(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const out = {
    version: num(raw.version) ?? HARNESS_LAUNCH_VERSION,
    tools: Array.isArray(raw.tools) ? raw.tools.slice(0, 8).map((t) => str(t, 64)).filter(Boolean) : [],
  };
  const m = raw.project_memory;
  if (m && typeof m === "object") {
    out.project_memory = compact({
      state: MEMORY_STATES.includes(m.state) ? m.state : "refused",
      reason: str(m.reason, 128),
      commit: hex(m.commit, COMMIT),
      pinned_by: PINNED_BY.has(m.pinned_by) ? m.pinned_by : null,
      sha256: hex(m.sha256, SHA256),
      bytes: num(m.bytes),
      files: Array.isArray(m.files) ? m.files.slice(0, MAX_LIST).map(memoryFile) : null,
      refused_imports: Array.isArray(m.refused_imports) ? m.refused_imports.slice(0, MAX_LIST).map(refusedImport) : null,
      hidden_chars: num(m.hidden_chars),
      consult: consultBlock(m.consult),
    });
  }
  return out;
}

/**
 * GAS_HARNESS_LAUNCH as axis.session_start carries it: null when the launcher
 * set none (the launch opened nothing), `{ error }` when it cannot be read.
 */
export function harnessLaunchFromEnv(env = {}) {
  const raw = String(env.GAS_HARNESS_LAUNCH ?? "").trim();
  if (!raw) return null;
  try {
    return cleanHarnessLaunch(JSON.parse(raw)) ?? { version: HARNESS_LAUNCH_VERSION, error: "not_an_object" };
  } catch {
    return { version: HARNESS_LAUNCH_VERSION, error: "unreadable" };
  }
}
