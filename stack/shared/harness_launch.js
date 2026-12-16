// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a launch opens of Claude Code itself, beside the gateway's tools. By
// default the todo list, which runs, writes and sends nothing; none keeps the
// launch --bare, as it was before:
//
//   GAS_HARNESS_TOOLS   bookkeeping (default) | none | planning: Claude Code's
//                       own todo list (HARNESS_TODO_TOOLS in shared/ingress.js:
//                       TaskCreate, TaskGet, TaskList and TaskUpdate), and with
//                       planning also AskUserQuestion, EnterPlanMode and
//                       ExitPlanMode (HARNESS_PLANNING_TOOLS), whose answers
//                       come from GAS's approver through the unified gateway's
//                       permission tool (gateway/planning.js). The gateway's
//                       strict modes let them through. None of them runs,
//                       writes or sends anything outside the harness.
//   GAS_PROJECT_MEMORY  off (default) | on: the repository's CLAUDE.md, which the launcher
//                       reads from the work's pinned commit and screens, in the
//                       system prompt (shared/project_memory.js). Claude Code's
//                       own loader stays off.
//   GAS_HARNESS_PROMPT  gas (default) | minimal | native: the system prompt
//                       (shared/harness_prompt.js); minimal is --bare's.
//   GAS_SKILLS          auto (default) | on | off: GAS's pinned, screened skill
//                       set, listed in the system prompt and read with run
//                       (shared/skills.js); auto uses the set GAS_SKILLS_DIR
//                       names, and none when it names none.
//   GAS_DEVELOPER_SKILLS off (default) | on: the developer's own skills, the
//                       project's at the work's pinned commit and personal ones
//                       an administrator allowlists by digest, each checked and
//                       screened, listed in the system prompt and read with run
//                       in the session VM (shared/developer_skills.js).
//
// The record also names the harness release when the launcher read it
// (shared/harness_release.js), as the gateway checks each model call against
// the releases GAS has qualified.
//
// The launcher records what it opened as GAS_HARNESS_LAUNCH (JSON), in the env
// of a stdio connector or of the unified gateway it starts, and the gateway
// writes it on axis.session_start as harness_launch. Like the conversation id,
// it is the launcher's word, with one check: the unified gateway sees every
// system prompt, and a GAS memory block in one that the record does not
// account for taints the session (gateway/unified_server.js). Every admission
// cites the memory in force (memoryEvidence), and memory nobody named by
// GAS_PROJECT_MEMORY_REF taints the session from its start (projectMemoryTaint),
// as do the project's skills from such a commit (developerSkillsTaint).

import { createHash } from "node:crypto";

import { DEVELOPER_SKILLS_STATES, DEVELOPER_SKILL_STATES, SKILL_SOURCES, developerSkillsConfig } from "./developer_skills.js";
import { PROMPT_MODES, promptMode } from "./harness_prompt.js";
import { RELEASE_STATUSES } from "./harness_release.js";
import { HARNESS_PLANNING_TOOLS, HARNESS_TODO_TOOLS } from "./ingress.js";
import { SKILL_STATES, skillsConfig } from "./skills.js";

export const HARNESS_TOOL_MODES = Object.freeze(["none", "bookkeeping", "planning"]);
const MODE_TOOLS = Object.freeze({ none: [], bookkeeping: [...HARNESS_TODO_TOOLS], planning: [...HARNESS_PLANNING_TOOLS] });
export const PROJECT_MEMORY_MODES = Object.freeze(["off", "on"]);
export const HARNESS_LAUNCH_VERSION = 1;

export const MEMORY_STATES = Object.freeze(["loaded", "withheld", "unscreened", "refused", "absent"]);
const PINNED_BY = new Set(["env", "work", "work_start"]);

/** GAS_HARNESS_TOOLS: which of Claude Code's own tools a launch offers; the todo list by default. */
export function harnessTools(env = {}) {
  const mode = String(env.GAS_HARNESS_TOOLS ?? "").trim() || "bookkeeping";
  if (!HARNESS_TOOL_MODES.includes(mode)) {
    throw new Error(`GAS_HARNESS_TOOLS must be none, bookkeeping or planning, got ${mode}`);
  }
  return { mode, tools: [...MODE_TOOLS[mode]] };
}

/** GAS_PROJECT_MEMORY: off (default) or on. */
export function projectMemoryMode(env = {}) {
  const mode = String(env.GAS_PROJECT_MEMORY ?? "").trim() || "off";
  if (!PROJECT_MEMORY_MODES.includes(mode)) {
    throw new Error(`GAS_PROJECT_MEMORY must be ${PROJECT_MEMORY_MODES.join(" or ")}, got ${mode}`);
  }
  return mode;
}

/** True when the launch opens anything; false keeps it --bare. */
export function launchOpens(env = {}) {
  return (
    harnessTools(env).tools.length > 0 ||
    projectMemoryMode(env) === "on" ||
    promptMode(env) !== "minimal" ||
    skillsConfig(env) !== null ||
    developerSkillsConfig(env) !== null
  );
}

const SHA256 = /^[0-9a-f]{64}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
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

/**
 * At most `max` of a launch's skill records, in their order, keeping every
 * loaded one: the taint and the evidence are read from what this keeps, so
 * refused folders must not push a loaded skill out.
 */
function loadedFirst(list, max) {
  let others = Math.max(0, max - list.filter((k) => k?.state === "loaded").length);
  return list.filter((k) => k?.state === "loaded" || others-- > 0).slice(0, max);
}

function developerSkill(s) {
  return compact({
    name: str(s?.name, 64),
    source: SKILL_SOURCES.includes(s?.source) ? s.source : null,
    state: DEVELOPER_SKILL_STATES.includes(s?.state) ? s.state : "refused",
    reason: str(s?.reason, 160),
    digest: hex(s?.digest, DIGEST),
    files: num(s?.files),
    flagged: Array.isArray(s?.flagged) ? s.flagged.slice(0, 8).map((f) => str(f, 512)).filter(Boolean) : null,
    consult: consultBlock(s?.consult),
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
  const p = raw.prompt;
  if (p && typeof p === "object") {
    out.prompt = compact({
      mode: PROMPT_MODES.includes(p.mode) ? p.mode : null,
      version: num(p.version),
      sha256: hex(p.sha256, SHA256),
      bytes: num(p.bytes),
    });
  }
  const s = raw.skills;
  if (s && typeof s === "object") {
    out.skills = compact({
      state: SKILL_STATES.includes(s.state) ? s.state : "refused",
      reason: str(s.reason, 160),
      dir: str(s.dir, 512),
      root: str(s.root, 512),
      pinned: hex(s.pinned, DIGEST),
      digest: hex(s.digest, DIGEST),
      skills: Array.isArray(s.skills) ? s.skills.slice(0, MAX_LIST).map((n) => str(n, 64)).filter(Boolean) : null,
      files: num(s.files),
      sha256: hex(s.sha256, SHA256),
      bytes: num(s.bytes),
      path: str(s.path, 512),
      flagged: Array.isArray(s.flagged) ? s.flagged.slice(0, 8).map((f) => str(f, 512)).filter(Boolean) : null,
      consult: consultBlock(s.consult),
      vm: s.vm && typeof s.vm === "object" ? compact({ digest: hex(s.vm.digest, DIGEST), refused: str(s.vm.refused, 300), error: str(s.vm.error, 160) }) : null,
      confirmed_without: s.confirmed_without && typeof s.confirmed_without === "object" ? compact({ approver: str(s.confirmed_without.approver, 64) }) : null,
    });
  }
  const d = raw.developer_skills;
  if (d && typeof d === "object") {
    out.developer_skills = compact({
      state: DEVELOPER_SKILLS_STATES.includes(d.state) ? d.state : "refused",
      reason: str(d.reason, 160),
      root: str(d.root, 512),
      commit: hex(d.commit, COMMIT),
      pinned_by: PINNED_BY.has(d.pinned_by) ? d.pinned_by : null,
      project_reason: str(d.project_reason, 128),
      personal_reason: str(d.personal_reason, 128),
      digest: hex(d.digest, DIGEST),
      dir: str(d.dir, 512),
      files: num(d.files),
      sha256: hex(d.sha256, SHA256),
      bytes: num(d.bytes),
      skills: Array.isArray(d.skills) ? loadedFirst(d.skills, MAX_LIST * 2).map(developerSkill) : null,
      vm: d.vm && typeof d.vm === "object" ? compact({ error: str(d.vm.error, 160) }) : null,
    });
  }
  const h = raw.harness;
  if (h && typeof h === "object") {
    out.harness = compact({
      name: str(h.name, 64),
      version: str(h.version, 32),
      release: RELEASE_STATUSES.includes(h.release) ? h.release : null,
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

/** The digest of no bytes: what a launch that passed no project memory cites. */
export const NO_MEMORY_DIGEST = `sha256:${createHash("sha256").update("").digest("hex")}`;

/**
 * The project memory in force, as every admission cites it (admission.evidence
 * kind memory): the sha256 of the exact text passed, which covers the files in
 * load order; the digest of no bytes, with the memory's state, when the launch
 * passed none; null with a reason when there is no record to say (a launch
 * that opened nothing, or a harness GAS did not launch) or it cannot be read.
 */
export function memoryEvidence(launch) {
  if (!launch) return { digest: null, reason: "no_launch_record" };
  if (launch.error) return { digest: null, reason: `launch_record_${launch.error}` };
  const m = launch.project_memory;
  if (!m) return { digest: NO_MEMORY_DIGEST, reason: "off" };
  if (m.state !== "loaded") return { digest: NO_MEMORY_DIGEST, reason: m.state };
  return m.sha256 ? { digest: `sha256:${m.sha256}`, reason: null } : { digest: null, reason: "loaded_without_digest" };
}

/**
 * The skill set in force, as every admission cites it (admission.evidence kind
 * skill) when the launch looked for GAS's skill set: the sha256 of the list passed; the
 * digest of no bytes, with the set's state, when it passed none. null when
 * the launch record has no skills, so the citation is left out.
 */
export function skillsEvidence(launch) {
  const s = launch?.skills;
  if (!s) return null;
  if (s.state !== "loaded") return { digest: NO_MEMORY_DIGEST, reason: s.state };
  return s.sha256 ? { digest: `sha256:${s.sha256}`, reason: null } : { digest: null, reason: "loaded_without_digest" };
}

/**
 * The developer's skills in force, as every admission cites them
 * (admission.evidence kind developer_skill) when the launch looked for them:
 * the sha256 of the list passed; the digest of no bytes, with the set's state,
 * when it passed none. null when the record has none.
 */
export function developerSkillsEvidence(launch) {
  const s = launch?.developer_skills;
  if (!s) return null;
  if (s.state !== "loaded") return { digest: NO_MEMORY_DIGEST, reason: s.state };
  return s.sha256 ? { digest: `sha256:${s.sha256}`, reason: null } : { digest: null, reason: "loaded_without_digest" };
}

/**
 * The taint the project's skills put on the session when one loads from a
 * commit GAS_PROJECT_MEMORY_REF did not name: repository text nobody reviewed
 * for this work, as project memory is. Personal skills, which an
 * administrator allowlisted by digest, do not taint. null otherwise.
 */
export function developerSkillsTaint(launch) {
  const s = launch?.developer_skills;
  if (!s || s.state !== "loaded" || s.pinned_by === "env") return null;
  if (!s.skills?.some((k) => k.source === "project" && k.state === "loaded")) return null;
  return {
    taint: ["project_skills"],
    tool: null,
    source_class: "project_skills",
    digest: developerSkillsEvidence(launch).digest,
    withheld: false,
    consult: null,
  };
}

/**
 * The taint a launch's project memory puts on the session when it loads.
 * Memory the operator did not name by GAS_PROJECT_MEMORY_REF is repository
 * text nobody reviewed for this work, so the session starts as one that has
 * read an outside result (shared/ingress.js). null when no memory was passed,
 * or when it came from the named reference.
 */
export function projectMemoryTaint(launch) {
  const m = launch?.project_memory;
  if (!m || m.state !== "loaded" || m.pinned_by === "env") return null;
  return {
    taint: ["project_memory"],
    tool: null,
    source_class: "project_memory",
    digest: memoryEvidence(launch).digest,
    withheld: false,
    consult: m.consult ?? null,
  };
}
