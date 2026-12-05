#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Launcher side of shared/harness_launch.js: what this launch opens of the
// harness itself. Prints shell assignments to eval before the harness starts:
//
//   eval "$(node stack/scripts/harness_launch.mjs plan --workdir "$PWD" --mcp-config "$MCP_JSON")"
//   claude -p "$PROMPT" ${GAS_PROJECT_MEMORY_FILE:+--append-system-prompt "$(cat "$GAS_PROJECT_MEMORY_FILE")"} \
//     --mcp-config "$GAS_MCP_CONFIG" ...
//
// It exports GAS_HARNESS_LAUNCH, the record, for a gateway started after it
// (--record FILE also writes it to FILE), and sets GAS_PROJECT_MEMORY_STATE
// and, when the memory passed the screen, GAS_PROJECT_MEMORY_FILE (mode 600).
// GAS_HARNESS_PROMPT=gas sets GAS_SYSTEM_PROMPT_FILE, GAS's prompt, which names
// --prompt-cwd DIR (the directory the harness runs in: a guest's own, for the
// harness in the session VM), else --workdir, and the gateway's tools the
// launch offers (GAS_FILE_TOOLS, GAS_REGISTRY_HOP; promptTools); GAS_SKILLS=on
// sets GAS_SKILLS_STATE and, when the set passed every check, GAS_SKILLS_FILE,
// its list; GAS_DEVELOPER_SKILLS=on sets GAS_DEVELOPER_SKILLS_STATE and, when
// at least one of the developer's skills passed, GAS_DEVELOPER_SKILLS_FILE.
// These files are what every harness gets; its job script passes
// them its own way (claude_job.sh: --system-prompt, --append-system-prompt).
// With --mcp-config it writes FILE.launch.json, the same config with
// GAS_HARNESS_LAUNCH in the env of a stdio axis server, and sets
// GAS_MCP_CONFIG to it. --harness-version TEXT (what the harness's CLI prints
// for its version; --harness NAME, claude-code by default) names the release
// in the record and says where it stands (shared/harness_release.js); the
// gateway is what refuses one.
//
//   node stack/scripts/harness_launch.mjs prompt [--cwd DIR] [--date YYYY-MM-DD] [--mcp-config FILE]
//
// prints GAS's prompt for a launch in DIR, for a probe that launches the same way
// (through the server FILE names, as plan reads it).
//
// A work's memory commit is pinned in the Claude Code config directory of its
// conversation: CLAUDE_CONFIG_DIR as work_conversation.mjs planned it, or, for
// a work whose conversation starts afresh, the one the work is bound to.
// AUDIT_DB, AXIS_LEASE_ID, AXIS_NEW_WORK, GAS_CONVERSATIONS_DIR, AXIS_POLICY_DIR
// and SANDBOX_SOCKET come from the environment, or from the axis server of
// --mcp-config.
//
// Memory through a stdio connector needs GAS_PROJECT_MEMORY_REF (the
// connector has no taint cap); without it the plan stops, exit 2. So does a
// GAS_PROJECT_MEMORY_REF that is not a full commit id, or names no commit, and
// project skills a stdio connector would refuse for the same reason.

import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import Database from "better-sqlite3";

import { approvalClientFromEnv } from "../gateway/approval_client.js";
import { fileToolsOn, fileToolsRunnable } from "../gateway/tool_plane/file_tools.js";
import { loadCatalogFile } from "../shared/catalog.js";
import { developerSkillsConfig, planDeveloperSkills } from "../shared/developer_skills.js";
import { catalogPathFromEnv, isProduction } from "../shared/gas_profile.js";
import { HARNESS_LAUNCH_VERSION, developerSkillsTaint, harnessTools, projectMemoryMode } from "../shared/harness_launch.js";
import { FILE_TOOLS } from "../shared/ingress.js";
import { gasSystemPrompt, planPrompt } from "../shared/harness_prompt.js";
import { catalogGrantsPullRequests } from "../shared/pull_request.js";
import { classifyRelease, harnessVersion, loadReleases, releasesPath } from "../shared/harness_release.js";
import { isCommitId, pinPath, pinWork, planProjectMemory } from "../shared/project_memory.js";
import { askToGoWithoutSkills, asksBeforeWithout, planSkills, skillsConfig } from "../shared/skills.js";
import { safeLeaseId } from "../shared/state_namespace.js";
import { conversationsDir, harnessConfigDir, readBinding, safeConversationId } from "../shared/work_conversation.js";

const ENV_KEYS = ["AUDIT_DB", "AXIS_LEASE_ID", "AXIS_NEW_WORK", "GAS_CONVERSATIONS_DIR", "GAS_REGISTRY_HOP", "AXIS_POLICY_DIR", "SANDBOX_SOCKET"];
const quote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
const flag = (v) => /^(1|true|yes|on)$/i.test(String(v ?? "").trim());

/** Today in local time, as date +%F prints it. */
function today() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

/** A gateway tool's name as an MCP harness shows it. */
const toolName = (env, tool) => `mcp__${String(env.GAS_MCP_SERVER_NAME ?? "").trim() || "axis"}__${tool}`;

/**
 * Whether the axis server of an MCP config is the stdio connector, which
 * serves run alone: a command that runs gateway/tool_plane/server.js. Any
 * other command, such as gateway/mcp_stdio_bridge.js, mirrors the unified
 * gateway's tools.
 */
function servesRunAlone(config) {
  const axis = config?.mcpServers?.axis;
  if (!axis?.command) return false;
  const argv = [axis.command, ...(Array.isArray(axis.args) ? axis.args : [])];
  return argv.some((a) => /(^|[\\/])tool_plane[\\/]server\.js$/.test(String(a)));
}

/**
 * The gateway's tools GAS's prompt names, as tool_gating.env.sh allows them:
 * run; the file tools unless GAS_FILE_TOOLS=off, and only where the gateway
 * would offer them (fileToolsRunnable: host AXIS needs python3); install_packages
 * with GAS_REGISTRY_HOP=on, which the gateway does not serve on Windows;
 * open_pull_request when the catalog the gateway reads (AXIS_CATALOG) grants
 * pull requests. Through the stdio connector, run alone. A GAS_FILE_TOOLS the
 * gateway would not start with stops the plan.
 */
function promptTools(env, { runAlone = false } = {}) {
  const files = fileToolsOn(env) && fileToolsRunnable(env);
  const tools = { runTool: toolName(env, "run"), fileTools: null, installTool: null, pullRequestTool: null };
  if (runAlone) return tools;
  if (files) tools.fileTools = Object.fromEntries(FILE_TOOLS.map((t) => [t, toolName(env, t)]));
  if (String(env.GAS_REGISTRY_HOP ?? "").trim() === "on" && process.platform !== "win32") {
    tools.installTool = toolName(env, "install_packages");
  }
  if (catalogOffersPullRequests(env)) tools.pullRequestTool = toolName(env, "open_pull_request");
  return tools;
}

/** Only what the prompt says: a catalog that does not load names no pull requests. */
function catalogOffersPullRequests(env) {
  try {
    return catalogGrantsPullRequests(loadCatalogFile(catalogPathFromEnv(env)));
  } catch {
    return false;
  }
}

/** The work-root of a presented lease, read-only; the lease itself when the ledger cannot say. */
function workRoot(auditDb, leaseId) {
  let db;
  try {
    db = new Database(auditDb, { readonly: true, fileMustExist: true });
  } catch {
    return leaseId;
  }
  try {
    const lease = db.prepare("SELECT lease_id, parent_lease_id, campaign_id FROM leases WHERE lease_id = ?").get(leaseId);
    if (!lease) return leaseId;
    return lease.campaign_id || (lease.parent_lease_id ? leaseId : lease.lease_id);
  } catch {
    return leaseId;
  } finally {
    db.close();
  }
}

/** Where this launch looks for the work's pin, in order, and where it writes a new one. */
function pins(env, auditDb) {
  const own = safeConversationId(env.GAS_HARNESS_CONVERSATION_ID) ? pinPath(env.CLAUDE_CONFIG_DIR) : null;
  const lease = safeLeaseId(env.AXIS_LEASE_ID);
  const existingWork = Boolean(lease) && !flag(env.AXIS_NEW_WORK);
  const found = [own];
  if (existingWork) {
    const dir = conversationsDir(auditDb, env);
    const bound = readBinding(dir, workRoot(auditDb, lease));
    if (bound) found.push(pinPath(harnessConfigDir(dir, bound.conversation_id)));
  }
  return { pins: found.filter(Boolean), pinWrite: own, existingWork };
}

/** The harness release a launch names, and where the releases file puts it. */
function placeRelease(name, versionText, env) {
  const version = harnessVersion(name, versionText);
  if (!version) return { name, version: null, release: "unidentified" };
  const registry = loadReleases(releasesPath(env));
  return { name, version, release: classifyRelease(registry, { name, version }).status, pinned: registry.harnesses.get(name)?.pinned ?? null };
}

async function main(argv) {
  const [command, ...rest] = argv;
  const opt = (name) => {
    const at = rest.indexOf(name);
    return at >= 0 ? rest[at + 1] : undefined;
  };
  if (command === "prompt") {
    let tools;
    try {
      const config = opt("--mcp-config") ? JSON.parse(readFileSync(opt("--mcp-config"), "utf8")) : null;
      tools = promptTools(process.env, { runAlone: servesRunAlone(config) });
    } catch (e) {
      console.error(`[harness-launch] ${e.message}`);
      return 2;
    }
    process.stdout.write(gasSystemPrompt({ cwd: resolve(opt("--cwd") || process.cwd()), date: opt("--date") || today(), ...tools }));
    return 0;
  }
  const mcpConfig = opt("--mcp-config");
  const workdir = resolve(opt("--workdir") || process.cwd());
  const promptCwd = opt("--prompt-cwd") || workdir;
  if (command !== "plan" || (rest.includes("--mcp-config") && !mcpConfig) || (rest.includes("--prompt-cwd") && !opt("--prompt-cwd")?.startsWith("/"))) {
    console.error(
      "usage: harness_launch.mjs plan [--workdir DIR] [--prompt-cwd /DIR] [--mcp-config FILE] [--out DIR] [--record FILE] [--harness NAME --harness-version TEXT]\n" +
        "       harness_launch.mjs prompt [--cwd DIR] [--date YYYY-MM-DD] [--mcp-config FILE]",
    );
    return 2;
  }
  const config = mcpConfig ? JSON.parse(readFileSync(mcpConfig, "utf8")) : null;
  const axisEnv = config?.mcpServers?.axis?.env ?? {};
  const env = { ...process.env };
  for (const key of ENV_KEYS) if (axisEnv[key] !== undefined) env[key] = String(axisEnv[key]);

  let tools;
  let toolMode;
  let memoryMode;
  let prompt;
  try {
    ({ mode: toolMode, tools } = harnessTools(env));
    memoryMode = projectMemoryMode(env);
    prompt = planPrompt(env, {
      cwd: promptCwd,
      date: opt("--date") || today(),
      ...promptTools(env, { runAlone: servesRunAlone(config) }),
    });
    skillsConfig(env);
    developerSkillsConfig(env);
  } catch (e) {
    console.error(`[harness-launch] ${e.message}`);
    return 2;
  }
  // Questions and plan approvals go to GAS's approver, which only the unified
  // gateway has.
  if (toolMode === "planning" && config?.mcpServers?.axis?.command) {
    console.error(
      "[harness-launch] GAS_HARNESS_TOOLS=planning needs the unified gateway: its questions and plan approvals " +
        "go to GAS's approver, which the stdio connector does not have.",
    );
    return 2;
  }
  // A stdio connector has no taint cap, so memory nobody named, which the
  // unified gateway would taint the session for, can never be passed through
  // one: a configuration, refused before any memory is read, as an unknown
  // value is. Content a check refuses (the screen, tag characters, size)
  // only keeps the memory out.
  if (memoryMode === "on" && config?.mcpServers?.axis?.command && !String(env.GAS_PROJECT_MEMORY_REF ?? "").trim()) {
    console.error(
      "[harness-launch] GAS_PROJECT_MEMORY=on through the stdio connector needs GAS_PROJECT_MEMORY_REF: " +
        "the connector has no taint cap, so it cannot take memory nobody named. " +
        "Launch through the unified gateway, or name a commit you vouch for.",
    );
    return 2;
  }
  // Memory from the commit GAS_PROJECT_MEMORY_REF names does not taint, so
  // that commit cannot be one a ref picks at each launch: whoever can move
  // the ref would choose the memory.
  const memoryRef = String(env.GAS_PROJECT_MEMORY_REF ?? "").trim();
  if (memoryMode === "on" && memoryRef && !isCommitId(memoryRef)) {
    console.error(
      `[harness-launch] GAS_PROJECT_MEMORY_REF must be a full commit id, not ${JSON.stringify(memoryRef)}: ` +
        "a ref can move between launches, and the memory would move with it. Name the commit (git rev-parse).",
    );
    return 2;
  }

  let outDir = null;
  const fileFor = (name, text) => {
    if (!outDir) {
      outDir = opt("--out") || mkdtempSync(join(process.env.TMPDIR || tmpdir(), "gas-launch-"));
      mkdirSync(outDir, { recursive: true, mode: 0o700 });
    }
    const file = join(outDir, name);
    writeFileSync(file, text, { mode: 0o600 });
    return file;
  };

  const record = { version: HARNESS_LAUNCH_VERSION, tools };
  const out = [];
  let memory = null;
  if (memoryMode === "on") {
    const auditDb = env.AUDIT_DB || "./audit.db";
    memory = await planProjectMemory({ env, workdir, ...pins(env, auditDb) });
    if (memory.reason === "ref_not_found") {
      console.error(`[harness-launch] GAS_PROJECT_MEMORY_REF names no commit in ${workdir}: ${memoryRef}`);
      return 2;
    }
    const { text, ...kept } = memory;
    record.project_memory = kept;
    out.push(`GAS_PROJECT_MEMORY_STATE=${quote(memory.state)}`);
    if (text) out.push(`GAS_PROJECT_MEMORY_FILE=${quote(fileFor("project-memory.md", text))}`);
  }
  if (prompt.mode !== "minimal") {
    record.prompt = prompt.record;
    if (prompt.text) out.push(`GAS_SYSTEM_PROMPT_FILE=${quote(fileFor("system-prompt.md", prompt.text))}`);
  }
  let skills = await planSkills({ env });
  // In the session VM, a set that misses the pin: a person decides, through
  // GAS's approver, whether this launch goes on without the skills.
  if (asksBeforeWithout(skills)) {
    let client;
    try {
      client = approvalClientFromEnv(env, { production: isProduction(env) });
    } catch (e) {
      console.error(`[harness-launch] ${e.message}`);
      return 2;
    }
    const asked = await askToGoWithoutSkills({ plan: skills, env, client });
    if (!asked.go) {
      console.error(`[harness-launch] ${asked.why}`);
      return 2;
    }
    console.error(`[harness-launch] skills: ${skills.reason}; launching without them, as ${asked.approver ?? "the approver"} answered`);
    skills = { ...skills, confirmed_without: { approver: asked.approver } };
  }
  if (skills) {
    const { text, ...kept } = skills;
    record.skills = kept;
    out.push(`GAS_SKILLS_STATE=${quote(skills.state)}`);
    if (text) out.push(`GAS_SKILLS_FILE=${quote(fileFor("skills.md", text))}`);
  }
  const developer = await planDeveloperSkills({
    env,
    workdir,
    ...pins(env, env.AUDIT_DB || "./audit.db"),
    takenNames: skills?.state === "loaded" ? skills.skills : [],
  });
  // The stdio connector refuses project skills nobody named, as it refuses
  // such memory (tool_plane/server.js): stop here rather than hand the harness
  // a connector that will not start. Personal skills alone go through.
  if (config?.mcpServers?.axis?.command && developerSkillsTaint({ developer_skills: developer })) {
    console.error(
      "[harness-launch] GAS_DEVELOPER_SKILLS=on loaded project skills from a commit nobody named, and the stdio connector " +
        "has no taint cap to take them. Launch through the unified gateway, or name a commit you vouch for by GAS_PROJECT_MEMORY_REF.",
    );
    return 2;
  }
  if (developer) {
    const { text, ...kept } = developer;
    record.developer_skills = kept;
    out.push(`GAS_DEVELOPER_SKILLS_STATE=${quote(developer.state)}`);
    if (text) out.push(`GAS_DEVELOPER_SKILLS_FILE=${quote(fileFor("developer-skills.md", text))}`);
  }
  let harness = null;
  if (opt("--harness-version") !== undefined) {
    harness = placeRelease(opt("--harness") || "claude-code", opt("--harness-version"), env);
    record.harness = { name: harness.name, ...(harness.version ? { version: harness.version } : {}), release: harness.release };
  }
  // The registry hop reads the work's lockfile only at the commit the work
  // started at, so the work is pinned with the hop on, memory or not. Memory
  // from GAS_PROJECT_MEMORY_REF names a commit for the memory only, and does
  // not pin the work.
  if (
    String(env.GAS_REGISTRY_HOP ?? "").trim() === "on" &&
    !["work_start", "work"].includes(memory?.pinned_by) &&
    !["work_start", "work"].includes(developer?.pinned_by)
  ) {
    record.work_pin = pinWork({ workdir, ...pins(env, env.AUDIT_DB || "./audit.db") });
  }
  const launch = JSON.stringify(record);
  out.unshift(`export GAS_HARNESS_LAUNCH=${quote(launch)}`);
  if (opt("--record")) writeFileSync(opt("--record"), `${launch}\n`);
  if (config) {
    const target = `${mcpConfig}.launch.json`;
    // A stdio connector gets the record in its env; an HTTP gateway from its launcher.
    if (config.mcpServers?.axis?.command) config.mcpServers.axis.env = { ...axisEnv, GAS_HARNESS_LAUNCH: launch };
    writeFileSync(target, JSON.stringify(config, null, 2));
    out.push(`GAS_MCP_CONFIG=${quote(target)}`);
  }
  const m = memory;
  console.error(
    `[harness-launch] tools=${tools.join(",") || "none"}` +
      (m
        ? ` memory=${m.state}${m.reason ? ` (${m.reason})` : ""}` +
          (m.commit ? ` at ${m.commit.slice(0, 12)} (${m.pinned_by})` : "") +
          (m.files?.length ? ` files=${m.files.map((f) => f.path).join(",")}` : "") +
          (m.refused_imports?.length ? ` refused_imports=${m.refused_imports.length}` : "")
        : " memory=off") +
      ` prompt=${prompt.mode}` +
      (skills ? ` skills=${skills.state}${skills.reason ? ` (${skills.reason})` : ""}${skills.skills?.length ? ` ${skills.skills.join(",")}` : ""}` : "") +
      (developer
        ? ` developer_skills=${developer.state}${developer.reason ? ` (${developer.reason})` : ""}` +
          (developer.skills?.length ? ` ${developer.skills.map((s) => `${s.name}:${s.source}:${s.state}`).join(",")}` : "")
        : "") +
      (harness ? ` harness=${harness.name}@${harness.version ?? "?"} (${harness.release})` : ""),
  );
  if (harness && harness.release !== "pinned") {
    console.error(
      harness.release === "qualified"
        ? `[harness-launch] ${harness.name} ${harness.version} is qualified, not pinned (${harness.pinned}): it runs only behind a gateway with GAS_UNGOVERNED_TOOLS=refuse.`
        : `[harness-launch] ${harness.name} ${harness.version ?? "(unreadable version)"} is neither pinned (${harness.pinned ?? "none"}) nor qualified: a gateway with GAS_HARNESS_QUALIFICATION=enforce refuses its model calls.`,
    );
  }
  process.stdout.write(`${out.join("\n")}\n`);
  return 0;
}

process.exitCode = await main(process.argv.slice(2));
