#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Launcher side of shared/harness_launch.js: what this launch opens of Claude
// Code itself. Prints shell assignments to eval before the harness starts:
//
//   eval "$(node stack/scripts/harness_launch.mjs plan --workdir "$PWD" --mcp-config "$MCP_JSON")"
//   claude -p "$PROMPT" ${GAS_PROJECT_MEMORY_FILE:+--append-system-prompt "$(cat "$GAS_PROJECT_MEMORY_FILE")"} \
//     --mcp-config "$GAS_MCP_CONFIG" ...
//
// It exports GAS_HARNESS_LAUNCH, the record, for a gateway started after it
// (--record FILE also writes it to FILE), and sets GAS_PROJECT_MEMORY_STATE
// and, when the memory passed the screen, GAS_PROJECT_MEMORY_FILE (mode 600).
// With --mcp-config it writes FILE.launch.json, the same config with
// GAS_HARNESS_LAUNCH in the env of a stdio axis server, and sets
// GAS_MCP_CONFIG to it.
//
// A work's memory commit is pinned in the Claude Code config directory of its
// conversation: CLAUDE_CONFIG_DIR as work_conversation.mjs planned it, or, for
// a work whose conversation starts afresh, the one the work is bound to.
// AUDIT_DB, AXIS_LEASE_ID, AXIS_NEW_WORK and GAS_CONVERSATIONS_DIR come from
// the environment, or from the axis server of --mcp-config.
//
// Memory through a stdio connector needs GAS_PROJECT_MEMORY_REF (the
// connector has no taint cap); without it the plan stops, exit 2. So does a
// GAS_PROJECT_MEMORY_REF that is not a full commit id, or names no commit.

import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import Database from "better-sqlite3";

import { HARNESS_LAUNCH_VERSION, harnessTools, projectMemoryMode } from "../shared/harness_launch.js";
import { isCommitId, pinPath, pinWork, planProjectMemory } from "../shared/project_memory.js";
import { safeLeaseId } from "../shared/state_namespace.js";
import { conversationsDir, harnessConfigDir, readBinding, safeConversationId } from "../shared/work_conversation.js";

const ENV_KEYS = ["AUDIT_DB", "AXIS_LEASE_ID", "AXIS_NEW_WORK", "GAS_CONVERSATIONS_DIR", "GAS_REGISTRY_HOP"];
const quote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
const flag = (v) => /^(1|true|yes|on)$/i.test(String(v ?? "").trim());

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

async function main(argv) {
  const [command, ...rest] = argv;
  const opt = (name) => {
    const at = rest.indexOf(name);
    return at >= 0 ? rest[at + 1] : undefined;
  };
  const mcpConfig = opt("--mcp-config");
  const workdir = resolve(opt("--workdir") || process.cwd());
  if (command !== "plan" || (rest.includes("--mcp-config") && !mcpConfig)) {
    console.error("usage: harness_launch.mjs plan [--workdir DIR] [--mcp-config FILE] [--out DIR] [--record FILE]");
    return 2;
  }
  const config = mcpConfig ? JSON.parse(readFileSync(mcpConfig, "utf8")) : null;
  const axisEnv = config?.mcpServers?.axis?.env ?? {};
  const env = { ...process.env };
  for (const key of ENV_KEYS) if (axisEnv[key] !== undefined) env[key] = String(axisEnv[key]);

  let tools;
  let toolMode;
  let memoryMode;
  try {
    ({ mode: toolMode, tools } = harnessTools(env));
    memoryMode = projectMemoryMode(env);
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
    if (text) {
      const dir = opt("--out") || mkdtempSync(join(process.env.TMPDIR || tmpdir(), "gas-memory-"));
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const file = join(dir, "project-memory.md");
      writeFileSync(file, text, { mode: 0o600 });
      out.push(`GAS_PROJECT_MEMORY_FILE=${quote(file)}`);
    }
  }
  // The registry hop reads the work's lockfile only at the commit the work
  // started at, so the work is pinned with the hop on, memory or not. Memory
  // from GAS_PROJECT_MEMORY_REF names a commit for the memory only, and does
  // not pin the work.
  if (String(env.GAS_REGISTRY_HOP ?? "").trim() === "on" && !["work_start", "work"].includes(memory?.pinned_by)) {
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
        : " memory=off"),
  );
  process.stdout.write(`${out.join("\n")}\n`);
  return 0;
}

process.exitCode = await main(process.argv.slice(2));
