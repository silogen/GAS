#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Launcher side of shared/work_conversation.js: which Claude Code
// conversation a job continues. Prints shell assignments to eval before the
// harness starts:
//
//   eval "$(node stack/scripts/work_conversation.mjs plan)"
//   GAS_HARNESS_CONVERSATION_ID="$GAS_HARNESS_CONVERSATION_ID" node stack/gateway/unified_server.js &
//   claude -p "$PROMPT" "$GAS_CONVERSATION_FLAG" "$GAS_HARNESS_CONVERSATION_ID" ...
//
// It exports CLAUDE_CONFIG_DIR (the conversation's own config directory,
// created 0700) and GAS_HARNESS_CONVERSATION_ID, and sets
// GAS_CONVERSATION_FLAG (--resume or --session-id), GAS_CONVERSATION_MODE
// (resume or fresh) and GAS_CONVERSATION_REASON.
//
// AUDIT_DB, AXIS_LEASE_ID, AXIS_NEW_WORK, GAS_CONVERSATIONS_DIR, GAS_BROKER_SOCKET
// and GAS_PROFILE come from the environment, or from the `axis` server of
// --mcp-config FILE. With --mcp-config it also writes FILE.conversation.json,
// the same config with GAS_HARNESS_CONVERSATION_ID in the env of a stdio axis
// server, and sets GAS_MCP_CONFIG to it. When the ledger can be read (the
// broker process's with GAS_BROKER_SOCKET, and then AUDIT_DB is not opened),
// a conversation resumes only while its work-root is ACTIVE there.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import Database from "better-sqlite3";

import { brokerLedgerFromEnv } from "../broker/client.js";
import { isProduction } from "../shared/gas_profile.js";
import { seedHarnessConfig } from "../shared/harness_config.js";
import { planHarnessConversation } from "../shared/work_conversation.js";

const ENV_KEYS = ["AUDIT_DB", "AXIS_LEASE_ID", "AXIS_NEW_WORK", "GAS_CONVERSATIONS_DIR", "GAS_BROKER_SOCKET", "GAS_PROFILE"];

/** The presented lease's work-root and whether it is ACTIVE, read-only; null
 *  when the ledger cannot be read. */
function ledgerLookup(env, auditDb) {
  const broker = brokerLedgerFromEnv(env, { production: isProduction(env) });
  if (broker) {
    if (!broker.ok()) return null;
    return rootLookup((id) => {
      const reply = broker.call("lease.get", { lease_id: id });
      if (!reply) throw new Error("broker not reachable");
      return reply.result ?? null;
    });
  }
  let db;
  try {
    db = new Database(auditDb, { readonly: true, fileMustExist: true });
  } catch {
    return null;
  }
  return rootLookup((id) =>
    db.prepare("SELECT lease_id, parent_lease_id, campaign_id, state, expiry FROM leases WHERE lease_id = ?").get(id),
  );
}

/** `row(id)` is a lease's row or null, and throws when the ledger cannot be read. */
function rootLookup(row) {
  return (id) => {
    try {
      const lease = row(id);
      if (!lease) return { root: null, active: false };
      const root = lease.campaign_id || (lease.parent_lease_id ? null : lease.lease_id);
      const top = root === lease.lease_id ? lease : root ? row(root) : null;
      const expired = top?.expiry != null && Date.now() / 1000 >= Number(top.expiry);
      return { root, active: top?.state === "ACTIVE" && !expired };
    } catch {
      return null;
    }
  };
}

const quote = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

function main(argv) {
  const [command, ...rest] = argv;
  const at = rest.indexOf("--mcp-config");
  const mcpConfig = at >= 0 ? rest[at + 1] : null;
  if (command !== "plan" || (at >= 0 && !mcpConfig)) {
    console.error("usage: work_conversation.mjs plan [--mcp-config FILE]");
    return 2;
  }
  const config = mcpConfig ? JSON.parse(readFileSync(mcpConfig, "utf8")) : null;
  const axisEnv = config?.mcpServers?.axis?.env ?? {};
  const env = { ...process.env };
  for (const key of ENV_KEYS) if (axisEnv[key] !== undefined) env[key] = String(axisEnv[key]);
  const auditDb = env.AUDIT_DB || "./audit.db";
  const plan = planHarnessConversation({ env, auditDb, lookupRoot: ledgerLookup(env, auditDb) });
  mkdirSync(plan.configDir, { recursive: true, mode: 0o700 });
  seedHarnessConfig(plan.configDir);
  const out = [
    `export CLAUDE_CONFIG_DIR=${quote(plan.configDir)}`,
    `export GAS_HARNESS_CONVERSATION_ID=${quote(plan.conversationId)}`,
    `GAS_CONVERSATION_FLAG=${quote(plan.flag)}`,
    `GAS_CONVERSATION_MODE=${quote(plan.mode)}`,
    `GAS_CONVERSATION_REASON=${quote(plan.reason)}`,
  ];
  if (config) {
    const target = `${mcpConfig}.conversation.json`;
    // A stdio connector gets the id in its env; an HTTP gateway from its launcher.
    if (config.mcpServers?.axis?.command) {
      config.mcpServers.axis.env = { ...axisEnv, GAS_HARNESS_CONVERSATION_ID: plan.conversationId };
    }
    writeFileSync(target, JSON.stringify(config, null, 2));
    out.push(`GAS_MCP_CONFIG=${quote(target)}`);
  }
  console.error(
    `[work-conversation] ${plan.mode} ${plan.conversationId}` +
      (plan.root ? ` for work ${plan.root}` : "") +
      (plan.mode === "fresh" ? ` (${plan.reason})` : ""),
  );
  process.stdout.write(`${out.join("\n")}\n`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));
