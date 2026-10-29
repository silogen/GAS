// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The harness install a session's calls come from: one stable id per user and
// harness on this machine, agt-<uuid>, kept beside the ledger and outside the
// state root, so no lease directory holds it and no sandbox can read or
// replace it:
//
//   <AUDIT_DB stem>.agents/<user>/<harness>.json   {agent_id}   (GAS_AGENTS_DIR overrides)
//
// GAS_AGENT_ID pins it, for an installer that manages its own ids. Like
// campaign_id it is attribution: it names which install a person acted
// through, and grants nothing.

import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, parse as parsePath, resolve } from "node:path";

import { DEFAULT_HARNESS, safeConversationId } from "./work_conversation.js";

const AGENT_ID_RE = /^agt-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function safeAgentId(id) {
  const s = String(id || "").trim().toLowerCase();
  return AGENT_ID_RE.test(s) ? s : null;
}

function safeName(s) {
  const name = String(s || "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64);
  return name === "" || name === "." || name === ".." ? "_" : name;
}

export function agentsDir(auditDb, env = process.env) {
  const pin = String(env.GAS_AGENTS_DIR || "").trim();
  if (pin) return resolve(pin);
  const db = parsePath(resolve(auditDb || "./audit.db"));
  return join(db.dir, `${db.name}.agents`);
}

/** The agent id of `user` on `harness`, minted on first use. Null when it can
 *  be neither read nor written; the rows then carry none. */
export function resolveAgentId({ env = process.env, auditDb, user, harness }) {
  const pinned = safeAgentId(env.GAS_AGENT_ID);
  if (pinned) return pinned;
  // No ledger path and no directory named: nowhere of its own to keep it (not
  // the working directory, as the wallet does not).
  if (!auditDb && !String(env.GAS_AGENTS_DIR || "").trim()) return null;
  const dir = join(agentsDir(auditDb, env), safeName(user));
  const file = join(dir, `${safeName(harness)}.json`);
  try {
    const found = safeAgentId(JSON.parse(readFileSync(file, "utf8")).agent_id);
    if (found) return found;
  } catch {
    /* not minted yet */
  }
  try {
    const agent_id = `agt-${randomUUID()}`;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, `${JSON.stringify({ agent_id, user: String(user ?? ""), harness: String(harness ?? ""), minted_at: Date.now() / 1000 })}\n`, { mode: 0o600 });
    renameSync(tmp, file);
    return agent_id;
  } catch {
    return null;
  }
}

/** What a session's rows say about where its calls come from: the agent id of
 *  the session's user on GAS_HARNESS, and the conversation the launcher named
 *  (GAS_HARNESS_CONVERSATION_ID), the one bound to the work. */
export function sessionHarness({ env = process.env, auditDb, user }) {
  const harness = String(env.GAS_HARNESS || DEFAULT_HARNESS).replace(/[^A-Za-z0-9._-]/g, "").slice(0, 64) || DEFAULT_HARNESS;
  return {
    agentId: resolveAgentId({ env, auditDb, user, harness }),
    conversationId: safeConversationId(env.GAS_HARNESS_CONVERSATION_ID),
  };
}
