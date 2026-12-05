// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The harness conversation goes with the work.
//
// Claude Code keeps a conversation in its own store, a JSONL transcript under
// $CLAUDE_CONFIG_DIR/projects/<cwd>/<session id>.jsonl, and `claude --resume
// <id>` continues it. GAS never stores or reads the transcript. It records
// which conversation belongs to which work, and gives each conversation a
// Claude Code config directory of its own that outlives the job:
//
//   <AUDIT_DB stem>.conversations/          (GAS_CONVERSATIONS_DIR overrides)
//     <root lease id>.json                  {harness, conversation_id}
//     claude/<conversation id>/             CLAUDE_CONFIG_DIR for its jobs
//     pins/<root lease id>.json             the work's commit when no launcher
//                                           pinned it (workPinPath)
//
// Beside the ledger, outside the state root: no lease directory contains it,
// so no sandbox sees or syncs it.
//
// The launcher plans (planHarnessConversation): AXIS_LEASE_ID resumes the
// conversation bound to that work, if its transcript is still there and the
// ledger still holds the work-root ACTIVE; AXIS_NEW_WORK, or anything else,
// starts a new one with a fresh id. It hands the id to the gateway
// (GAS_HARNESS_CONVERSATION_ID), which binds it (bindHarnessConversation) to
// the root the broker granted this session, and to no other. The ledger
// records the id (axis.harness.conversation), never the conversation.

import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, parse as parsePath, resolve } from "node:path";

import { safeLeaseId } from "./state_namespace.js";

export const DEFAULT_HARNESS = "claude-code";
const CONVERSATION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function safeConversationId(id) {
  const s = String(id || "").trim().toLowerCase();
  return CONVERSATION_ID_RE.test(s) ? s : null;
}

export function conversationsDir(auditDb, env = process.env) {
  const pin = String(env.GAS_CONVERSATIONS_DIR || "").trim();
  if (pin) return resolve(pin);
  const db = parsePath(resolve(auditDb || "./audit.db"));
  return join(db.dir, `${db.name}.conversations`);
}

/** The Claude Code config directory of one conversation. */
export function harnessConfigDir(dir, conversationId) {
  const id = safeConversationId(conversationId);
  return id ? join(dir, "claude", id) : null;
}

/**
 * A work's pin taken by the gateway, from the checkout the project door
 * received before its first turn: an installed desk's harness starts with no
 * launcher, so no conversation of its own to pin beside.
 */
export function workPinPath(dir, rootLeaseId) {
  const root = safeLeaseId(rootLeaseId);
  return root ? join(dir, "pins", `${root}.json`) : null;
}

export function readBinding(dir, rootLeaseId) {
  const root = safeLeaseId(rootLeaseId);
  if (!root) return null;
  try {
    const raw = JSON.parse(readFileSync(join(dir, `${root}.json`), "utf8"));
    const conversation_id = safeConversationId(raw.conversation_id);
    return conversation_id ? { harness: String(raw.harness || DEFAULT_HARNESS), conversation_id } : null;
  } catch {
    return null;
  }
}

function writeBinding(dir, rootLeaseId, binding) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, `${rootLeaseId}.json`);
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ ...binding, bound_at: Date.now() / 1000 })}\n`, { mode: 0o600 });
  renameSync(tmp, file);
}

/** Is the conversation's transcript in its config directory? */
export function transcriptExists(configDir, conversationId) {
  const id = safeConversationId(conversationId);
  if (!configDir || !id) return false;
  let projects;
  try {
    projects = readdirSync(join(configDir, "projects"), { withFileTypes: true });
  } catch {
    return false;
  }
  return projects.some((p) => p.isDirectory() && existsSync(join(configDir, "projects", p.name, `${id}.jsonl`)));
}

function envFlag(env, name) {
  return /^(1|true|yes|on)$/i.test(String(env[name] ?? "").trim());
}

/**
 * Gateway side, once the broker has bound this session's work-root: binds
 * GAS_HARNESS_CONVERSATION_ID (set by the launcher) to that root. Returns
 * what to record, or null when the launcher named no conversation.
 */
export function bindHarnessConversation({ env = process.env, auditDb, rootLeaseId }) {
  const conversation_id = safeConversationId(env.GAS_HARNESS_CONVERSATION_ID);
  const root = safeLeaseId(rootLeaseId);
  if (!conversation_id || !root) return null;
  const harness = String(env.GAS_HARNESS || DEFAULT_HARNESS).replace(/[^A-Za-z0-9._-]/g, "").slice(0, 64) || DEFAULT_HARNESS;
  const dir = conversationsDir(auditDb, env);
  const resumed = readBinding(dir, root)?.conversation_id === conversation_id;
  writeBinding(dir, root, { harness, conversation_id, root_lease_id: root });
  return { harness, conversation_id, resumed };
}

/**
 * Launcher side, before the harness starts: which conversation this job
 * continues. `lookupRoot(id)` (optional) reads the ledger: the work-root of
 * a presented lease id and whether it is ACTIVE; without one, a presented id
 * is taken as the root and the gateway alone judges it.
 *
 * @returns {{ mode: "resume" | "fresh", conversationId: string, configDir: string,
 *   flag: "--resume" | "--session-id", root: string | null, reason: string }}
 */
export function planHarnessConversation({ env = process.env, auditDb, lookupRoot = null, newId = randomUUID }) {
  const dir = conversationsDir(auditDb, env);
  const fresh = (reason, root = null) => {
    const conversationId = safeConversationId(newId());
    return { mode: "fresh", conversationId, configDir: harnessConfigDir(dir, conversationId), flag: "--session-id", root, reason };
  };
  if (envFlag(env, "AXIS_NEW_WORK")) return fresh("new_work");
  const presented = safeLeaseId(env.AXIS_LEASE_ID);
  if (!presented) return fresh("no_resume");
  let root = presented;
  if (lookupRoot) {
    const found = lookupRoot(presented);
    if (found && !found.active) return fresh("work_not_active", found.root ?? null);
    if (found?.root) root = found.root;
  }
  const binding = readBinding(dir, root);
  if (!binding) return fresh("no_conversation", root);
  const configDir = harnessConfigDir(dir, binding.conversation_id);
  if (!transcriptExists(configDir, binding.conversation_id)) return fresh("transcript_missing", root);
  return { mode: "resume", conversationId: binding.conversation_id, configDir, flag: "--resume", root, reason: "resumed" };
}
