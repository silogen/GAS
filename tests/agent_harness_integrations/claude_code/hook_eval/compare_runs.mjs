#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Compares the CLAUDE_HOOK=off and CLAUDE_HOOK=log runs of off_vs_log.sh and
// prints one JSON line. Exits 1 if the hook changed anything but logging:
// different canonical records, different tool results, a different prompt, or
// hook events that are missing, unjoined, or in the canonical index.
//
//   node compare_runs.mjs OFF_DIR LOG_DIR HEC_DUMP

import { existsSync, readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { join } from "node:path";
import { SqliteAuditReader } from "../../../../stack/shared/audit_reader.js";
import { HookSpool } from "../../../../stack/claude_code_hook/spool.js";

const [offDir, logDir, hecDump] = process.argv.slice(2);

const jsonl = (f) =>
  existsSync(f)
    ? readFileSync(f, "utf8")
        .split("\n")
        .filter((l) => l.trim())
        .map((l) => {
          try {
            return JSON.parse(l);
          } catch {
            return null;
          }
        })
        .filter(Boolean)
    : [];

async function toolcalls(dir) {
  const path = join(dir, "audit.db");
  if (!existsSync(path)) return [];
  return new SqliteAuditReader({ dbPath: path }).query({ event: "axis.toolcall" });
}

/** A canonical record without what legitimately differs between two runs:
 *  times, ids, the lease each run mints, the connector's per-process nonce in
 *  command_id (run:<session>:<nonce>:<seq>), and the hash chain over them. */
function stable(e) {
  const c = structuredClone(e);
  for (const k of ["time", "event_id", "trace_id", "span_id", "parent_span_id"]) delete c[k];
  for (const k of ["lease_id", "campaign_id", "node_id", "handle_id", "prev_hash"]) delete c[k];
  if (typeof c.command_id === "string") c.command_id = c.command_id.replace(/^(run:.+):[0-9a-f]{8}(:\d+)$/, "$1$2");
  if (c.harness) delete c.harness.tool_use_id;
  if (c.result) delete c.result.duration_ms;
  if (c.admission?.engine) delete c.admission.engine.latency_ms;
  return c;
}

/** The tool results Claude Code sent back to the model, in order. */
function toolResults(dir) {
  const out = [];
  for (const line of jsonl(join(dir, "claude.out"))) {
    if (line.type !== "user") continue;
    for (const block of line.message?.content ?? []) {
      if (block.type !== "tool_result") continue;
      const content = Array.isArray(block.content) ? block.content.map((c) => c.text ?? "").join("") : block.content;
      out.push({ is_error: Boolean(block.is_error), content });
    }
  }
  return out;
}

/** The system prompt of the first agent turn, with the run's directory taken out. */
function prompt(dir) {
  const first = jsonl(join(dir, "requests.jsonl")).find((r) => (r.offered ?? []).includes("mcp__axis__run"));
  if (!first) return null;
  return JSON.stringify({ system: first.system?.text, offered: first.offered }).split(dir).join("<run>");
}

const off = await toolcalls(offDir);
const log = await toolcalls(logDir);
const differences = [];
if (off.length === 0) differences.push("the off run recorded no tool calls");
if (!isDeepStrictEqual(off.map(stable), log.map(stable))) differences.push("the canonical axis.toolcall records differ");
const offResults = toolResults(offDir);
if (!isDeepStrictEqual(offResults, toolResults(logDir))) differences.push("the tool results handed to the model differ");
if (prompt(offDir) !== prompt(logDir)) differences.push("the model was shown a different prompt or tool list");

// The spool can hold a provisional and a complete version of one event; count
// each event once, as its last version, the way the drain reads it.
const spooled = (dir) =>
  existsSync(join(dir, "hook.spool.jsonl")) ? new HookSpool(join(dir, "hook.spool.jsonl")).all().events : [];
const hookEvents = spooled(logDir);
const canonicalIds = new Set(log.map((e) => e.harness?.tool_use_id).filter(Boolean));
const joined = hookEvents.filter((e) => canonicalIds.has(e.harness?.tool_use_id)).length;
const envelopes = jsonl(hecDump);
// Delivery is at-least-once, so the hook index can also hold an earlier
// version of an event; what must be there is each event's last version.
const hookIndex = envelopes.filter((e) => e.index === "axis_cc_hook").map((e) => e.event);
const inHookIndex = hookEvents.filter((e) => hookIndex.some((h) => isDeepStrictEqual(h, e))).length;
const inCanonicalIndex = envelopes.filter((e) => e.index !== "axis_cc_hook").length;
if (spooled(offDir).length) differences.push("the off run wrote hook events");
if (hookEvents.length !== log.length) differences.push(`${hookEvents.length} hook events for ${log.length} tool calls`);
if (joined !== log.length) differences.push(`${joined} of ${log.length} tool calls have a joined hook event`);
if (inHookIndex !== hookEvents.length) {
  differences.push(`${inHookIndex} of ${hookEvents.length} hook events reached the hook index in their last version`);
}
if (!hookIndex.every((h) => hookEvents.some((e) => e.event_id === h.event_id))) {
  differences.push("the hook index holds events that were never spooled");
}
if (inCanonicalIndex) differences.push(`${inCanonicalIndex} events reached a non-hook index`);

const verdicts = hookEvents.map((e) => e.engine?.verdict ?? null);
const decisions = log.map((e) => e.decision);
console.log(
  JSON.stringify({
    identical: differences.length === 0,
    toolcalls: { off: off.length, log: log.length },
    tool_results: offResults.length,
    hook_events: hookEvents.length,
    hook_joined: joined,
    hook_index: inHookIndex,
    hook_index_copies: hookIndex.length,
    canonical_index: inCanonicalIndex,
    connector_decisions: decisions,
    defenseclaw_verdicts: verdicts,
    exit: { off: readFileSync(join(offDir, "exit"), "utf8").trim(), log: readFileSync(join(logDir, "exit"), "utf8").trim() },
    differences,
  }),
);
process.exit(differences.length ? 1 : 0);
