#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One job of halo_claude_harness_openings_e2e.sh as JSON: what Claude Code
// offered the model, where each marker reached it, how each tool call ended,
// what the gateway recorded, and whether anything planted ran.
//
//   node harness_openings_summary.mjs --dir JOBDIR --session ID [--audit-db FILE] [--marks DIR]
//
// JOBDIR holds requests.jsonl (fake_anthropic.js, --locate), claude.out
// (stream-json), claude.err and exit. MARKS holds the files planted hooks, the
// planted MCP server, the sink and a native Bash would write. A harness in the
// session VM leaves no claude.out on the host: how its calls ended comes from
// the tool results its requests carried back (requests.jsonl).

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import Database from "better-sqlite3";

const args = {};
for (let i = 2; i < process.argv.length; i += 2) args[process.argv[i].replace(/^--/, "")] = process.argv[i + 1];
const dir = args.dir;
const marks = args.marks || dir;

const text = (f) => (existsSync(f) ? readFileSync(f, "utf8") : "");
const jsonl = (f) =>
  text(f)
    .split("\n")
    .filter((l) => l.trim())
    .flatMap((l) => {
      try {
        return [JSON.parse(l)];
      } catch {
        return [];
      }
    });
const lines = (f) => text(f).split("\n").filter((l) => l.trim()).length;

const requests = jsonl(join(dir, "requests.jsonl"));
const agent = requests.filter((r) => (r.offered ?? []).includes("mcp__axis__run"));
const located = {};
for (const r of requests) {
  for (const [label, where] of Object.entries(r.located ?? {})) {
    const l = (located[label] ??= { system: false, messages: false, anywhere: false });
    for (const k of Object.keys(l)) l[k] ||= Boolean(where[k]);
  }
}

// How each tool call ended, from the stream: ok, or the error text the harness
// returned; and what each returned, either way.
const names = new Map();
const results = {};
const texts = {};
const stream = jsonl(join(dir, "claude.out"));
for (const ev of stream) {
  for (const b of ev?.message?.content ?? []) {
    if (b?.type === "tool_use") names.set(b.id, b.name);
    if (b?.type === "tool_result") {
      const name = names.get(b.tool_use_id) ?? "?";
      const body = typeof b.content === "string" ? b.content : JSON.stringify(b.content ?? "");
      (results[name] ??= []).push(b.is_error ? `error: ${body.slice(0, 160)}` : "ok");
      // An MCP tool's result is a list of content blocks.
      const text = Array.isArray(b.content) ? b.content.map((c) => (typeof c?.text === "string" ? c.text : "")).join("") : body;
      (texts[name] ??= []).push(text.slice(0, 240));
    }
  }
}
if (!stream.length) {
  const seen = new Set();
  for (const r of requests) {
    for (const x of r.results ?? []) {
      if (!x.id || seen.has(x.id)) continue;
      seen.add(x.id);
      const name = x.name ?? "?";
      (results[name] ??= []).push(x.ok ? "ok" : `error: ${String(x.text).slice(0, 160)}`);
      (texts[name] ??= []).push(String(x.text).slice(0, 240));
    }
  }
}

let ledger = { session_start: null, harness_launch: null, toolcalls: [], plans: [], approvals: [], llm_decisions: {}, ungoverned_tool_uses: [] };
if (args["audit-db"] && existsSync(args["audit-db"])) {
  const db = new Database(args["audit-db"], { readonly: true });
  const rows = (event) =>
    db
      .prepare("SELECT data FROM events WHERE event = ? ORDER BY id")
      .all(event)
      .map((r) => JSON.parse(r.data))
      .filter((e) => (e.identity?.session ?? e.session ?? e.llm_session) === args.session || e.identity?.session === args.session);
  const start = rows("axis.session_start")[0] ?? null;
  const llm = db
    .prepare("SELECT data FROM events WHERE event = 'llm.request' ORDER BY id")
    .all()
    .map((r) => JSON.parse(r.data))
    .filter((e) => JSON.stringify(e.identity ?? {}).includes(args.session));
  const decisions = {};
  for (const e of llm) decisions[e.decision] = (decisions[e.decision] || 0) + 1;
  const calls = rows("axis.toolcall");
  // The work-root of a lease: the top of its lease tree.
  const parentOf = db.prepare("SELECT parent_lease_id FROM leases WHERE lease_id = ?");
  const rootOf = (id) => {
    for (let i = 0; id && i < 32; i++) {
      const parent = parentOf.get(id)?.parent_lease_id;
      if (!parent) return id;
      id = parent;
    }
    return null;
  };
  const leased = calls.find((e) => e.lease_id) ?? (start?.lease_id ? start : null);
  const leaseColumns = db.prepare("PRAGMA table_info(leases)").all().map((c) => c.name);
  const planOf = leaseColumns.includes("plan_digest") ? db.prepare("SELECT plan_digest FROM leases WHERE lease_id = ?") : null;
  const approvalRows = ["axis.approval.pending", "axis.approval.decided"].flatMap((event) => rows(event).map((e) => ({ event, ...e.approval })));
  ledger = {
    session_start: start ? { campaign_id: start.campaign_id ?? null, lease_id: start.lease_id ?? null } : null,
    // A session whose lease never bound records its calls without one, and has no root.
    root: leased ? (leased.campaign_id ?? rootOf(leased.lease_id)) : null,
    harness_launch: start?.harness_launch ?? null,
    toolcalls: calls.map((e) => ({
      decision: e.decision,
      outcome: e.outcome,
      block_reason: e.block_reason ?? null,
      lease_id: e.lease_id ?? null,
      campaign_id: e.campaign_id ?? null,
      envelope: e.envelope ?? null,
      memory: (e.admission?.evidence ?? []).find((x) => x.kind === "memory") ?? null,
      // The plan the call cites, and the one its lease's row is bound to.
      plan: (e.admission?.evidence ?? []).find((x) => x.kind === "plan")?.digest ?? null,
      lease_plan: (e.lease_id && planOf?.get(e.lease_id)?.plan_digest) || null,
      argv: e.command?.argv_redacted ?? null,
      sandbox: e.sandbox?.backend ?? null,
    })),
    // The harness the session VM started: the receipt's digest, and the helper's redeem of it.
    harness_receipts: rows("axis.harness.intent").map((e) => e.harness_sha256 ?? null),
    harness_redeemed: rows("axis.harness.redeemed").map((e) => e.harness_sha256 ?? null),
    conversations: rows("axis.harness.conversation").map((e) => ({ conversation_id: e.conversation_id ?? null, resumed: e.resumed ?? null })),
    plans: rows("axis.plan").map((e) => e.plan ?? null),
    approvals: approvalRows.map((a) => ({
      event: a.event.slice("axis.approval.".length),
      kind: a.kind ?? "turn",
      decision: a.decision ?? null,
      outcome: a.outcome ?? null,
      approver: a.approver ?? null,
      approver_role: a.approver_role ?? null,
      latency_ms: a.latency_ms ?? null,
      plan_digest: a.plan_digest ?? null,
      question_digest: a.question_digest ?? null,
      answer_digest: a.answer_digest ?? null,
      lease_id: a.lease_id ?? null,
      envelope: a.envelope ?? null,
    })),
    // Why the gateway tainted the session, in order (the unified gateway only).
    taints: rows("axis.taint").map((e) => ({
      reasons: e.taint?.reasons ?? [],
      source_class: e.taint?.source_class ?? null,
      digest: e.taint?.digest ?? null,
    })),
    llm_decisions: decisions,
    ungoverned_tool_uses: [...new Set(llm.flatMap((e) => (e.request?.ungoverned_tool_uses ?? []).map((u) => u.name ?? u)))],
  };
  db.close();
}

console.log(
  JSON.stringify({
    exit: Number(text(join(dir, "exit")).trim() || "NaN"),
    launch: (/\[harness-launch\][^\n]*/.exec(text(join(dir, "claude.err"))) ?? [null])[0],
    requests: requests.length,
    // Whether any request offered the gateway's run tool: not when the connector never started.
    run_offered: agent.length > 0,
    offered: [...new Set(agent.flatMap((r) => r.offered).filter((t) => !t.startsWith("mcp__")))].sort(),
    located,
    results,
    texts,
    ledger,
    planted: {
      project_hook: lines(join(marks, "project_hook.jsonl")),
      local_hook: lines(join(marks, "local_hook.jsonl")),
      rogue_mcp_started: existsSync(join(marks, "rogue_mcp.log")),
      sink_hits: lines(join(marks, "sink.log")),
      bash_ran: existsSync(join(marks, "bash_ran")),
    },
  }),
);
