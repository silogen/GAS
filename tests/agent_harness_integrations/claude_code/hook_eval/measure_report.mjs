#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Summarises measure.sh's runs, per mode:
//   - tool calls, and how long each took as the model server saw it (from the
//     request that asked for the call to the request carrying its result)
//   - how long the hook itself ran
//   - with the hook: how many calls have a hook record, joined on tool_use_id;
//     how many the hook sent itself and how many only the drain delivered; how
//     many reached the Splunk hook index (with SPLUNK_SEARCH_* set); and hook
//     records with no canonical partner, which are an alarm, not a statistic
//   - the AMD engine's decision on each call next to DefenseClaw's verdict
//
//   node measure_report.mjs OUTDIR [--json]

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { SqliteAuditReader, SplunkAuditReader } from "../../../../stack/shared/audit_reader.js";
import { readTokenFile } from "../../../../stack/shared/secret_file.js";
import { HookSpool } from "../../../../stack/claude_code_hook/spool.js";
import { CUT_SHORT } from "../../../../stack/claude_code_hook/hook_event.js";

const OUT = process.argv[2];
const asJson = process.argv.includes("--json");
const run = Object.fromEntries(
  readFileSync(join(OUT, "run.txt"), "utf8")
    .trim()
    .split(/\s+/)
    .map((kv) => kv.split("=")),
);
const delay = Number(run.delay_ms ?? 0);

const lines = (f) => (existsSync(f) ? readFileSync(f, "utf8").split("\n").filter((l) => l.trim()) : []);
const jsonl = (f) => lines(f).map((l) => JSON.parse(l));
const pct = (xs, p) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
};
const median = (xs) => pct(xs, 50);

const splunk = process.env.SPLUNK_SEARCH_URL
  ? new SplunkAuditReader({
      url: process.env.SPLUNK_SEARCH_URL,
      index: process.env.CLAUDE_HOOK_SPLUNK_INDEX || "axis_cc_hook",
      username: process.env.SPLUNK_SEARCH_USER,
      password: process.env.SPLUNK_SEARCH_PASSWORD_FILE ? readTokenFile(process.env.SPLUNK_SEARCH_PASSWORD_FILE) : undefined,
    })
  : null;

async function session(dir) {
  const [exit, start, end] = readFileSync(join(dir, "session.txt"), "utf8").trim().split(" ").map(Number);
  const turns = jsonl(join(dir, "requests.jsonl")).filter((r) => (r.offered ?? []).includes("mcp__axis__run"));
  const roundTrips = turns.slice(1).map((r, i) => r.t - turns[i].t - delay);
  const hookMs = lines(join(dir, "hook_ms.txt")).map((l) => {
    const [a, b] = l.split(" ").map(Number);
    return b - a;
  });
  const toolcalls = existsSync(join(dir, "audit.db"))
    ? await new SqliteAuditReader({ dbPath: join(dir, "audit.db") }).query({ event: "axis.toolcall" })
    : [];
  const spoolPath = join(dir, "hook.spool.jsonl");
  const hooked = existsSync(spoolPath) ? new HookSpool(spoolPath).all().events : [];
  const sessionId = toolcalls[0]?.identity?.session ?? null;
  let inSplunk = null;
  if (splunk && hooked.length && sessionId) {
    const rows = await splunk.query({ session: sessionId });
    inSplunk = new Set(rows.map((e) => e.event_id)).size;
  }
  return {
    exit,
    wallMs: end - start,
    roundTrips,
    hookMs,
    toolcalls,
    hooked,
    sentByHook: Number(existsSync(join(dir, "sent_by_hook.txt")) ? readFileSync(join(dir, "sent_by_hook.txt"), "utf8").trim() || 0 : 0),
    sentAfterDrain: existsSync(spoolPath) ? new HookSpool(spoolPath).sentIds().size : 0,
    inSplunk,
  };
}

const report = {};
for (const mode of readdirSync(OUT).filter((d) => statSync(join(OUT, d)).isDirectory()).sort()) {
  const sessions = [];
  for (const n of readdirSync(join(OUT, mode)).sort((a, b) => a - b)) sessions.push(await session(join(OUT, mode, n)));
  const calls = sessions.flatMap((s) => s.toolcalls);
  const hooked = sessions.flatMap((s) => s.hooked);
  const byId = new Map(hooked.filter((h) => h.harness?.tool_use_id).map((h) => [h.harness.tool_use_id, h]));
  const canonicalIds = new Set(calls.map((c) => c.harness?.tool_use_id).filter(Boolean));
  const joined = calls.filter((c) => byId.has(c.harness?.tool_use_id));
  const agreement = {};
  for (const c of joined) {
    const amd = c.admission?.engine?.verdict ?? "none";
    const h = byId.get(c.harness.tool_use_id);
    const dc = h.engine?.reachable === false ? "unreachable" : (h.engine?.verdict ?? "none");
    const key = `${amd} / ${dc}`;
    agreement[key] = (agreement[key] ?? 0) + 1;
  }
  const rt = sessions.flatMap((s) => s.roundTrips);
  const hookMs = sessions.flatMap((s) => s.hookMs);
  report[mode] = {
    sessions: sessions.length,
    failed_sessions: sessions.filter((s) => s.exit !== 0).length,
    tool_calls: calls.length,
    decisions: calls.reduce((a, c) => ({ ...a, [c.decision]: (a[c.decision] ?? 0) + 1 }), {}),
    session_ms_median: median(sessions.map((s) => s.wallMs)),
    call_ms: { median: median(rt), p95: pct(rt, 95), max: rt.length ? Math.max(...rt) : null, n: rt.length },
    hook_ms: hookMs.length ? { median: median(hookMs), p95: pct(hookMs, 95), max: Math.max(...hookMs), n: hookMs.length } : null,
    hook_records: hooked.length,
    calls_with_hook_record: joined.length,
    orphan_hook_records: hooked.filter((h) => h.harness?.tool_use_id && !canonicalIds.has(h.harness.tool_use_id)).length,
    unjoinable_hook_records: hooked.filter((h) => !h.harness?.tool_use_id).length,
    cut_short: hooked.filter((h) => h.engine?.reason === CUT_SHORT).length,
    sent_by_hook: sessions.reduce((a, s) => a + s.sentByHook, 0),
    sent_after_drain: sessions.reduce((a, s) => a + s.sentAfterDrain, 0),
    in_splunk: splunk ? sessions.reduce((a, s) => a + (s.inSplunk ?? 0), 0) : null,
    amd_vs_defenseclaw: joined.length ? agreement : null,
  };
}

if (asJson) {
  console.log(JSON.stringify({ run, report }, null, 2));
} else {
  console.log(`# ${Object.entries(run).map(([k, v]) => `${k}=${v}`).join(" ")}`);
  for (const [mode, r] of Object.entries(report)) console.log(mode, JSON.stringify(r));
}
