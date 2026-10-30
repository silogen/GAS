#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Which of GAS's ids DefenseClaw's own record keeps. One scripted session per
// arm goes through the unified gateway: a prompt, a run call, its result on to
// the model, a second prompt. The arms: DEFENSECLAW_SESSION off, on, and on for
// a subagent's session (its lease minted under a parent turn's). Each
// session's rows in DefenseClaw's audit.db are then checked against GAS's
// ledger, which itself must end each session once, naming the lease, parent
// and trace its start did:
//   answered  DefenseClaw answered every check GAS made (none refused for the
//             traceparent header or the root_session_id field)
//   session   DefenseClaw files rows under GAS's session id
//   turn      every trace_id on those rows is one of the session's GAS traces,
//             and the first turn's is there
//   call      rows naming the run's tool_use_id
//   work      where the root lease (root_session_id) is kept, and for the
//             subagent the parent lease (parent_session_id): audit.db, or the
//             files under DEFENSECLAW_HOME
// The model is the scripted fake (shared/testing/fake_anthropic.js) and exec a
// stand-in, so nothing runs.
//
//   node scripts/defenseclaw_lineage_probe.mjs             # DEFENSECLAW_URL, _TOKEN_FILE, _AUDIT_DB [, DEFENSECLAW_HOME]
//   node scripts/defenseclaw_lineage_probe.mjs --selftest  # against the fake DefenseClaw: what GAS sends
//
// KEEP=1 keeps each arm's ledger. Exit 1 when a check fails, 2 when the live
// DefenseClaw is not named.

import { randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { startFakeAnthropic } from "../shared/testing/fake_anthropic.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";

const STACK = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const AXIS_POLICY = join(STACK, "platforms", "halo", "axis-policy-native.yaml");
const RUN_TOOL = "mcp__axis__run";
const TOOLS = [{ name: RUN_TOOL, description: "run", input_schema: { type: "object" } }];
// A production setting in the caller's environment would change what is measured.
const UNSET = [
  "SANDBOX_SOCKET",
  "SANDBOX_PROFILE",
  "SANDBOX_PREWARM",
  "GAS_PROFILE",
  "GAS_BROKER_SOCKET",
  "APPROVER_GATEWAY_SOCKET",
  "AXIS_LEASE_ID",
  "AXIS_TASK",
  "AXIS_JEV_REPLAY",
  "AXIS_CONSULT_REPLAY",
  "AXIS_POLICY_DIR",
  "GATEWAY_APPROVER",
  "GAS_MCP_SERVERS",
  "GAS_MCP_SERVER_NAME",
  "GAS_WORKSPACE_TOOLS",
  "GAS_ROUTER_CHECKS",
  "LEMON_FORCE_FRONTIER",
  "FRONTIER_AUTH_KEY",
  "FRONTIER_EXTRA_HEADERS",
  "GATEWAY_KEY",
  "ANTHROPIC_API_KEY",
];
const MAX_FILE_BYTES = 64 * 1024 * 1024;

const selftest = process.argv.includes("--selftest");
const keep = process.env.KEEP === "1";
const timeoutMs = Number(process.env.DEFENSECLAW_TIMEOUT_MS || 5000);
const settleMs = Number(process.env.DC_SETTLE_MS || 1500);

let failures = 0;
function check(ok, line) {
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${line}`);
  if (!ok) failures += 1;
}
const info = (line) => console.log(`  INFO  ${line}`);
const short = (id) => (id ? String(id).slice(0, 8) : "none");

const standIn = async () => ({
  code: 0, stdout: "ok", stderr: "", stdoutRaw: "", stderrRaw: "", timedOut: false, durationMs: 1,
});

function ledgerRows(path, event) {
  const db = new Database(path, { readonly: true });
  try {
    return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

/** One scripted session through the unified gateway, and what GAS's ledger
 *  says of it. A subagent's session runs on a lease minted under a parent
 *  turn's, in a work of its own. */
async function runArm(mode, { url, tokenFile }, { subagent = false } = {}) {
  const label = subagent ? `${mode}-subagent` : mode;
  const dir = mkdtempSync(join(tmpdir(), `dc-lineage-${label}-`));
  const session = `dc-lineage-${label}-${randomUUID().slice(0, 8)}`;
  let parent = null;
  let subLease = null;
  if (subagent) {
    const [root, turn, sub] = [randomUUID(), randomUUID(), randomUUID()];
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    sink.applyLeaseCommand({ command_id: `mint:${root}`, op: LEASE_OP.mint, lease_id: root });
    sink.applyLeaseCommand({ command_id: `mint:${turn}`, op: LEASE_OP.mint, lease_id: turn, parent_lease_id: root });
    sink.applyLeaseCommand({ command_id: `mint:${sub}`, op: LEASE_OP.mint, lease_id: sub, parent_lease_id: turn });
    sink.close();
    parent = turn;
    subLease = sub;
  }
  const api = await startFakeAnthropic({ commands: ["ls"] });
  const env = {
    ...process.env,
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: session,
    AXIS_USER: process.env.USER || process.env.USERNAME || "probe",
    AXIS_POLICY,
    GAS_POLICY_AUTHORITY: "defenseclaw",
    DEFENSECLAW_URL: url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_SESSION: mode,
    DEFENSECLAW_TIMEOUT_MS: String(timeoutMs),
    GAS_INGRESS: "on",
    GAS_LEASE_LIMITS: "off",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: api.url,
    FRONTIER_UPSTREAM: api.url,
    LEMON_TRANSLATE_LOCAL: "0",
    LEMON_ROUTER: "off",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  for (const k of UNSET) delete env[k];
  if (subLease) env.AXIS_LEASE_ID = subLease;
  const gw = createUnifiedGateway({ env, exec: standIn, approvals: null });
  try {
    await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
    const endpoint = `http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`;
    const post = async (messages) => {
      const body = JSON.stringify({ model: "m", max_tokens: 16, tools: TOOLS, messages });
      const res = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json" }, body });
      await res.text();
      if (res.status !== 200) throw new Error(`a model request was answered ${res.status}`);
    };
    const history = [{ role: "user", content: "run the tests" }];
    await post(history);
    const [id] = api.toolUseIds;
    if (!id) throw new Error("the scripted model asked for no call");
    await gw.runTool("ls", undefined, { client: null, toolUseId: id });
    history.push(
      { role: "assistant", content: [{ type: "tool_use", id, name: RUN_TOOL, input: { command: "ls" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] },
    );
    await post(history);
    await post([...history, { role: "assistant", content: "done" }, { role: "user", content: "now build it" }]);
    await new Promise((r) => gw.httpServer.close(r));
  } finally {
    await gw.close();
    await api.close();
  }
  const [start] = ledgerRows(env.AUDIT_DB, "axis.session_start");
  const ends = ledgerRows(env.AUDIT_DB, "axis.session_end");
  const classified = ledgerRows(env.AUDIT_DB, "llm.turn_classified");
  const [call] = ledgerRows(env.AUDIT_DB, "axis.toolcall");
  const results = ledgerRows(env.AUDIT_DB, "llm.ingress");
  const consults = [
    ["the run's check", call?.admission?.engine],
    ...classified.map((c, i) => [`turn ${i + 1}'s prompt check`, c.consult]),
    ...results.map((r) => [`the result's check (${r.ingress?.screen ?? "ingress"})`, r.ingress?.consult]),
  ].filter(([, c]) => c);
  return {
    mode,
    label,
    session,
    dir,
    parent,
    sessionLease: start?.lease_id ?? null,
    sessionParent: start?.parent_lease_id ?? null,
    ends: ends.map((e) => ({ lease: e.lease_id ?? null, parent: e.parent_lease_id ?? null, trace: e.trace_id ?? null })),
    root: start?.campaign_id ?? null,
    sessionTrace: start?.trace_id ?? null,
    turns: classified.map((c) => c.trace_id),
    toolUseId: call?.harness?.tool_use_id ?? null,
    unanswered: consults.filter(([, c]) => c.reachable === false).map(([what, c]) => `${what}: ${c.reason ?? "no answer"}`),
    consults: consults.length,
  };
}

function* filesUnder(dir) {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const path = join(dir, e.name);
    if (e.isDirectory()) yield* filesUnder(path);
    else if (e.isFile()) yield path;
  }
}

/** Every place DefenseClaw wrote `value` down: audit.db's columns, then the text files under its home. */
function whereKept(value, dbPath, home) {
  const found = [];
  const db = new Database(dbPath, { readonly: true });
  const quote = (name) => `"${String(name).replaceAll('"', '""')}"`;
  try {
    for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()) {
      for (const { name: col } of db.prepare(`PRAGMA table_info(${quote(name)})`).all()) {
        const { n } = db.prepare(`SELECT COUNT(*) AS n FROM ${quote(name)} WHERE CAST(${quote(col)} AS TEXT) LIKE ?`).get(`%${value}%`);
        if (n) found.push(`audit.db ${name}.${col} (${n})`);
      }
    }
  } finally {
    db.close();
  }
  if (home) {
    for (const path of filesUnder(home)) {
      if (/\.db(-wal|-shm)?$/.test(path)) continue;
      try {
        if (statSync(path).size > MAX_FILE_BYTES) continue;
        if (readFileSync(path, "utf8").includes(value)) found.push(relative(home, path));
      } catch {
        /* unreadable: not ours to judge */
      }
    }
  }
  return found;
}

function gasSide(arm) {
  console.log(`\n== DEFENSECLAW_SESSION=${arm.mode}${arm.parent ? ", a subagent's session" : ""}: GAS session ${arm.session}`);
  info(`root lease ${arm.root}, parent lease ${arm.sessionParent ?? "none"}, session trace ${short(arm.sessionTrace)}, turns ${arm.turns.map(short).join(", ")}, call ${arm.toolUseId}`);
  check(Boolean(arm.root && arm.sessionTrace && arm.turns.length === 2), "GAS's ledger has the root lease, the session trace and both turns");
  check(arm.sessionParent === arm.parent, `GAS's session row names ${arm.parent ? "the parent turn's lease" : "no parent"}`);
  const [end] = arm.ends;
  check(
    arm.ends.length === 1 && end.lease === arm.sessionLease && end.parent === arm.sessionParent && end.trace === arm.sessionTrace,
    `GAS's session end: ${arm.ends.length} row(s), naming the lease, parent and trace its start did`,
  );
  check(arm.unanswered.length === 0, `answered: DefenseClaw answered ${arm.consults - arm.unanswered.length} of GAS's ${arm.consults} checks${arm.unanswered.length ? `; not: ${arm.unanswered.join("; ")}` : ""}`);
}

/** What GAS sent the fake: each request's trace and, on the hook route, the root lease. */
function selftestChecks(arm) {
  const traces = new Set([arm.sessionTrace, ...arm.turns]);
  const sent = arm.requests.map((r) => ({
    what: r.body?.hook_event_name ?? r.url,
    trace: r.headers.traceparent?.split("-")[1] ?? null,
    root: r.body?.root_session_id ?? null,
    parent: r.body?.parent_session_id ?? null,
    hook: r.url === "/api/v1/claude-code/hook",
  }));
  check(sent.length > 0 && sent.every((s) => traces.has(s.trace)), `turn: all ${sent.length} requests name one of the session's traces`);
  check(sent.some((s) => s.trace === arm.turns[0]), "turn: the first turn's trace was sent");
  const hooks = sent.filter((s) => s.hook);
  check(hooks.length > 0 && hooks.every((s) => s.root === arm.root), `work: all ${hooks.length} hook requests name the root lease`);
  check(
    sent.every((s) => s.parent === (s.hook ? arm.parent : null)),
    arm.parent ? `work: all ${hooks.length} hook requests name the parent lease` : "work: no request names a parent",
  );
  info(sent.map((s) => `${s.what}@${short(s.trace)}`).join(" "));
}

/** What DefenseClaw kept of one arm's session. */
function liveChecks(arm, db, cols) {
  const rows = db.prepare("SELECT * FROM audit_events WHERE session_id = ?").all(arm.session);
  check(rows.length > 0, `session: DefenseClaw filed ${rows.length} audit row(s) under GAS's session id`);
  const kinds = new Map([[arm.sessionTrace, "session"], ...arm.turns.map((t, i) => [t, `turn ${i + 1}`])]);
  const traced = rows.filter((r) => r.trace_id);
  const foreign = traced.filter((r) => !kinds.has(r.trace_id));
  check(
    traced.length > 0 && foreign.length === 0,
    `turn: ${traced.length} row(s) carry a trace_id, ${foreign.length} of them one GAS does not have` +
      (foreign.length ? ` (${[...new Set(foreign.map((r) => r.action))].join(", ")})` : ""),
  );
  check(traced.some((r) => r.trace_id === arm.turns[0]), `turn: the first turn's trace ${short(arm.turns[0])} is on DefenseClaw's rows`);
  const counts = new Map();
  for (const r of traced) {
    const k = kinds.get(r.trace_id) ?? "other";
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  info(`trace_id on DefenseClaw's rows: ${[...counts].map(([k, n]) => `${k} ${n}`).join(", ") || "none"}; ${rows.length - traced.length} row(s) without one`);
  info(`actions: ${[...new Set(rows.map((r) => r.action))].join(", ")}`);
  if (cols.has("tool_id")) info(`call: ${rows.filter((r) => r.tool_id === arm.toolUseId).length} row(s) name the run's tool_use_id`);
}

async function main() {
  if (!selftest && !(process.env.DEFENSECLAW_URL && process.env.DEFENSECLAW_TOKEN_FILE && process.env.DEFENSECLAW_AUDIT_DB)) {
    console.error("live: set DEFENSECLAW_URL, DEFENSECLAW_TOKEN_FILE and DEFENSECLAW_AUDIT_DB (platforms/halo/start_defenseclaw.sh prints them), or run --selftest");
    process.exit(2);
  }
  const arms = [];
  const scratch = [];
  for (const [mode, subagent] of [["off", false], ["on", false], ["on", true]]) {
    let fake = null;
    let target = { url: process.env.DEFENSECLAW_URL, tokenFile: process.env.DEFENSECLAW_TOKEN_FILE };
    if (selftest) {
      fake = await startFakeDefenseClaw({ mode: "action" });
      const tokenDir = mkdtempSync(join(tmpdir(), "dc-lineage-token-"));
      scratch.push(tokenDir);
      target = { url: fake.url, tokenFile: join(tokenDir, "token") };
      writeFileSync(target.tokenFile, `${fake.token}\n`, { mode: 0o600 });
    }
    try {
      const arm = await runArm(mode, target, { subagent });
      if (fake) arm.requests = [...fake.requests];
      arms.push(arm);
    } finally {
      await fake?.close();
    }
  }

  console.log(`DefenseClaw lineage probe (${selftest ? "selftest, fake DefenseClaw" : `live, ${process.env.DEFENSECLAW_URL}`})`);
  if (!selftest) await new Promise((r) => setTimeout(r, settleMs));
  let db = null;
  let cols = new Set();
  if (!selftest) {
    db = new Database(process.env.DEFENSECLAW_AUDIT_DB, { readonly: true });
    cols = new Set(db.prepare("PRAGMA table_info(audit_events)").all().map((c) => c.name));
  }
  try {
    for (const arm of arms) {
      gasSide(arm);
      if (selftest) selftestChecks(arm);
      else liveChecks(arm, db, cols);
    }
  } finally {
    db?.close();
  }
  if (!selftest) {
    console.log("\n== work: where DefenseClaw keeps the root lease, and a subagent's parent lease");
    const kept = (id) => whereKept(id, process.env.DEFENSECLAW_AUDIT_DB, process.env.DEFENSECLAW_HOME || null);
    for (const arm of arms) {
      const where = kept(arm.root);
      check(where.length > 0, `work (${arm.label}): root lease ${short(arm.root)} kept in ${where.join(", ") || "nothing DefenseClaw wrote locally"}`);
      if (!arm.parent) continue;
      const parentWhere = kept(arm.parent);
      check(parentWhere.length > 0, `work (${arm.label}): parent lease ${short(arm.parent)} kept in ${parentWhere.join(", ") || "nothing DefenseClaw wrote locally"}`);
    }
  }

  for (const arm of arms) {
    if (keep) console.log(`(kept ${arm.dir})`);
    else rmSync(arm.dir, { recursive: true, force: true, maxRetries: 5 });
  }
  for (const d of scratch) rmSync(d, { recursive: true, force: true });
  console.log(failures ? `\n${failures} CHECK(S) FAILED` : "\nALL CHECKS PASSED");
  process.exit(failures ? 1 : 0);
}

main().catch((e) => {
  console.error(e?.stack || e);
  process.exit(1);
});
