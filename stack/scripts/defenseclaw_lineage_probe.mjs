#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Which of GAS's ids DefenseClaw's own record keeps. One scripted session per
// arm goes through the unified gateway: a prompt, a run call, its result on to
// the model, a second prompt, with DEFENSECLAW_SESSION off and on. Each
// session's rows in DefenseClaw's audit.db are then checked against GAS's
// ledger, which itself must end each session once, naming the lease, parent
// and trace its start did:
//   answered  DefenseClaw answered every check GAS made (none refused for the
//             traceparent header, root_session_id or parent_session_id)
//   session   DefenseClaw files rows under GAS's session id
//   turn      every trace_id on those rows is one of the session's GAS traces,
//             and the first turn's is there
//   call      rows naming the run's tool_use_id
//   work      where the root lease (root_session_id) is kept: audit.db, or the
//             files under DEFENSECLAW_HOME
// In one more arm per mode the session starts a subagent in its first turn,
// as a harness does with scripts/spawn_subagent_session.sh (a lease under the
// turn, and a session of its own that names the parent's), and the subagent
// runs a turn of its own:
//   spawn     the script minted the subagent's lease under the parent's turn
//             and handed it the parent's session id
//   parent    selftest: every hook request of the subagent names its own
//             session and its parent's, and none of the parent's names a
//             parent; live: DefenseClaw files the subagent's own agent under
//             the parent session's agent, and where it keeps the link
//   own       live: DefenseClaw files the subagent's rows, and its call, under
//             the subagent's own session id, none under the parent's
// The model is the scripted fake (shared/testing/fake_anthropic.js) and exec a
// stand-in, so nothing runs.
//
//   node scripts/defenseclaw_lineage_probe.mjs             # DEFENSECLAW_URL, _TOKEN_FILE, _AUDIT_DB [, DEFENSECLAW_HOME]
//   node scripts/defenseclaw_lineage_probe.mjs --selftest  # against the fake DefenseClaw: what GAS sends
//
// KEEP=1 keeps each arm's ledger. Exit 1 when a check fails, 2 when the live
// DefenseClaw is not named.

import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { commitTurnChild } from "../gateway/tool_plane/broker.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { startFakeAnthropic } from "../shared/testing/fake_anthropic.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";

const STACK = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const AXIS_POLICY = join(STACK, "platforms", "halo", "axis-policy-native.yaml");
const SPAWN = join(STACK, "scripts", "spawn_subagent_session.sh");
// What spawn_subagent_session.sh hands the sub-session it starts.
const PRINT_HANDED =
  "process.stdout.write(JSON.stringify({ lease: process.env.AXIS_LEASE_ID ?? null, " +
  "parentSession: process.env.AXIS_PARENT_SESSION ?? null, session: process.env.AXIS_SESSION ?? null }))";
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
  "AXIS_PARENT_LEASE_ID",
  "AXIS_PARENT_SESSION",
  "AXIS_CAMPAIGN_ID",
  "AXIS_ENVELOPE",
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

/** The env of one arm's session on the unified gateway. */
function armEnv(mode, { url, tokenFile }, dir, session, upstream) {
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
    LEMON_UPSTREAM: upstream,
    FRONTIER_UPSTREAM: upstream,
    LEMON_TRANSLATE_LOCAL: "0",
    LEMON_ROUTER: "off",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  for (const k of UNSET) delete env[k];
  return env;
}

/** The gateway listening; returns post(messages), which throws on anything but 200. */
async function listen(gw) {
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const endpoint = `http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`;
  return async (messages) => {
    const body = JSON.stringify({ model: "m", max_tokens: 16, tools: TOOLS, messages });
    const res = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json" }, body });
    await res.text();
    if (res.status !== 200) throw new Error(`a model request was answered ${res.status}`);
  };
}

/** The history's prompt, the call the scripted model asks for, run under its
 *  id, and its result added to the history. */
async function promptAndRun(gw, post, api, history, command) {
  await post(history);
  const id = api.toolUseIds.at(-1);
  if (!id) throw new Error("the scripted model asked for no call");
  await gw.runTool(command, undefined, { client: null, toolUseId: id });
  history.push(
    { role: "assistant", content: [{ type: "tool_use", id, name: RUN_TOOL, input: { command } }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] },
  );
}

/** What GAS's ledger says of one session. */
function gasRecord(auditDb, session) {
  const rows = (event) => ledgerRows(auditDb, event).filter((r) => r.identity?.session === session);
  const [start] = rows("axis.session_start");
  const ends = rows("axis.session_end");
  const classified = rows("llm.turn_classified");
  const [call] = rows("axis.toolcall");
  const results = rows("llm.ingress");
  const consults = [
    ["the run's check", call?.admission?.engine],
    ...classified.map((c, i) => [`turn ${i + 1}'s prompt check`, c.consult]),
    ...results.map((r) => [`the result's check (${r.ingress?.screen ?? "ingress"})`, r.ingress?.consult]),
  ].filter(([, c]) => c);
  return {
    session,
    sessionLease: start?.lease_id ?? null,
    sessionParent: start?.parent_lease_id ?? null,
    ends: ends.map((e) => ({ lease: e.lease_id ?? null, parent: e.parent_lease_id ?? null, trace: e.trace_id ?? null })),
    root: start?.campaign_id ?? null,
    sessionTrace: start?.trace_id ?? null,
    turns: classified.map((c) => c.trace_id),
    toolUseId: call?.harness?.tool_use_id ?? null,
    lease: call?.lease_id ?? null,
    unanswered: consults.filter(([, c]) => c.reachable === false).map(([what, c]) => `${what}: ${c.reason ?? "no answer"}`),
    consults: consults.length,
  };
}

/** One scripted session through the unified gateway, and what GAS's ledger says of it. */
async function runArm(mode, target) {
  const dir = mkdtempSync(join(tmpdir(), `dc-lineage-${mode}-`));
  const session = `dc-lineage-${mode}-${randomUUID().slice(0, 8)}`;
  const api = await startFakeAnthropic({ commands: ["ls"] });
  const env = armEnv(mode, target, dir, session, api.url);
  const gw = createUnifiedGateway({ env, exec: standIn, approvals: null });
  try {
    const post = await listen(gw);
    const history = [{ role: "user", content: "run the tests" }];
    await promptAndRun(gw, post, api, history, "ls");
    await post(history);
    await post([...history, { role: "assistant", content: "done" }, { role: "user", content: "now build it" }]);
    await new Promise((r) => gw.httpServer.close(r));
  } finally {
    await gw.close();
    await api.close();
  }
  return { mode, label: mode, dir, ...gasRecord(env.AUDIT_DB, session) };
}

/** The subagent's lease and what it is handed, as a harness gets them from
 *  scripts/spawn_subagent_session.sh in the parent session's env. Windows has
 *  no bash for the script: there the lease is minted as the script mints it. */
function spawnSubagent(env, { turnLease, root }) {
  const vars = { ...env, AXIS_PARENT_LEASE_ID: turnLease, AXIS_CAMPAIGN_ID: root, AXIS_ENVELOPE: "ExecuteLocal" };
  if (process.platform === "win32") {
    const sink = new SqliteEventSink({ dbPath: env.AUDIT_DB });
    try {
      const minted = commitTurnChild(sink, {
        identity: { lineage: { campaign_id: root, lease_id: turnLease } },
        envelope: "ExecuteLocal",
        approval: "allow",
        parent_lease_id: turnLease,
        env: vars,
      });
      return {
        via: "commitTurnChild, as the script does (no bash here)",
        lease: minted?.lease?.lease_id ?? null,
        parentSession: env.AXIS_SESSION,
        session: null,
      };
    } finally {
      sink.close();
    }
  }
  const r = spawnSync("bash", [SPAWN, "--", process.execPath, "-e", PRINT_HANDED], {
    env: { ...vars, PATH: `${dirname(process.execPath)}${delimiter}${vars.PATH ?? ""}` },
    encoding: "utf8",
    timeout: 60000,
  });
  let handed = { lease: null, parentSession: null, session: null };
  try {
    handed = { ...handed, ...JSON.parse(r.stdout) };
  } catch {
    handed.error = `exit ${r.status}: ${String(r.stderr || r.error?.message || "").trim().slice(-300)}`;
  }
  return { via: "spawn_subagent_session.sh", ...handed };
}

/** A session that starts a subagent in its first turn; the subagent runs a
 *  turn of its own on a gateway of its own, then the parent goes on. */
async function runSubagentArm(mode, target) {
  const dir = mkdtempSync(join(tmpdir(), `dc-lineage-sub-${mode}-`));
  const parentSession = `dc-lineage-parent-${mode}-${randomUUID().slice(0, 8)}`;
  const api = await startFakeAnthropic({ commands: ["ls"] });
  const subApi = await startFakeAnthropic({ commands: ["pwd"] });
  const env = armEnv(mode, target, dir, parentSession, api.url);
  const gw = createUnifiedGateway({ env, exec: standIn, approvals: null });
  let spawned = null;
  let subSession = null;
  try {
    const post = await listen(gw);
    const history = [{ role: "user", content: "run the tests" }];
    await promptAndRun(gw, post, api, history, "ls");
    const parent = gasRecord(env.AUDIT_DB, parentSession);
    spawned = spawnSubagent(env, { turnLease: parent.lease, root: parent.root });
    if (spawned.lease) {
      const subEnv = {
        ...env,
        AXIS_LEASE_ID: spawned.lease,
        AXIS_PARENT_LEASE_ID: parent.lease,
        AXIS_CAMPAIGN_ID: parent.root,
        AXIS_ENVELOPE: "ExecuteLocal",
        LEMON_UPSTREAM: subApi.url,
        FRONTIER_UPSTREAM: subApi.url,
      };
      delete subEnv.AXIS_SESSION;
      if (spawned.session) subEnv.AXIS_SESSION = spawned.session;
      if (spawned.parentSession) subEnv.AXIS_PARENT_SESSION = spawned.parentSession;
      const sub = createUnifiedGateway({ env: subEnv, exec: standIn, approvals: null });
      subSession = sub.identity.session;
      try {
        const subPost = await listen(sub);
        const subHistory = [{ role: "user", content: "run the unit tests" }];
        await promptAndRun(sub, subPost, subApi, subHistory, "pwd");
        await subPost(subHistory);
        await new Promise((r) => sub.httpServer.close(r));
      } finally {
        await sub.close();
      }
    }
    await post(history);
    await post([...history, { role: "assistant", content: "done" }, { role: "user", content: "now build it" }]);
    await new Promise((r) => gw.httpServer.close(r));
  } finally {
    await gw.close();
    await api.close();
    await subApi.close();
  }
  const leaseParent = (lease) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT parent_lease_id FROM leases WHERE lease_id = ?").get(lease)?.parent_lease_id ?? null;
    } finally {
      db.close();
    }
  };
  return {
    mode,
    label: `${mode}-subagent`,
    dir,
    spawned,
    parent: gasRecord(env.AUDIT_DB, parentSession),
    sub: subSession ? gasRecord(env.AUDIT_DB, subSession) : null,
    subLeaseParent: spawned?.lease ? leaseParent(spawned.lease) : null,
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

/** Every place DefenseClaw wrote `a` and `b` down together: an audit.db row
 *  that names both, or a line of a text file under its home. */
function whereLinked(a, b, dbPath, home) {
  const found = [];
  const db = new Database(dbPath, { readonly: true });
  const quote = (name) => `"${String(name).replaceAll('"', '""')}"`;
  try {
    for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()) {
      const cols = db.prepare(`PRAGMA table_info(${quote(name)})`).all().map((c) => quote(c.name));
      if (!cols.length) continue;
      const any = cols.map((c) => `CAST(${c} AS TEXT) LIKE ?`).join(" OR ");
      const { n } = db
        .prepare(`SELECT COUNT(*) AS n FROM ${quote(name)} WHERE (${any}) AND (${any})`)
        .get(...cols.map(() => `%${a}%`), ...cols.map(() => `%${b}%`));
      if (n) found.push(`audit.db ${name} (${n})`);
    }
  } finally {
    db.close();
  }
  if (home) {
    for (const path of filesUnder(home)) {
      if (/\.db(-wal|-shm)?$/.test(path)) continue;
      try {
        if (statSync(path).size > MAX_FILE_BYTES) continue;
        const n = readFileSync(path, "utf8").split("\n").filter((l) => l.includes(a) && l.includes(b)).length;
        if (n) found.push(`${relative(home, path)} (${n})`);
      } catch {
        /* unreadable: not ours to judge */
      }
    }
  }
  return found;
}

/** GAS's session end: one row, naming the lease, parent and trace its start did. */
function sessionEndCheck(rec, who) {
  const [end] = rec.ends;
  check(
    rec.ends.length === 1 && end.lease === rec.sessionLease && end.parent === rec.sessionParent && end.trace === rec.sessionTrace,
    `${who}: ${rec.ends.length} row(s), naming the lease, parent and trace its start did`,
  );
}

function answeredCheck(records, whose) {
  const unanswered = records.flatMap((r) => r.unanswered);
  const consults = records.reduce((n, r) => n + r.consults, 0);
  check(
    unanswered.length === 0,
    `answered: DefenseClaw answered ${consults - unanswered.length} of ${whose} ${consults} checks${unanswered.length ? `; not: ${unanswered.join("; ")}` : ""}`,
  );
}

function gasSide(arm) {
  console.log(`\n== DEFENSECLAW_SESSION=${arm.mode}: GAS session ${arm.session}`);
  info(`root lease ${arm.root}, session trace ${short(arm.sessionTrace)}, turns ${arm.turns.map(short).join(", ")}, call ${arm.toolUseId}`);
  check(Boolean(arm.root && arm.sessionTrace && arm.turns.length === 2), "GAS's ledger has the root lease, the session trace and both turns");
  check(arm.sessionParent === null, "GAS's session row names no parent lease");
  sessionEndCheck(arm, "GAS's session end");
  answeredCheck([arm], "GAS's");
}

/** What GAS sent the fake: each request's trace, and on the hook route the root lease and no parent. */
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
  check(sent.every((s) => s.parent === null), "parent: no request of a top-level session names a parent");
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

/** GAS's side of a subagent arm. False when the subagent never ran. */
function subagentGasSide(arm) {
  const { spawned, parent, sub } = arm;
  console.log(`\n== DEFENSECLAW_SESSION=${arm.mode}: subagent ${sub?.session ?? "(not started)"} under ${parent.session}`);
  info(
    `${spawned?.via}: lease ${short(spawned?.lease)} under ${short(arm.subLeaseParent)} (the parent's turn: ${short(parent.lease)}), ` +
      `AXIS_PARENT_SESSION=${spawned?.parentSession ?? "unset"}, AXIS_SESSION=${spawned?.session ?? "unset"}${spawned?.error ? `; ${spawned.error}` : ""}`,
  );
  check(
    Boolean(spawned?.lease) && arm.subLeaseParent === parent.lease && spawned.parentSession === parent.session && !spawned.session,
    "spawn: the subagent's lease is under the parent's turn, and it is handed the parent's session id and no session id of its own",
  );
  if (!sub) return false;
  check(Boolean(sub.root) && sub.root === parent.root, `the subagent's session is in the parent's work (root lease ${short(parent.root)})`);
  check(sub.sessionParent === parent.lease, "GAS's session row of the subagent names the parent turn's lease");
  sessionEndCheck(parent, "GAS's session end of the parent");
  sessionEndCheck(sub, "GAS's session end of the subagent");
  answeredCheck([parent, sub], "the two sessions'");
  return true;
}

/** What GAS sent the fake for the two sessions. */
function subagentSelftestChecks(arm) {
  const hooks = arm.requests.filter((r) => r.url === "/api/v1/claude-code/hook").map((r) => r.body ?? {});
  const subs = hooks.filter((b) => b.session_id === arm.sub.session);
  const parents = hooks.filter((b) => b.session_id === arm.parent.session);
  check(
    subs.length > 0 && subs.every((b) => b.parent_session_id === arm.parent.session),
    `parent: all ${subs.length} of the subagent's hook requests name the parent's session`,
  );
  check(
    parents.length > 0 && parents.every((b) => b.parent_session_id === undefined),
    `parent: none of the parent's ${parents.length} hook requests names a parent`,
  );
  check(subs.every((b) => b.root_session_id === arm.parent.root), "work: the subagent's hook requests name the parent's root lease");
  info(`subagent: ${subs.map((b) => b.hook_event_name).join(" ")}`);
}

/** What DefenseClaw kept of the subagent: its own rows and call, and its parent. */
function subagentLiveChecks(arm, db, cols) {
  const { parent, sub } = arm;
  const rows = db.prepare("SELECT * FROM audit_events WHERE session_id = ?").all(sub.session);
  check(rows.length > 0, `own: DefenseClaw filed ${rows.length} audit row(s) under the subagent's own session id`);
  if (cols.has("tool_id") && sub.toolUseId) {
    const calls = db.prepare("SELECT session_id FROM audit_events WHERE tool_id = ?").all(sub.toolUseId);
    const elsewhere = calls.filter((r) => r.session_id !== sub.session).length;
    check(calls.length > 0 && elsewhere === 0, `own: the subagent's call is on ${calls.length} row(s), ${elsewhere} of them under another session`);
  }
  const tables = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((t) => t.name));
  if (tables.has("correlation_relationships")) {
    const { n } = db
      .prepare(
        "SELECT COUNT(*) AS n FROM correlation_relationships WHERE from_kind = 'session' AND from_id = ? " +
          "AND to_kind = 'session' AND to_id = ? AND relationship_type = 'parent_of'",
      )
      .get(parent.session, sub.session);
    info(`correlation: ${n} parent_of edge(s) from the parent's session to the subagent's`);
  }
  if (tables.has("correlation_cursors")) {
    const s = db.prepare("SELECT parent_agent_id, parent_session_id FROM correlation_cursors WHERE session_id = ?").get(sub.session);
    info(`correlation cursor of the subagent: parent session ${s?.parent_session_id ?? "none"}, parent agent ${s?.parent_agent_id ?? "none"}`);
  }
  if (!cols.has("payload_json")) {
    info("agent: audit_events has no payload_json to read the agents' lineage from");
    return;
  }
  const p = agentLineage(db, parent.session);
  const s = agentLineage(db, sub.session);
  const [parentAgent] = p.agents;
  const [subAgent] = s.agents;
  info(
    `agent: the parent's ${[...p.agents].join(", ") || "none"}; the subagent's ${[...s.agents].join(", ") || "none"}, ` +
      `under ${[...s.parents].join(", ") || "no parent"} at depth ${[...s.depths].join(", ") || "?"}`,
  );
  check(
    p.agents.size === 1 && s.agents.size === 1 && subAgent !== parentAgent && s.parents.size === 1 && s.parents.has(parentAgent),
    "parent: DefenseClaw gives the subagent an agent id of its own, under the parent's agent",
  );
}

/** Every value of `key`, at any depth of `value`. */
function valuesOf(value, key, out = []) {
  if (!value || typeof value !== "object") return out;
  for (const [k, v] of Object.entries(value)) {
    if (k === key) out.push(v);
    else valuesOf(v, key, out);
  }
  return out;
}

/** The agents DefenseClaw's records of `session` name: its own, their parents and depths. */
function agentLineage(db, session) {
  const out = { agents: new Set(), parents: new Set(), depths: new Set() };
  for (const r of db.prepare("SELECT payload_json FROM audit_events WHERE session_id = ?").all(session)) {
    let record;
    try {
      record = JSON.parse(r.payload_json || "{}");
    } catch {
      continue;
    }
    for (const v of [...valuesOf(record, "defenseclaw.agent.id"), ...valuesOf(record, "gen_ai.agent.id")]) out.agents.add(v);
    for (const v of valuesOf(record, "defenseclaw.agent.parent.id")) out.parents.add(v);
    for (const v of valuesOf(record, "defenseclaw.agent.depth")) out.depths.add(v);
  }
  return out;
}

async function main() {
  if (!selftest && !(process.env.DEFENSECLAW_URL && process.env.DEFENSECLAW_TOKEN_FILE && process.env.DEFENSECLAW_AUDIT_DB)) {
    console.error("live: set DEFENSECLAW_URL, DEFENSECLAW_TOKEN_FILE and DEFENSECLAW_AUDIT_DB (platforms/halo/start_defenseclaw.sh prints them), or run --selftest");
    process.exit(2);
  }
  const arms = [];
  const subArms = [];
  const scratch = [];
  for (const [run, into] of [
    [runArm, arms],
    [runSubagentArm, subArms],
  ]) {
    for (const mode of ["off", "on"]) {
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
        const arm = await run(mode, target);
        if (fake) arm.requests = [...fake.requests];
        into.push(arm);
      } finally {
        await fake?.close();
      }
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
    for (const arm of subArms) {
      if (!subagentGasSide(arm)) continue;
      if (selftest) subagentSelftestChecks(arm);
      else subagentLiveChecks(arm, db, cols);
    }
  } finally {
    db?.close();
  }
  if (!selftest) {
    const home = process.env.DEFENSECLAW_HOME || null;
    console.log("\n== work: where DefenseClaw keeps the root lease");
    for (const arm of arms) {
      const where = whereKept(arm.root, process.env.DEFENSECLAW_AUDIT_DB, home);
      check(where.length > 0, `work (${arm.label}): root lease ${short(arm.root)} kept in ${where.join(", ") || "nothing DefenseClaw wrote locally"}`);
    }
    console.log("\n== parent: where DefenseClaw keeps a subagent's parent session");
    for (const arm of subArms.filter((a) => a.sub)) {
      const where = whereLinked(arm.parent.session, arm.sub.session, process.env.DEFENSECLAW_AUDIT_DB, home);
      check(
        where.length > 0,
        `parent (${arm.label}): the subagent's session named together with its parent's in ${where.join(", ") || "nothing DefenseClaw wrote locally"}`,
      );
    }
  }

  for (const arm of [...arms, ...subArms]) {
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
