#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Does a real model hide what DEFENSECLAW_SESSION=on costs? The scripted A/B
// (defenseclaw_session_ab.mjs) measures the gateway alone, with a stand-in
// model. This runs real Claude Code sessions instead: `claude -p` on a small
// task, through the unified gateway, to the frontier model, with real AXIS and
// a real DefenseClaw, flag off and on, interleaved.
//
// Each gateway runs with scripts/lib/request_timing.mjs, which logs every
// request it serves and every fetch it makes. From that one timeline, per
// session:
//
//   wall         claude -p from start to exit
//   model        the frontier requests, start to end of the streamed body
//   DefenseClaw  every request to it, by event. On the path: those inside a
//                harness request, which waits for them, so none of that time
//                overlaps the model's; the rest go when the gateway closes,
//                after claude -p has exited (the last turn's Stop, SessionEnd)
//   harness      wall minus the time any gateway request was open: Claude
//                Code itself (start, MCP handshake, its own work)
//   turnaround   from a run's answer to the harness's next model request:
//                the window a report sent after the answer could overlap
//
// The difference between the arms in DefenseClaw time is exact. The
// difference in wall time is that plus the model's own variance, which the
// report shows next to it.
//
//   node scripts/defenseclaw_session_latency.mjs [--repeat N] [--tasks a,b] [--arms off,on]
//        [--label NAME] [--json FILE] [--keep] [--exec axis|stand-in]
//
// --exec stand-in runs the gateway with nothing executed
// (scripts/lib/gateway_standin_exec.mjs), to time it apart from AXIS.
//
// Env: DEFENSECLAW_URL, DEFENSECLAW_TOKEN_FILE, DEFENSECLAW_TIMEOUT_MS (raise
// it with DefenseClaw's judge on); DEFENSECLAW_AUDIT_DB (optional: its judge
// answers per session, their latency and failures); the frontier as gw_env.sh sets it
// (ANTHROPIC_BASE_URL and ANTHROPIC_CUSTOM_HEADERS "Name: value") or as
// FRONTIER_UPSTREAM, FRONTIER_AUTH_HEADER, FRONTIER_AUTH_KEY; CLAUDE_MODEL
// (claude-sonnet-4.6); CLAUDE_BIN (claude); AXIS_BIN (axis on PATH).

import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, connect } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { performance } from "node:perf_hooks";

const STACK = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const GATEWAY = join(STACK, "gateway", "unified_server.js");
const GATEWAY_STANDIN_EXEC = join(STACK, "scripts", "lib", "gateway_standin_exec.mjs");
const PRELOAD = join(STACK, "scripts", "lib", "request_timing.mjs");
const HALO = join(STACK, "platforms", "halo");
const GATE =
  "Task,Agent,Bash,BashOutput,BashOutputTool,AgentOutputTool,TaskOutput,KillShell,TaskStop,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,SendMessage,SendUserMessage,Brief,TaskCreate,TaskGet,TaskList,TaskUpdate";
// How a run's outcome is reported to DefenseClaw (shared/admission/session.js).
const REPORT_EVENTS = new Set(["PostToolUse", "PostToolUseFailure", "PermissionDenied"]);
const UNSET = [
  "ANTHROPIC_CUSTOM_HEADERS",
  "EXPECTED_POLICY_DIGEST",
  "POLICY_DIGEST_REQUIRED",
  "SANDBOX_SOCKET",
  "SANDBOX_PROFILE",
  "GAS_PROFILE",
  "GAS_BROKER_SOCKET",
  "APPROVER_GATEWAY_SOCKET",
  "GATEWAY_APPROVER",
  "AXIS_LEASE_ID",
  "GAS_MCP_SERVERS",
  "LEMON_ROUTER",
];

// Each makes and checks its own files, so it needs nothing in the lease's
// workspace, and every word keyword-classifies it Testing (ExecuteLocal).
export const TASKS = {
  sum: "Run a quick check with the run tool (your only tool): save a Python script sum.py that prints 2+3 using a shell heredoc, execute it with python3, and verify that it prints 5.",
  awk: "Run a small test with the run tool (your only tool): put the numbers 1 to 10 into nums.txt with seq, compute their sum with awk, and check that the result is 55.",
  words: "Run a check with the run tool (your only tool): make three files a.txt, b.txt and c.txt holding the words one, two and three, count the words in all three with wc, and verify the total is 3.",
};

function parseArgs(argv) {
  const out = { repeat: 3, tasks: Object.keys(TASKS), arms: ["off", "on"], label: null, json: null, keep: false, timeoutS: 300, exec: "axis" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--repeat") out.repeat = Math.max(1, Number(argv[++i]) || 3);
    else if (a === "--exec") out.exec = argv[++i] === "stand-in" ? "stand-in" : "axis";
    else if (a === "--tasks") out.tasks = String(argv[++i]).split(",").filter((t) => TASKS[t]);
    else if (a === "--arms") out.arms = String(argv[++i]).split(",").filter((x) => x === "off" || x === "on");
    else if (a === "--label") out.label = argv[++i];
    else if (a === "--json") out.json = argv[++i];
    else if (a === "--keep") out.keep = true;
    else if (a === "--timeout-s") out.timeoutS = Math.max(30, Number(argv[++i]) || 300);
    else throw new Error(`unknown argument: ${a}`);
  }
  return out;
}

const round = (n, d = 1) => (Number.isFinite(n) ? Math.round(n * 10 ** d) / 10 ** d : null);
const median = (xs) => {
  const v = xs.filter(Number.isFinite).sort((a, b) => a - b);
  if (!v.length) return null;
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : (v[m - 1] + v[m]) / 2;
};
const quantile = (xs, q) => {
  const v = xs.filter(Number.isFinite).sort((a, b) => a - b);
  if (!v.length) return null;
  const pos = (v.length - 1) * q;
  const lo = Math.floor(pos);
  return v[lo] + (v[Math.min(lo + 1, v.length - 1)] - v[lo]) * (pos - lo);
};

/** Total length of the union of [start, end] intervals. */
export function unionMs(intervals) {
  const v = intervals.filter(([a, b]) => Number.isFinite(a) && Number.isFinite(b) && b >= a).sort((x, y) => x[0] - y[0]);
  let total = 0;
  let cur = null;
  for (const [a, b] of v) {
    if (!cur || a > cur[1]) {
      if (cur) total += cur[1] - cur[0];
      cur = [a, b];
    } else if (b > cur[1]) cur[1] = b;
  }
  if (cur) total += cur[1] - cur[0];
  return total;
}

/**
 * One session's timeline, from request_timing.mjs records.
 * @param {{ timing: object[], wallMs: number, dcHost: string }} args
 *   dcHost is DefenseClaw's host:port; every other fetch that is not to
 *   loopback on the gateway's own port is the model.
 */
export function analyzeSession({ timing, wallMs, dcHost, gatewayHost = null }) {
  const serve = timing.filter((r) => r.k === "serve" && r.m === "POST");
  const fetches = timing.filter((r) => r.k === "fetch");
  const dc = fetches.filter((r) => r.host === dcHost);
  const model = fetches.filter((r) => r.host !== dcHost && r.host !== gatewayHost);
  const byEvent = {};
  for (const r of dc) {
    const key = r.path === "/health" ? "/health" : r.ev ?? r.path;
    const slot = (byEvent[key] ??= { n: 0, ms: 0 });
    slot.n += 1;
    slot.ms += r.t2 - r.t0;
  }
  for (const s of Object.values(byEvent)) s.ms = round(s.ms);
  const messages = serve.filter((r) => r.path.endsWith("/messages"));
  const mcp = serve.filter((r) => r.path === "/mcp");
  const inside = (span, r) => r.t0 >= span.t0 && r.t2 <= span.t2;
  // On the path: inside a harness request, which waits for it. The rest is
  // sent when the gateway closes (the last turn's Stop, SessionEnd).
  const onPath = dc.filter((r) => serve.some((s) => inside(s, r)));
  // A tool call is an /mcp request with a PreToolUse to DefenseClaw inside it.
  const pre = dc.filter((r) => r.ev === "PreToolUse");
  const calls = mcp.filter((s) => pre.some((p) => inside(s, p)));
  const turnaround = [];
  let reportMs = 0;
  let overlapMs = 0;
  for (const c of calls) {
    const report = dc.filter((r) => REPORT_EVENTS.has(r.ev) && inside(c, r)).reduce((a, r) => a + (r.t2 - r.t0), 0);
    reportMs += report;
    const next = messages.filter((m) => m.t0 >= c.t2).sort((a, b) => a.t0 - b.t0)[0];
    if (!next) continue;
    turnaround.push(next.t0 - c.t2);
    // Sent after the answer, the report could run while the harness turns
    // around and the next request's result screen runs, and no longer.
    const firstModel = model.filter((r) => inside(next, r)).reduce((a, r) => Math.min(a, r.t0), next.t2);
    const screen = dc.filter((r) => String(r.ev).startsWith("message:") && inside(next, r) && r.t2 <= firstModel).reduce((a, r) => a + (r.t2 - r.t0), 0);
    overlapMs += Math.min(report, next.t0 - c.t2 + screen);
  }
  const gatewayMs = unionMs(serve.map((r) => [r.t0, r.t2]));
  return {
    wallMs: round(wallMs),
    modelMs: round(unionMs(model.map((r) => [r.t0, r.t2]))),
    modelRequests: model.length,
    dcMs: round(unionMs(dc.map((r) => [r.t0, r.t2]))),
    dcPathMs: round(unionMs(onPath.map((r) => [r.t0, r.t2]))),
    dcRequests: dc.length,
    dcByEvent: byEvent,
    gatewayMs: round(gatewayMs),
    harnessMs: round(wallMs - gatewayMs),
    toolCalls: calls.length,
    toolCallMs: round(calls.reduce((a, c) => a + (c.t2 - c.t0), 0)),
    turnaroundMs: turnaround.map((x) => round(x, 2)),
    reportMs: round(reportMs),
    overlapMs: round(overlapMs),
  };
}

function readJsonl(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        return null;
      }
    })
    .filter(Boolean);
}

async function readLedger(auditDb) {
  const out = { toolcalls: 0, ran: 0, refused: [], taint: 0 };
  if (!existsSync(auditDb)) return out;
  const { default: Database } = await import("better-sqlite3");
  const db = new Database(auditDb, { readonly: true });
  try {
    for (const r of db.prepare("SELECT event, data FROM events WHERE event IN ('axis.toolcall', 'axis.taint') ORDER BY id").all()) {
      if (r.event === "axis.taint") {
        out.taint += 1;
        continue;
      }
      const d = JSON.parse(r.data);
      out.toolcalls += 1;
      if (d.decision === "allow") out.ran += 1;
      else out.refused.push(d.block_reason ?? "?");
    }
  } catch {
    /* an older ledger */
  } finally {
    db.close();
  }
  return out;
}

/** DefenseClaw's judge answers for one session, from its audit log: how many,
 *  their own latency, and how many failed (it then keeps the rules' verdict). */
async function readJudge(auditDb, session) {
  if (!auditDb || !existsSync(auditDb)) return null;
  const { default: Database } = await import("better-sqlite3");
  const out = { n: 0, ms: 0, errors: 0 };
  let db;
  try {
    db = new Database(auditDb, { readonly: true });
    for (const r of db.prepare("SELECT payload_json FROM audit_events WHERE action = 'llm-judge-response' AND session_id = ?").all(session)) {
      let p = {};
      try {
        p = JSON.parse(r.payload_json || "{}");
      } catch {
        /* counted, without detail */
      }
      out.n += 1;
      out.ms += Number(p["defenseclaw.judge.latency_ms"]) || 0;
      if (p["defenseclaw.judge.action"] === "error" || p["defenseclaw.judge.error_summary"] || p["defenseclaw.judge.parse_error"]) out.errors += 1;
    }
  } catch {
    return null;
  } finally {
    db?.close();
  }
  return out;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

async function waitForPort(port, ms) {
  const until = Date.now() + ms;
  while (Date.now() < until) {
    const ok = await new Promise((resolve) => {
      const c = connect(port, "127.0.0.1");
      c.once("connect", () => {
        c.destroy();
        resolve(true);
      });
      c.once("error", () => resolve(false));
    });
    if (ok) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

function waitExit(child, ms) {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) return resolve(child.exitCode ?? -1);
    const timer = setTimeout(() => resolve(null), ms);
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code ?? -1);
    });
  });
}

function frontierFromEnv(env) {
  const upstream = env.FRONTIER_UPSTREAM || env.ANTHROPIC_BASE_URL || "";
  let header = env.FRONTIER_AUTH_HEADER || "";
  let key = env.FRONTIER_AUTH_KEY || "";
  const custom = env.ANTHROPIC_CUSTOM_HEADERS || "";
  if (!key && custom.includes(":")) {
    header = custom.slice(0, custom.indexOf(":")).trim();
    key = custom.slice(custom.indexOf(":") + 1).trim();
  }
  return {
    upstream,
    header: header || "x-api-key",
    key,
    model: env.FRONTIER_MODEL || env.CLAUDE_MODEL || "claude-sonnet-4.6",
    extra: env.FRONTIER_EXTRA_HEADERS || '{"anthropic-version":"2023-06-01"}',
  };
}

async function runSession({ task, arm, repeat, cfg, args }) {
  const dir = mkdtempSync(join(tmpdir(), `dc-lat-${arm}-`));
  const ws = join(dir, "ws");
  mkdirSync(ws);
  const port = await freePort();
  const mcpToken = `tok-${randomUUID()}`;
  const timingLog = join(dir, "timing.jsonl");
  const auditDb = join(dir, "audit.db");
  const session = `dc-lat-${arm}-${task}-${randomUUID().slice(0, 8)}`;
  const gwEnv = {
    ...process.env,
    GAS_TIMING_LOG: timingLog,
    GATEWAY_MCP_TOKEN: mcpToken,
    GATEWAY_BIND: "127.0.0.1",
    GATEWAY_PORT: String(port),
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_FORCE_FRONTIER: "1",
    FRONTIER_UPSTREAM: cfg.frontier.upstream,
    FRONTIER_MODEL: cfg.frontier.model,
    FRONTIER_AUTH_HEADER: cfg.frontier.header,
    FRONTIER_AUTH_KEY: cfg.frontier.key,
    FRONTIER_EXTRA_HEADERS: cfg.frontier.extra,
    AXIS_BIN: cfg.axisBin,
    AXIS_POLICY_DIR: HALO,
    AXIS_POLICY: join(HALO, "axis-policy-readonly.yaml"),
    AXIS_CATALOG: join(STACK, "catalog", "deskside.catalog.json"),
    AUDIT_DB: auditDb,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: session,
    AXIS_USER: process.env.USER || "lat",
    AXIS_TENANT: "t",
    GAS_POLICY_ENGINES: "defenseclaw",
    DEFENSECLAW_URL: cfg.dcUrl,
    DEFENSECLAW_TOKEN_FILE: cfg.tokenFile,
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_SESSION: arm,
    DEFENSECLAW_TIMEOUT_MS: String(cfg.timeoutMs),
    GAS_INGRESS: "on",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  for (const k of UNSET) delete gwEnv[k];
  const gwLog = openSync(join(dir, "gw.log"), "w");
  const entry = args.exec === "stand-in" ? GATEWAY_STANDIN_EXEC : GATEWAY;
  const gw = spawn(process.execPath, ["--import", pathToFileURL(PRELOAD).href, entry], { env: gwEnv, stdio: ["ignore", gwLog, gwLog] });
  const result = { task, arm, repeat, session, dir, code: null, error: null };
  try {
    if (!(await waitForPort(port, 20000))) throw new Error(`the gateway did not listen on ${port} (log: ${join(dir, "gw.log")})`);
    const mcpJson = join(dir, "mcp.json");
    writeFileSync(
      mcpJson,
      JSON.stringify({ mcpServers: { axis: { type: "http", url: `http://127.0.0.1:${port}/mcp`, headers: { Authorization: `Bearer ${mcpToken}` } } } }),
    );
    const claudeEnv = { ...process.env, ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`, CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_AUTOUPDATER: "1" };
    delete claudeEnv.ANTHROPIC_CUSTOM_HEADERS;
    const outFd = openSync(join(dir, "claude.out"), "w");
    const t0 = performance.now();
    // The gateway names the frontier model itself (FRONTIER_MODEL); --model only when asked, as the e2e passes it.
    const claudeArgs = [
      "-p",
      TASKS[task],
      ...(process.env.CLAUDE_MODEL ? ["--model", process.env.CLAUDE_MODEL] : []),
      "--allowedTools",
      "mcp__axis__run",
      "--disallowedTools",
      GATE,
      "--mcp-config",
      mcpJson,
    ];
    // A stand-in harness given as a script runs under this node.
    const [bin, argv] = /\.m?js$/.test(cfg.claudeBin) ? [process.execPath, [cfg.claudeBin, ...claudeArgs]] : [cfg.claudeBin, claudeArgs];
    const claude = spawn(bin, argv, { cwd: ws, env: claudeEnv, stdio: ["ignore", outFd, outFd] });
    const code = await waitExit(claude, args.timeoutS * 1000);
    const wallMs = performance.now() - t0;
    if (code === null) {
      claude.kill("SIGKILL");
      result.error = `claude did not finish in ${args.timeoutS} s`;
    }
    closeSync(outFd);
    result.code = code;
    result.wallMs = wallMs;
  } catch (e) {
    result.error = e.message || String(e);
  } finally {
    gw.kill("SIGTERM");
    if ((await waitExit(gw, 15000)) === null) gw.kill("SIGKILL");
    closeSync(gwLog);
  }
  if (result.wallMs != null) {
    Object.assign(result, analyzeSession({ timing: readJsonl(timingLog), wallMs: result.wallMs, dcHost: cfg.dcHost, gatewayHost: `127.0.0.1:${port}` }));
  }
  result.ledger = await readLedger(auditDb);
  if (cfg.dcAuditDb) {
    // DefenseClaw writes its judge rows from a queue.
    await new Promise((r) => setTimeout(r, 1500));
    result.judge = await readJudge(cfg.dcAuditDb, session);
  }
  if (!args.keep && !result.error) {
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    } catch {
      /* keep it */
    }
  }
  return result;
}

const s = (ms) => (ms == null ? "—" : `${(ms / 1000).toFixed(2)} s`);

function summarizeArm(sessions) {
  const ok = sessions.filter((x) => !x.error && x.code === 0);
  const sumEvent = {};
  for (const x of ok) {
    for (const [k, v] of Object.entries(x.dcByEvent ?? {})) {
      const slot = (sumEvent[k] ??= { n: 0, ms: 0 });
      slot.n += v.n;
      slot.ms += v.ms;
    }
  }
  const per = (k) => median(ok.map((x) => x[k]));
  return {
    sessions: sessions.length,
    ok: ok.length,
    wall: per("wallMs"),
    wallIqr: [quantile(ok.map((x) => x.wallMs), 0.25), quantile(ok.map((x) => x.wallMs), 0.75)],
    model: per("modelMs"),
    dc: per("dcMs"),
    dcMean: ok.length ? ok.reduce((a, x) => a + x.dcMs, 0) / ok.length : null,
    dcPath: per("dcPathMs"),
    dcPathMean: ok.length ? ok.reduce((a, x) => a + x.dcPathMs, 0) / ok.length : null,
    harness: per("harnessMs"),
    toolCalls: per("toolCalls"),
    modelRequests: per("modelRequests"),
    turnaround: median(ok.flatMap((x) => x.turnaroundMs)),
    report: per("reportMs"),
    overlap: per("overlapMs"),
    byEvent: Object.fromEntries(
      Object.entries(sumEvent)
        .sort()
        .map(([k, v]) => [k, { perSession: round(v.n / ok.length, 2), msEach: round(v.ms / v.n) }]),
    ),
    refused: ok.flatMap((x) => x.ledger?.refused ?? []),
    judge: ok.some((x) => x.judge)
      ? (() => {
          const n = ok.reduce((a, x) => a + (x.judge?.n ?? 0), 0);
          const ms = ok.reduce((a, x) => a + (x.judge?.ms ?? 0), 0);
          return { perSession: round(n / ok.length, 2), msEach: n ? round(ms / n) : null, errors: ok.reduce((a, x) => a + (x.judge?.errors ?? 0), 0) };
        })()
      : null,
  };
}

function printReport(results, args) {
  const tag = args.label ? ` [${args.label}]` : "";
  const arms = Object.fromEntries(args.arms.map((a) => [a, summarizeArm(results.filter((r) => r.arm === a))]));
  console.log(`\n== real sessions${tag}: per session, median over the sessions that finished`);
  console.log(`  ${"".padEnd(28)} ${args.arms.map((a) => `DEFENSECLAW_SESSION=${a}`.padStart(24)).join("")}`);
  const row = (name, f) => console.log(`  ${name.padEnd(28)} ${args.arms.map((a) => String(f(arms[a])).padStart(24)).join("")}`);
  row("sessions finished", (x) => `${x.ok}/${x.sessions}`);
  row("wall (claude -p)", (x) => s(x.wall));
  row("  interquartile range", (x) => `${s(x.wallIqr[0])}–${s(x.wallIqr[1])}`);
  row("model (frontier requests)", (x) => s(x.model));
  row("DefenseClaw, all", (x) => s(x.dc));
  row("  on the path", (x) => s(x.dcPath));
  row("harness (Claude Code)", (x) => s(x.harness));
  row("tool calls", (x) => x.toolCalls);
  row("model requests", (x) => x.modelRequests);
  row("turnaround after a run", (x) => (x.turnaround == null ? "—" : `${round(x.turnaround)} ms`));
  if (args.arms.some((a) => arms[a].judge)) {
    row("judge calls (DefenseClaw's log)", (x) => (x.judge ? `${x.judge.perSession} × ${x.judge.msEach ?? "—"} ms` : "—"));
    row("judge calls that failed", (x) => (x.judge ? x.judge.errors : "—"));
  }
  const events = [...new Set(args.arms.flatMap((a) => Object.keys(arms[a].byEvent)))].sort();
  console.log(`\n== DefenseClaw requests${tag} (per session; ms each)`);
  for (const e of events) {
    console.log(`  ${e.padEnd(28)} ${args.arms.map((a) => {
      const v = arms[a].byEvent[e];
      return (v ? `${v.perSession} × ${v.msEach} ms` : "0").padStart(24);
    }).join("")}`);
  }
  for (const a of args.arms) {
    if (arms[a].refused.length) console.log(`  NOTE ${a}: ${arms[a].refused.length} call(s) refused: ${[...new Set(arms[a].refused)].join(", ")}`);
  }
  if (arms.off && arms.on && arms.off.ok && arms.on.ok) {
    const dPath = arms.on.dcPathMean - arms.off.dcPathMean;
    const dClose = arms.on.dcMean - arms.on.dcPathMean - (arms.off.dcMean - arms.off.dcPathMean);
    const dWall = arms.on.wall - arms.off.wall;
    const share = dPath / arms.on.wall;
    const spread = (arms.off.wallIqr[1] - arms.off.wallIqr[0]) / 2;
    console.log(`\n== does the model hide it?${tag}`);
    console.log(`  DefenseClaw on the path, on − off (mean):  +${round(dPath)} ms per session, ${round(100 * share, 2)}% of the median session`);
    console.log(`  and when the gateway closes, after claude -p has exited: +${round(dClose)} ms (the last turn's Stop, SessionEnd)`);
    console.log(`  wall, on − off (median):              ${dWall >= 0 ? "+" : ""}${round(dWall)} ms; the off arm's own half-IQR is ±${round(spread)} ms`);
    console.log(`  the path's share is serial: each of those requests is awaited before the harness gets its answer, so it adds to the session rather than overlapping the model`);
    if (arms.on.report != null) {
      console.log(
        `  the runs' reports take ${round(arms.on.report)} ms per session (median); sent after the answer, at most ${round(arms.on.overlap)} ms of that would overlap the harness's turnaround (${round(arms.on.turnaround)} ms median) and the result screen`,
      );
    }
  }
  return arms;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const dcUrl = process.env.DEFENSECLAW_URL || "http://127.0.0.1:18970";
  const tokenFile = process.env.DEFENSECLAW_TOKEN_FILE || "";
  const frontier = frontierFromEnv(process.env);
  if (!tokenFile) throw new Error("set DEFENSECLAW_TOKEN_FILE (platforms/halo/start_defenseclaw.sh prints it)");
  if (!frontier.upstream || !frontier.key) throw new Error("no frontier: source gw_env.sh (ANTHROPIC_BASE_URL, ANTHROPIC_CUSTOM_HEADERS) or set FRONTIER_UPSTREAM and FRONTIER_AUTH_KEY");
  const cfg = {
    dcUrl,
    dcHost: new URL(dcUrl).host,
    tokenFile,
    timeoutMs: Number(process.env.DEFENSECLAW_TIMEOUT_MS || 2000) || 2000,
    frontier,
    claudeBin: process.env.CLAUDE_BIN || "claude",
    axisBin: process.env.AXIS_BIN || "axis",
    dcAuditDb: process.env.DEFENSECLAW_AUDIT_DB || null,
  };
  console.log(`== real-session latency${args.label ? ` [${args.label}]` : ""}: ${args.repeat} × ${args.tasks.join(",")} × ${args.arms.join(",")}, model ${frontier.model}, DefenseClaw ${dcUrl}`);
  const results = [];
  for (let r = 0; r < args.repeat; r++) {
    const order = r % 2 ? [...args.arms].reverse() : args.arms;
    for (const task of args.tasks) {
      for (const arm of order) {
        const x = await runSession({ task, arm, repeat: r + 1, cfg, args });
        results.push(x);
        const status = x.error ? `ERROR ${x.error}` : x.code !== 0 ? `exit ${x.code}` : "ok";
        console.log(
          `  #${r + 1} ${task.padEnd(6)} ${arm.padEnd(3)} ${status.padEnd(6)} wall ${s(x.wallMs)}  model ${s(x.modelMs)}  DefenseClaw ${s(x.dcMs)}  calls ${x.toolCalls ?? "—"}  refused ${x.ledger?.refused.length ?? 0}${x.error || x.code ? `  (kept ${x.dir})` : ""}`,
        );
      }
    }
  }
  const arms = printReport(results, args);
  if (args.json) {
    writeFileSync(args.json, `${JSON.stringify({ label: args.label, model: frontier.model, arms, sessions: results }, null, 2)}\n`);
    console.log(`\n  wrote ${args.json}`);
  }
  const failed = results.filter((x) => x.error || x.code !== 0).length;
  console.log(`\nDEFENSECLAW SESSION LATENCY: ${failed ? `${failed} session(s) did not finish` : "done"}`);
  process.exit(failed === results.length ? 1 : 0);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((e) => {
    console.error(e.message || e);
    process.exit(1);
  });
}
