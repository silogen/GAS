#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// replay.mjs — replay the SWE-bench session-shape trace through one of the
// execution paths in arms.mjs. Driven by run.sh.
//
// Each trace session is one agent session with one work lease: its turns
// share the lease's directory (the trace appends to one scratch file across
// turns), as they would under one lease on the host.
//
// Metrics: startup = time until the session can take tool calls; first tool = the
// session's first call; steady = every later call; wall/throughput include
// startup, calls and session end. Session end is reported separately.
//
//   node replay.mjs --arm <arm> --run <n> --trace inputs/trace.jsonl --root <state root> \
//     --out-dir <dir> --axis-policy <policy> [--concurrency 4] [--socket <helper.sock>] [--image <ref>] \
//     [--mem-mib 1024] [--axis-bin ..]

import fs from "node:fs";
import path from "node:path";

import { ensureLeaseWorkspace } from "../../stack/shared/state_namespace.js";
import { ARMS, openArm } from "./arms.mjs";

const args = Object.fromEntries(
  process.argv
    .slice(2)
    .reduce((pairs, value, i, all) => (i % 2 === 0 ? [...pairs, [value.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
const arm = args.arm;
const run = Number(args.run || 1);
const concurrency = Number(args.concurrency || 4);
if (!ARMS.includes(arm) || !args.trace || !args["out-dir"] || !args.root || !args["axis-policy"]) {
  console.error(`usage: replay.mjs --arm ${ARMS.join("|")} --run N --trace T --root R --out-dir D --axis-policy P`);
  process.exit(2);
}

const sessions = fs.readFileSync(args.trace, "utf8").trim().split("\n").map((l) => JSON.parse(l));
const sandbox = openArm(arm, {
  socket: args.socket,
  image: args.image,
  memMib: Number(args["mem-mib"] || 1024),
  axisBin: args["axis-bin"],
  axisPolicy: args["axis-policy"],
});
const errors = [];
const rows = [];
const now = () => Number(process.hrtime.bigint()) / 1e6;

async function runSession(session) {
  const sid = session.session_id;
  const ctx = { sessionId: `replay-${arm}-${run}-${sid}`, root: path.join(args.root, `${arm}-${run}-${sid}`) };
  const lease = { lease_id: `L-${sid}`.replace(/[^A-Za-z0-9._-]/g, "-"), campaign_id: `replay-${run}`, lease_epoch: 1 };
  const workspace = ensureLeaseWorkspace(ctx.root, lease.lease_id);
  // The trace's session_command, applied to the host lease directory before
  // the session starts (same for every arm; the VM imports this copy).
  fs.writeFileSync(path.join(workspace, "fixture.txt"), "fixture\n");
  fs.writeFileSync(path.join(workspace, "scratch.txt"), "");
  const work = sandbox.work(ctx, lease);

  const t0 = now();
  if (!(await sandbox.start(ctx))) {
    errors.push(`${sid} start: sandbox did not start`);
    await sandbox.stop(ctx);
    return;
  }
  const startupMs = now() - t0;

  let index = 0;
  let appends = 0;
  for (const turn of session.turns) {
    for (const call of turn.tool_calls) {
      const command =
        call.tool === "read"
          ? `cat ${call.read_path.replaceAll("{WORK}", work)}`
          : call.tool_command[2].replaceAll("{WORK}", work);
      if (call.tool === "bash" && command.includes(">>")) appends += 1;
      const start = now();
      const result = await sandbox.exec(command, ctx, lease);
      const rtt = now() - start;
      if (result.code !== 0) errors.push(`${sid} seq=${call.seq} exit=${result.code} ${result.stderr.slice(0, 200)}`);
      else if (call.tool === "read" && !result.stdout.includes("fixture")) errors.push(`${sid} seq=${call.seq} read ${JSON.stringify(result.stdout)}`);
      rows.push({ session_id: sid, seq: call.seq, tool: call.tool, is_first_tool: index === 0, rtt_ms: +rtt.toFixed(3) });
      index += 1;
    }
  }

  const tEnd = now();
  await sandbox.stop(ctx);
  const endMs = now() - tEnd;
  // Proves the session's writes reached the host lease directory (for the VM:
  // through sync-back at session end; for a container: the bind mount).
  const lines = fs.readFileSync(path.join(workspace, "scratch.txt"), "utf8").split("\n").filter(Boolean).length;
  if (lines !== appends) errors.push(`${sid} scratch.txt has ${lines} lines, expected ${appends}`);
  rows.push({ session_id: sid, seq: -1, tool: "_session", startup_ms: +startupMs.toFixed(3), end_ms: +endMs.toFixed(3), session_wall_ms: +(now() - t0).toFixed(3) });
}

const t0 = now();
const queue = [...sessions];
await Promise.all(
  Array.from({ length: concurrency }, async () => {
    while (queue.length) await runSession(queue.shift());
  }),
);
const wallS = (now() - t0) / 1000;

const pct = (values, p) => {
  const s = [...values].sort((a, b) => a - b);
  if (!s.length) return null;
  return +s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))].toFixed(3);
};
const tools = rows.filter((r) => r.seq !== -1);
const ends = rows.filter((r) => r.seq === -1);
const first = tools.filter((r) => r.is_first_tool).map((r) => r.rtt_ms);
const steady = tools.filter((r) => !r.is_first_tool).map((r) => r.rtt_ms);
const summary = {
  arm,
  run,
  concurrency,
  sessions: ends.length,
  tool_calls: tools.length,
  wall_s: +wallS.toFixed(3),
  throughput_calls_s: +(tools.length / wallS).toFixed(2),
  startup_p50_ms: pct(ends.map((r) => r.startup_ms), 50),
  startup_p95_ms: pct(ends.map((r) => r.startup_ms), 95),
  first_tool_p50_ms: pct(first, 50),
  first_tool_p95_ms: pct(first, 95),
  steady_p50_ms: pct(steady, 50),
  steady_p95_ms: pct(steady, 95),
  steady_p99_ms: pct(steady, 99),
  end_p50_ms: pct(ends.map((r) => r.end_ms), 50),
  end_p95_ms: pct(ends.map((r) => r.end_ms), 95),
  errors: errors.length,
  error_samples: errors.slice(0, 10),
};
fs.mkdirSync(args["out-dir"], { recursive: true });
const base = path.join(args["out-dir"], `${arm}-${run}`);
fs.writeFileSync(`${base}.json`, JSON.stringify(summary, null, 2) + "\n");
const cols = ["session_id", "seq", "tool", "is_first_tool", "rtt_ms", "startup_ms", "end_ms", "session_wall_ms"];
fs.writeFileSync(`${base}.csv`, [cols.join(","), ...rows.map((r) => cols.map((c) => r[c] ?? "").join(","))].join("\n") + "\n");
console.log(JSON.stringify(summary));
const expected = sessions.reduce((n, s) => n + s.turns.reduce((m, t) => m + t.tool_calls.length, 0), 0);
if (errors.length || tools.length !== expected) process.exit(1);
