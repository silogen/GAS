#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// measure_prompts.sh's bookkeeping:
//
//   lease   --db DB --state DIR            the directory of the lease the job's run calls used most
//   run     --arm A --repeat N --dir R     one run as a JSON line: claude.out's result event, the
//           [--f2p 0|1] [--p2p 0|1]        ledger's calls and refusals, the grade, what the agent
//           [--arrived 0|1] [--seconds S]  changed under src/ and the python it ran
//           [--src-diff TEXT] [--python V]
//   summary FILE                           per arm: runs counted, resolved, and the medians; then
//                                          one line per run

import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { workspacePath } from "../../../../stack/shared/state_namespace.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../../../../stack/package.json"));

function opts(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i += 2) o[argv[i].replace(/^--/, "")] = argv[i + 1];
  return o;
}

function ledger(dbPath) {
  if (!existsSync(dbPath)) return { rows: () => [] };
  const Database = require("better-sqlite3");
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  const cache = new Map();
  return {
    rows(event) {
      if (!cache.has(event)) cache.set(event, db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data)));
      return cache.get(event);
    },
    close: () => db.close(),
  };
}

function lease({ db, state }) {
  const l = ledger(db);
  const counts = new Map();
  for (const c of l.rows("axis.toolcall")) if (c.lease_id) counts.set(c.lease_id, (counts.get(c.lease_id) || 0) + 1);
  l.close?.();
  const top = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
  if (top) process.stdout.write(workspacePath(state, top) ?? "");
}

function run(o) {
  const R = o.dir;
  const stream = existsSync(join(R, "claude.out"))
    ? readFileSync(join(R, "claude.out"), "utf8")
        .split("\n")
        .map((l) => {
          try {
            return JSON.parse(l);
          } catch {
            return null;
          }
        })
        .filter(Boolean)
    : [];
  const result = stream.find((e) => e.type === "result") ?? {};
  const usage = result.usage ?? {};
  const l = ledger(join(R, "audit.db"));
  const calls = l.rows("axis.toolcall");
  const outcomes = {};
  for (const c of calls) {
    const k = `${c.decision ?? "?"}/${c.outcome ?? "?"}`;
    outcomes[k] = (outcomes[k] || 0) + 1;
  }
  const requests = l.rows("llm.request");
  const turns = l.rows("llm.turn_classified").map((t) => t.envelope);
  const start = l.rows("axis.session_start")[0];
  l.close?.();
  const flag = (v) => (v === undefined ? null : v === "1");
  console.log(
    JSON.stringify({
      arm: o.arm,
      repeat: Number(o.repeat),
      arrived: flag(o.arrived),
      f2p: flag(o.f2p),
      p2p: flag(o.p2p),
      resolved: o.f2p === "1" && o.p2p === "1",
      seconds: o.seconds === undefined ? null : Number(o.seconds),
      stop: result.subtype ?? "no_result",
      is_error: result.is_error ?? null,
      num_turns: result.num_turns ?? null,
      duration_ms: result.duration_ms ?? null,
      cost_usd: result.total_cost_usd ?? null,
      input_tokens: usage.input_tokens ?? null,
      output_tokens: usage.output_tokens ?? null,
      cache_creation_input_tokens: usage.cache_creation_input_tokens ?? null,
      cache_read_input_tokens: usage.cache_read_input_tokens ?? null,
      run_calls: calls.length,
      outcomes,
      model_calls: requests.length,
      model_calls_refused: requests.filter((e) => e.decision === "refused").length,
      envelopes: turns,
      src_diff: o["src-diff"] ?? null,
      python: o.python ?? null,
      prompt: start?.harness_launch?.prompt ?? { mode: "minimal" },
    }),
  );
}

const median = (xs) => {
  const v = xs.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (!v.length) return null;
  return v.length % 2 ? v[(v.length - 1) / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2;
};

function summary(file) {
  const runs = readFileSync(file, "utf8")
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l));
  const arms = [...new Set(runs.map((r) => r.arm))];
  const lines = [];
  const head = ["arm", "runs", "counted", "resolved", "f2p", "turns", "run calls", "in tok", "out tok", "cache read", "cost $", "seconds"];
  lines.push(head.join(" | "));
  for (const arm of arms) {
    const all = runs.filter((r) => r.arm === arm);
    const counted = all.filter((r) => r.arrived !== false);
    const m = (k) => median(counted.map((r) => r[k]));
    const fmt = (x, d = 0) => (x === null ? "-" : Number(x).toFixed(d));
    lines.push(
      [
        arm,
        all.length,
        counted.length,
        `${counted.filter((r) => r.resolved).length}/${counted.length}`,
        `${counted.filter((r) => r.f2p).length}/${counted.length}`,
        fmt(m("num_turns")),
        fmt(m("run_calls")),
        fmt(m("input_tokens")),
        fmt(m("output_tokens")),
        fmt(m("cache_read_input_tokens")),
        fmt(m("cost_usd"), 3),
        fmt(m("seconds")),
      ].join(" | "),
    );
  }
  console.log(lines.join("\n"));
  const outcomes = (o) =>
    Object.entries(o ?? {})
      .map(([k, v]) => `${k} ${v}`)
      .join(", ");
  for (const r of runs) {
    console.log(
      `  run: ${r.arm} #${r.repeat}: ${(r.envelopes ?? []).join("+") || "no turn classified"}, stop ${r.stop}, ${r.num_turns ?? "?"} turns, ` +
        `src ${r.src_diff ?? "?"}, f2p ${r.f2p ? "pass" : "fail"}, p2p ${r.p2p ? "pass" : "fail"}` +
        `${r.arrived === false ? ", the lease never got the repository" : ""}${r.model_calls_refused ? `, ${r.model_calls_refused} model calls refused` : ""}` +
        `; calls ${outcomes(r.outcomes) || "none"}; python ${r.python ?? "?"}`,
    );
  }
}

const [command, ...rest] = process.argv.slice(2);
if (command === "lease") lease(opts(rest));
else if (command === "run") run(opts(rest));
else if (command === "summary") summary(rest[0]);
else {
  console.error("usage: prompt_report.mjs lease|run|summary ...");
  process.exitCode = 2;
}
