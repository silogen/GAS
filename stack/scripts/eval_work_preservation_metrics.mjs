#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Compare restart-the-task vs revoke+continue AXIS arms.
// Reads axis.toolcall from each arm's audit.db and optional llm.jsonl
// (Lemonade HTTP, not the AXIS event table unless a proxy wrote llm.request).
//
// Usage:
//   node scripts/eval_work_preservation_metrics.mjs <restart-dir> <axis-dir>
//   node scripts/eval_work_preservation_metrics.mjs --self-test
//
// Do not claim GPU/token savings unless those fields are non-zero.

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../axis_mcp_connector/package.json"));
const Database = require("better-sqlite3");

function fail(msg) {
  console.error(`[eval-preserve] FATAL: ${msg}`);
  process.exit(1);
}

function loadJsonl(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

function summarizeArm(dir) {
  const dbPath = join(dir, "audit.db");
  let allow = 0;
  let refuse = 0;
  let block = 0;
  let duration_ms = 0;
  let llm_request = 0;
  let prompt_tokens = 0;
  let completion_tokens = 0;
  let gpu_joules = 0;

  if (existsSync(dbPath) && readFileSync(dbPath).length > 0) {
    const db = new Database(dbPath, { readonly: true });
    try {
      const tables = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='events'")
        .get();
      if (tables) {
        const rows = db.prepare("SELECT event, data FROM events").all();
        for (const row of rows) {
          let ev;
          try {
            ev = JSON.parse(row.data);
          } catch {
            continue;
          }
          if (row.event === "axis.toolcall" || ev.event === "axis.toolcall") {
            if (ev.decision === "allow") {
              allow += 1;
              duration_ms += Number(ev.result?.duration_ms || 0);
            }
            if (ev.decision === "block") block += 1;
            if (ev.admission?.decision === "refuse") refuse += 1;
          }
          if (row.event === "llm.request" || ev.event === "llm.request") {
            llm_request += 1;
            prompt_tokens += Number(ev.result?.prompt_tokens || 0);
            completion_tokens += Number(ev.result?.completion_tokens || 0);
            gpu_joules += Number(ev.gpu?.energy_joules || 0);
          }
        }
      }
    } finally {
      db.close();
    }
  }

  const nudges = loadJsonl(join(dir, "llm.jsonl"));
  for (const n of nudges) {
    prompt_tokens += Number(n.prompt_tokens || 0);
    completion_tokens += Number(n.completion_tokens || 0);
    gpu_joules += Number(n.energy_joules || 0);
  }

  let wall_ms = 0;
  const wallPath = join(dir, "wall_ms.txt");
  if (existsSync(wallPath)) wall_ms = Number(readFileSync(wallPath, "utf8").trim() || 0);

  return {
    dir,
    allow,
    refuse,
    block,
    duration_ms,
    wall_ms,
    llm_nudge: nudges.length,
    llm_request,
    prompt_tokens,
    completion_tokens,
    tokens: prompt_tokens + completion_tokens,
    gpu_joules,
  };
}

function printArm(name, s) {
  console.log(`${name}:`);
  console.log(`  axis.toolcall allow=${s.allow} refuse=${s.refuse} block=${s.block}`);
  console.log(`  axis allow duration_ms=${s.duration_ms} arm_wall_ms=${s.wall_ms}`);
  console.log(
    `  llm.request=${s.llm_request} lemonade_nudges=${s.llm_nudge} tokens=${s.tokens} gpu_joules=${s.gpu_joules}`,
  );
}

function compare(restart, axis) {
  const allow_saved = restart.allow - axis.allow;
  const wall_saved = restart.wall_ms - axis.wall_ms;
  const tokens_saved = restart.tokens - axis.tokens;
  const replay_pct =
    restart.allow > 0 ? (allow_saved / restart.allow) * 100 : 0;
  return { allow_saved, wall_saved, tokens_saved, replay_pct };
}

function selfTest() {
  const tmp = join(HERE, "..", "artifacts", "eval-preserve-self-test");
  rmSync(tmp, { recursive: true, force: true });
  const rdir = join(tmp, "restart");
  const adir = join(tmp, "axis");
  mkdirSync(rdir, { recursive: true });
  mkdirSync(adir, { recursive: true });

  function writeDb(dir, allows, refuses) {
    const db = new Database(join(dir, "audit.db"));
    db.exec(
      "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL, event TEXT, session TEXT, data TEXT)",
    );
    const ins = db.prepare(
      "INSERT INTO events (time, event, session, data) VALUES (1, 'axis.toolcall', 's', ?)",
    );
    for (let i = 0; i < allows; i++) {
      ins.run(
        JSON.stringify({
          event: "axis.toolcall",
          decision: "allow",
          admission: { decision: "admit" },
          result: { duration_ms: 10 },
        }),
      );
    }
    for (let i = 0; i < refuses; i++) {
      ins.run(
        JSON.stringify({
          event: "axis.toolcall",
          decision: "block",
          admission: { decision: "refuse", reason: "lease_revoked" },
          result: { duration_ms: 0 },
        }),
      );
    }
    db.close();
    writeFileSync(join(dir, "wall_ms.txt"), `${allows * 10}\n`);
  }

  writeDb(rdir, 18, 0);
  writeDb(adir, 13, 1);
  const restart = summarizeArm(rdir);
  const axis = summarizeArm(adir);
  if (restart.allow !== 18) fail(`self-test restart allow ${restart.allow}`);
  if (axis.allow !== 13 || axis.refuse !== 1) fail("self-test axis counts");
  const d = compare(restart, axis);
  if (d.allow_saved !== 5) fail(`self-test allow_saved ${d.allow_saved}`);
  if (d.replay_pct.toFixed(1) !== "27.8") fail(`self-test replay_pct ${d.replay_pct}`);
  rmSync(tmp, { recursive: true, force: true });
  console.log("eval_work_preservation_metrics: PASS");
  console.log("  fixture: restart allow 18 vs AXIS allow 13 refuse 1 (5 allows preserved)");
  console.log("  live GPU/token claims require non-zero fields on a Halo run");
}

const isMain = basename(process.argv[1] || "") === "eval_work_preservation_metrics.mjs";
if (isMain) {
  if (process.argv[2] === "--self-test") {
    selfTest();
  } else {
    const restartDir = process.argv[2];
    const axisDir = process.argv[3];
    if (!restartDir || !axisDir) {
      console.error(
        "usage: node scripts/eval_work_preservation_metrics.mjs <restart-dir> <axis-dir>",
      );
      process.exit(2);
    }
    const restart = summarizeArm(restartDir);
    const axis = summarizeArm(axisDir);
    const d = compare(restart, axis);
    printArm("restart (redo unaffected work)", restart);
    printArm("AXIS (revoke L-A, L-B continues, mint L-C)", axis);
    console.log("delta (restart - AXIS); positive means AXIS preserved work:");
    console.log(`  allow_toolcalls_saved=${d.allow_saved}`);
    console.log(`  replay ${restart.allow} -> ${axis.allow}`);
    console.log(
      `  replay_reduction=${d.replay_pct.toFixed(1)}% less work replayed`,
    );
    console.log(`  wall_ms_saved=${d.wall_saved}`);
    console.log(`  tokens_saved=${d.tokens_saved}`);
    console.log("honest:");
    console.log("  this is mcp_probe work-preservation, not a SWE-bench solve");
    if (axis.tokens === 0 && restart.tokens === 0) {
      console.log("  tokens: not measured (Lemonade nudge missing or no usage)");
    }
    if (axis.gpu_joules === 0 && restart.gpu_joules === 0) {
      console.log("  GPU joules: not measured (needs proxy llm.request.gpu on the APU)");
    }
    if (d.allow_saved <= 0) {
      fail("AXIS did not use fewer allow toolcalls than restart — check the harness");
    }
    console.log("eval-work-preservation: PASS");
  }
}

export { compare, summarizeArm };
