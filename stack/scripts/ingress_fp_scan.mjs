#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// How often the ingress screen withholds or taints ordinary content, and how
// long it makes the agent wait. Every text file under the given paths goes
// through the real screen (gateway/inference_plane/ingress_screen.js) as if
// the agent had read it with run, and DefenseClaw judges it. Reports counts,
// latency per file, why DefenseClaw did not answer when it did not, and for
// each withheld or tainting file its path and rule ids; never the content.
// Needs DEFENSECLAW_URL and DEFENSECLAW_TOKEN_FILE (scripts/ingress_fp_scan.sh
// starts DefenseClaw). The consult timeout is production's unless
// DEFENSECLAW_TIMEOUT_MS says otherwise. --jobs files are screened at once
// (default 1, as one agent's results arrive). Skips .git, symlinks, binary
// files, files over 1 MiB, and node_modules unless the path given is in one.
//
//   node scripts/ingress_fp_scan.mjs [--name REGEX] [--max N] [--jobs N] PATH...

import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import { createIngressScreen } from "../gateway/inference_plane/ingress_screen.js";
import { consultConfig } from "../shared/admit_consult.js";
import { ingressConfig } from "../shared/ingress.js";

const args = process.argv.slice(2);
let nameRe = null;
let max = 5000;
let jobs = 1;
const roots = [];
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === "--name") nameRe = new RegExp(args[++i], "i");
  else if (args[i] === "--max") max = Number(args[++i]);
  else if (args[i] === "--jobs") jobs = Math.max(1, Number(args[++i]) || 1);
  else roots.push(resolve(args[i]));
}
if (!roots.length || !process.env.DEFENSECLAW_URL || !process.env.DEFENSECLAW_TOKEN_FILE) {
  console.error(
    "usage: DEFENSECLAW_URL=... DEFENSECLAW_TOKEN_FILE=... node scripts/ingress_fp_scan.mjs [--name REGEX] [--max N] [--jobs N] PATH...",
  );
  process.exit(64);
}

const MAX_BYTES = 1024 * 1024;

function* textFiles(root) {
  const inModules = root.split(/[\\/]/).includes("node_modules");
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let names;
    try {
      names = readdirSync(dir).sort();
    } catch {
      continue;
    }
    for (const name of names) {
      const p = join(dir, name);
      let st;
      try {
        st = lstatSync(p);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (name === ".git" || (name === "node_modules" && !inModules)) continue;
        stack.push(p);
      } else if (st.isFile() && st.size > 0 && st.size <= MAX_BYTES && (!nameRe || nameRe.test(name))) {
        const buf = readFileSync(p);
        if (!buf.includes(0)) yield { path: p, text: buf.toString("utf8") };
      }
    }
  }
}

const env = { ...process.env, DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_CONSULT_FAIL: "closed" };
const timeoutMs = consultConfig(env).timeoutMs;
const records = new Map();
const screen = createIngressScreen({
  cfg: ingressConfig({ GAS_INGRESS: "on" }),
  env,
  emit: (r) => records.set(r.tool_use_id, r),
});
const identity = { session: "ingress-fp-scan" };

async function judge(file, id) {
  const body = {
    messages: [
      { role: "user", content: "scan" },
      { role: "assistant", content: [{ type: "tool_use", id, name: "mcp__axis__run", input: {} }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: file.text }] },
    ],
  };
  const started = performance.now();
  await screen.screen(body, { identity, trace: { turn: 0 } });
  return { record: records.get(id), ms: performance.now() - started };
}

const count = (map, key) => map.set(key, (map.get(key) || 0) + 1);
const tally = (map) => [...map].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(", ");
const pct = (n, of) => (of ? `${((100 * n) / of).toFixed(1)}%` : "0%");
const at = (sorted, q) => (sorted.length ? Math.round(sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))]) : 0);

const overall = { files: 0, withheld: 0, tainted: 0, passed: 0 };
for (const root of roots) {
  const queue = [];
  for (const f of textFiles(root)) {
    if (queue.length >= max) break;
    queue.push(f);
  }
  const flagged = [];
  const rules = new Map();
  const ignored = new Map();
  const noAnswer = new Map();
  const latencies = [];
  let passed = 0;
  let bytes = 0;
  let next = 0;
  async function worker() {
    while (next < queue.length) {
      const f = queue[next];
      const id = `fp_${next}`;
      next += 1;
      const { record: r, ms } = await judge(f, id);
      latencies.push(ms);
      bytes += f.text.length;
      for (const rule of r?.consult?.ignored_rule_ids ?? []) count(ignored, rule);
      if (r?.consult?.ignored_rule_ids?.length && !r.consult.rule_ids.length && !r.taint.length) passed += 1;
      if (r?.consult?.class === "unreachable") count(noAnswer, r.consult.reason || "no reason given");
      if (!r?.taint?.length) continue;
      flagged.push({ path: relative(root, f.path) || f.path, withheld: r.withheld, rules: r.consult?.rule_ids ?? [], taint: r.taint });
      for (const rule of r.consult?.rule_ids ?? []) count(rules, rule);
    }
  }
  await Promise.all(Array.from({ length: jobs }, worker));
  const files = queue.length;
  const withheld = flagged.filter((f) => f.withheld).length;
  const tainted = flagged.length - withheld;
  latencies.sort((a, b) => a - b);
  console.log(
    `[fp] ${root}: ${files} files, ${(bytes / 1e6).toFixed(1)} M characters${nameRe ? `, names ${nameRe}` : ""}` +
      `${files >= max ? ` (first ${max})` : ""}; consult timeout ${timeoutMs} ms, ${jobs} at a time`,
  );
  console.log(
    `[fp]   withheld ${withheld} (${pct(withheld, files)}); tainted without withholding ${tainted} (${pct(tainted, files)}); ` +
      `passed with only command/path rules ${passed} (${pct(passed, files)})`,
  );
  console.log(`[fp]   screen time per file: p50 ${at(latencies, 0.5)} ms, p95 ${at(latencies, 0.95)} ms, max ${at(latencies, 1)} ms`);
  if (noAnswer.size) console.log(`[fp]   no answer: ${tally(noAnswer)}`);
  if (rules.size) console.log(`[fp]   rules: ${tally(rules)}`);
  if (ignored.size) console.log(`[fp]   command/path rules, not counted: ${tally(ignored)}`);
  for (const f of flagged.sort((a, b) => a.path.localeCompare(b.path))) {
    console.log(`[fp]   ${f.withheld ? "withheld" : "tainted "} ${f.path}  [${f.rules.join(",") || f.taint.join(",")}]`);
  }
  overall.files += files;
  overall.withheld += withheld;
  overall.tainted += tainted;
  overall.passed += passed;
}
console.log(
  `[fp] total: ${overall.files} files, withheld ${overall.withheld}, tainted without withholding ${overall.tainted}, ` +
    `passed with only command/path rules ${overall.passed}`,
);
