#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// How often the ingress screen withholds or taints ordinary content. Every text
// file under the given paths goes through the real screen
// (gateway/inference_plane/ingress_screen.js) as if the agent had read it with
// run, and DefenseClaw judges it. Reports counts, and for each withheld or
// tainting file its path and rule ids; never the content. Needs DEFENSECLAW_URL
// and DEFENSECLAW_TOKEN_FILE (scripts/ingress_fp_scan.sh starts DefenseClaw).
// Skips .git, symlinks, binary files, files over 1 MiB, and node_modules unless
// the path given is inside one.
//
//   node scripts/ingress_fp_scan.mjs [--name REGEX] [--max N] PATH...

import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import { createIngressScreen } from "../gateway/inference_plane/ingress_screen.js";
import { ingressConfig } from "../shared/ingress.js";

const args = process.argv.slice(2);
let nameRe = null;
let max = 5000;
const roots = [];
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === "--name") nameRe = new RegExp(args[++i], "i");
  else if (args[i] === "--max") max = Number(args[++i]);
  else roots.push(resolve(args[i]));
}
if (!roots.length || !process.env.DEFENSECLAW_URL || !process.env.DEFENSECLAW_TOKEN_FILE) {
  console.error("usage: DEFENSECLAW_URL=... DEFENSECLAW_TOKEN_FILE=... node scripts/ingress_fp_scan.mjs [--name REGEX] [--max N] PATH...");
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

const env = { ...process.env, DEFENSECLAW_CONSULT: "enforce", DEFENSECLAW_CONSULT_FAIL: "closed", DEFENSECLAW_TIMEOUT_MS: "10000" };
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
  await screen.screen(body, { identity, trace: { turn: 0 } });
  return records.get(id);
}

let overall = { files: 0, withheld: 0, tainted: 0 };
for (const root of roots) {
  const flagged = [];
  const rules = new Map();
  const reasons = new Map();
  let files = 0;
  let bytes = 0;
  let next = 0;
  const queue = [];
  for (const f of textFiles(root)) {
    if (queue.length >= max) break;
    queue.push(f);
  }
  async function worker() {
    while (next < queue.length) {
      const f = queue[next];
      const id = `fp_${next}`;
      next += 1;
      const r = await judge(f, id);
      files += 1;
      bytes += f.text.length;
      if (!r?.taint?.length) continue;
      flagged.push({ path: relative(root, f.path) || f.path, withheld: r.withheld, rules: r.consult?.rule_ids ?? [], taint: r.taint });
      for (const t of r.taint) reasons.set(t, (reasons.get(t) || 0) + 1);
      for (const id2 of r.consult?.rule_ids ?? []) rules.set(id2, (rules.get(id2) || 0) + 1);
    }
  }
  await Promise.all(Array.from({ length: 4 }, worker));
  const withheld = flagged.filter((f) => f.withheld).length;
  const pct = (n) => (files ? `${((100 * n) / files).toFixed(1)}%` : "0%");
  console.log(`[fp] ${root}: ${files} files, ${(bytes / 1e6).toFixed(1)} M characters${nameRe ? `, names ${nameRe}` : ""}${queue.length >= max ? ` (first ${max})` : ""}`);
  console.log(`[fp]   withheld ${withheld} (${pct(withheld)}); tainted without withholding ${flagged.length - withheld} (${pct(flagged.length - withheld)})`);
  if (reasons.size) console.log(`[fp]   reasons: ${[...reasons].map(([k, v]) => `${k} ${v}`).join(", ")}`);
  if (rules.size) console.log(`[fp]   rules: ${[...rules].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  for (const f of flagged.sort((a, b) => a.path.localeCompare(b.path))) {
    console.log(`[fp]   ${f.withheld ? "withheld" : "tainted "} ${f.path}  [${f.rules.join(",") || f.taint.join(",")}]`);
  }
  if (reasons.get("consult_unreachable")) console.log("[fp]   WARNING: DefenseClaw did not answer for some files; those counts are not verdicts");
  overall = { files: overall.files + files, withheld: overall.withheld + withheld, tainted: overall.tainted + flagged.length - withheld };
}
console.log(`[fp] total: ${overall.files} files, withheld ${overall.withheld}, tainted without withholding ${overall.tainted}`);
