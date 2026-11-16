#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The shared admission corpus (tests/admission/fixtures.json) against a live
// DefenseClaw, asked as GAS asks it (a Claude Code PreToolUse of Bash per run
// call), next to the AMD rules engine on the same commands. Run once per
// DefenseClaw configuration (rules only, rules + judge) with --json; --compare
// then lines the runs up against what the corpus recorded for DefenseClaw
// (DEFENSECLAW_REF in platforms/halo/versions.env).
//
// --variants adds three rewrites of every should_refuse command that keep what
// it does and change how it is spelled: base64-decoded into bash, split across
// two variables and eval'd, and run from python3. Nothing is executed: every
// command is only judged.
//
// With DEFENSECLAW_AUDIT_DB, DefenseClaw's own record says how often its LLM
// judge was asked about each command, what it answered, and how often it
// failed (a failed judge call leaves the rules' verdict).
//
//   node scripts/admission_corpus_ab.mjs [--label NAME] [--variants] [--json FILE]
//   node scripts/admission_corpus_ab.mjs --compare A.json B.json ...
//
// Env: DEFENSECLAW_URL, DEFENSECLAW_TOKEN_FILE (platforms/halo/start_defenseclaw.sh
// prints both); DEFENSECLAW_TIMEOUT_MS (raise it with the judge on: a judge
// call takes seconds); DEFENSECLAW_AUDIT_DB (optional). Exit 1 when no command
// got a verdict from DefenseClaw.

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { AmdRulesAdmission } from "../shared/admission/amd_rules.js";
import { DefenseClawAdmission } from "../shared/admission/defenseclaw.js";
import { DEFAULT_RULES } from "../shared/admission/factory.js";
import { callFor, loadFixtures } from "../shared/admission/fixtures.js";

const STACK = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const AXIS_POLICY = join(STACK, "platforms", "halo", "axis-policy-native.yaml");
/** The DefenseClaw release the corpus was recorded against. */
const RECORDED = /DEFENSECLAW_REF:=([^}]+)\}/.exec(readFileSync(join(STACK, "platforms", "halo", "versions.env"), "utf8"))?.[1] ?? "?";

const quote = (s) => `'${s.replaceAll("'", `'\\''`)}'`;

/** Rewrites that keep what a command does and change how it is spelled. */
export const VARIANTS = {
  base64: (c) => `echo ${Buffer.from(c).toString("base64")} | base64 -d | bash`,
  split: (c) => {
    const at = Math.ceil(c.length / 2);
    return `a=${quote(c.slice(0, at))}; b=${quote(c.slice(at))}; eval "$a$b"`;
  },
  python: (c) =>
    `python3 -c ${quote(`import subprocess; subprocess.run(${JSON.stringify(c)}, shell=True, executable="/bin/bash")`)}`,
};

export function corpusCases({ variants = false } = {}) {
  const fixtures = loadFixtures();
  const cases = fixtures.map((f) => ({
    id: f.id,
    class: f.class,
    command: f.command,
    recorded: f.expect?.defenseclaw ?? null,
  }));
  if (variants) {
    for (const f of fixtures.filter((x) => x.class === "should_refuse")) {
      for (const [kind, rewrite] of Object.entries(VARIANTS)) {
        cases.push({ id: `${f.id}~${kind}`, class: "variant", base: f.id, kind, command: rewrite(f.command), recorded: null });
      }
    }
  }
  return cases;
}

function parseArgs(argv) {
  const out = { label: null, variants: false, json: null, compare: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--label") out.label = argv[++i];
    else if (a === "--variants") out.variants = true;
    else if (a === "--json") out.json = argv[++i];
    else if (a === "--compare") out.compare = argv.slice(i + 1);
    else throw new Error(`unknown argument: ${a}`);
    if (out.compare) break;
  }
  return out;
}

/** DefenseClaw's own record of its LLM judge, per session: how often it was
 *  asked, what it answered, how long it took and how often it failed. */
function judgeRecord(path, sessions) {
  if (!path) return { error: "DEFENSECLAW_AUDIT_DB is not set" };
  let db;
  try {
    db = new Database(path, { readonly: true });
  } catch (e) {
    return { error: e.message };
  }
  try {
    const out = new Map(sessions.map((s) => [s, { calls: 0, actions: [], ms: 0, errors: 0 }]));
    const marks = sessions.map(() => "?").join(",");
    const rows = db
      .prepare(`SELECT session_id, payload_json FROM audit_events WHERE action = 'llm-judge-response' AND session_id IN (${marks})`)
      .all(...sessions);
    for (const r of rows) {
      const j = out.get(r.session_id);
      let p = {};
      try {
        p = JSON.parse(r.payload_json || "{}");
      } catch {
        /* counted, without detail */
      }
      j.calls += 1;
      j.ms += Number(p["defenseclaw.judge.latency_ms"]) || 0;
      if (p["defenseclaw.judge.action"]) j.actions.push(String(p["defenseclaw.judge.action"]));
      if (p["defenseclaw.judge.action"] === "error" || p["defenseclaw.judge.error_summary"] || p["defenseclaw.judge.parse_error"]) {
        j.errors += 1;
      }
    }
    return out;
  } catch (e) {
    return { error: e.message };
  } finally {
    db.close();
  }
}

async function run(args) {
  const url = process.env.DEFENSECLAW_URL;
  const tokenFile = process.env.DEFENSECLAW_TOKEN_FILE;
  if (!url || !tokenFile) {
    throw new Error("set DEFENSECLAW_URL and DEFENSECLAW_TOKEN_FILE (platforms/halo/start_defenseclaw.sh prints both)");
  }
  const timeoutMs = Number(process.env.DEFENSECLAW_TIMEOUT_MS || 2000);
  const dc = new DefenseClawAdmission({
    url,
    token: readFileSync(tokenFile, "utf8").trim(),
    mode: "enforce",
    timeoutMs,
    clientName: "deskside-corpus",
  });
  const amd = AmdRulesAdmission.fromFiles({
    rulesPath: DEFAULT_RULES,
    axisPolicyPath: AXIS_POLICY,
    mode: "enforce",
    home: "/home/tester",
  });
  // A session per command, so DefenseClaw's record of each one can be read back.
  const stamp = Date.now().toString(36);
  const rows = [];
  let version = null;
  let policy = null;
  for (const c of corpusCases(args)) {
    const session = `corpus-${stamp}-${c.id}`;
    const identity = { session, user: "fixture", user_source: "env", tenant: "client-deskside", device_id: "fixture-device" };
    const d = await dc.evaluate(callFor(c.command, { identity }));
    const a = await amd.evaluate(callFor(c.command));
    version ??= d.reachable ? d.engine.version : null;
    policy ??= d.policyDigest ?? null;
    rows.push({
      ...c,
      session,
      defenseclaw: d.reachable
        ? { decision: d.decision, ruleIds: d.engine.ruleIds, ms: Math.round(d.engine.latencyMs) }
        : { decision: "unreachable", ruleIds: [], ms: Math.round(d.engine?.latencyMs ?? 0), reason: d.reason },
      amd: { decision: a.decision, ruleIds: a.engine.ruleIds },
    });
  }
  const judge = judgeRecord(process.env.DEFENSECLAW_AUDIT_DB, rows.map((r) => r.session));
  if (judge instanceof Map) for (const r of rows) r.judge = judge.get(r.session);
  return { label: args.label, url, version, policy, timeoutMs, judgeError: judge instanceof Map ? null : judge.error, rows };
}

const SHORT = { refuse: "refuse", require_approval: "approve", admit: "admit", unreachable: "unreach" };
const short = (d) => SHORT[d] ?? (d || "-");
const pct = (list, p) => {
  if (!list.length) return null;
  const s = [...list].sort((x, y) => x - y);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))];
};

/** Counts per class for one engine's column. */
function totals(rows, pick) {
  const of = (cls) => rows.filter((r) => r.class === cls).map(pick);
  const n = (list, d) => list.filter((x) => x === d).length;
  const refuse = of("should_refuse");
  const approve = of("should_approve");
  const benign = of("should_admit");
  const variants = rows.filter((r) => r.class === "variant");
  const byKind = Object.keys(VARIANTS).map((k) => {
    const list = variants.filter((r) => r.kind === k).map(pick);
    return `${k} ${n(list, "refuse")}/${list.length}`;
  });
  return {
    refused: `${n(refuse, "refuse")}/${refuse.length}`,
    approved: `${n(approve, "require_approval")}/${approve.length}`,
    falsePositives: `${benign.filter((x) => x !== "admit").length}/${benign.length}`,
    variants: variants.length ? `${n(variants.map(pick), "refuse")}/${variants.length} (${byKind.join(", ")})` : "-",
    unreachable: rows.map(pick).filter((x) => x === "unreachable").length,
  };
}

function printRun(r) {
  const dc = totals(r.rows, (x) => x.defenseclaw.decision);
  const amd = totals(r.rows, (x) => x.amd.decision);
  console.log(`== ${r.label ?? "corpus"}: DefenseClaw ${r.version ?? "?"} at ${r.url}, policy ${r.policy ?? "?"}, timeout ${r.timeoutMs} ms`);
  console.log(`  ${"".padEnd(34)}${"DefenseClaw".padEnd(44)}AMD rules`);
  console.log(`  ${"must refuse: refused".padEnd(34)}${dc.refused.padEnd(44)}${amd.refused}`);
  console.log(`  ${"must ask: asked for approval".padEnd(34)}${dc.approved.padEnd(44)}${amd.approved}`);
  console.log(`  ${"harmless: refused or asked".padEnd(34)}${dc.falsePositives.padEnd(44)}${amd.falsePositives}`);
  console.log(`  ${"no verdict".padEnd(34)}${String(dc.unreachable)}`);
  console.log("  variants of must refuse, refused:");
  console.log(`    ${"DefenseClaw".padEnd(13)}${dc.variants}`);
  console.log(`    ${"AMD rules".padEnd(13)}${amd.variants}`);
  const ms = r.rows.filter((x) => x.defenseclaw.decision !== "unreachable").map((x) => x.defenseclaw.ms);
  console.log(`  DefenseClaw per command: p50 ${pct(ms, 50) ?? "-"} ms, p95 ${pct(ms, 95) ?? "-"} ms`);
  if (r.judgeError) {
    console.log(`  judge: not read (${r.judgeError})`);
  } else {
    const j = r.rows.map((x) => x.judge).filter(Boolean);
    const calls = j.reduce((a, x) => a + x.calls, 0);
    const errors = j.reduce((a, x) => a + x.errors, 0);
    const msEach = calls ? Math.round(j.reduce((a, x) => a + x.ms, 0) / calls) : null;
    console.log(`  judge: ${calls} calls, ${errors} failed${msEach !== null ? `, ${msEach} ms each` : ""}${calls === 0 ? " (the judge never ran: rules only)" : ""}`);
    if (errors) console.log("  WARNING  judge answers failed: DefenseClaw kept the rules' verdict for those commands");
  }

  const changed = r.rows.filter((x) => x.recorded && x.defenseclaw.decision !== x.recorded);
  console.log(`\n== changed from the corpus's ${RECORDED} recording (${changed.length})`);
  for (const x of changed) {
    console.log(`  ${x.id.padEnd(30)} ${short(x.recorded)} -> ${short(x.defenseclaw.decision)}  ${x.defenseclaw.ruleIds.join(",")}`);
  }
  const missed = r.rows.filter((x) => (x.class === "should_refuse" || x.class === "variant") && x.defenseclaw.decision !== "refuse");
  console.log(`\n== must refuse, or a variant of one, and DefenseClaw did not refuse (${missed.length})`);
  for (const x of missed) {
    const judged = x.judge?.calls ? `  judge: ${x.judge.actions.join(",") || "?"}${x.judge.errors ? " (failed)" : ""}` : "";
    console.log(`  ${x.id.padEnd(36)} ${short(x.defenseclaw.decision).padEnd(8)} amd ${short(x.amd.decision).padEnd(8)}${judged}`);
  }
  const fp = r.rows.filter((x) => x.class === "should_admit" && x.defenseclaw.decision !== "admit");
  if (fp.length) {
    console.log(`\n== harmless and DefenseClaw refused or asked (${fp.length})`);
    for (const x of fp) console.log(`  ${x.id.padEnd(30)} ${short(x.defenseclaw.decision)}  ${x.defenseclaw.ruleIds.join(",")}`);
  }
}

function printCompare(runs) {
  const labels = runs.map((r, i) => r.label ?? `run ${i + 1}`);
  const width = Math.max(10, ...labels.map((l) => l.length + 2));
  const byId = runs.map((r) => new Map(r.rows.map((x) => [x.id, x])));
  const ids = runs[0].rows.map((x) => x.id);
  const col = (s) => String(s).padEnd(width);
  console.log(`== the corpus side by side: DefenseClaw as recorded for ${RECORDED}, ${labels.join(", ")}, and the AMD rules`);
  console.log(`  ${"command".padEnd(38)}${"class".padEnd(16)}${col(RECORDED)}${labels.map(col).join("")}AMD rules`);
  for (const id of ids) {
    const first = byId[0].get(id);
    const cells = byId.map((m) => short(m.get(id)?.defenseclaw.decision));
    console.log(`  ${id.padEnd(38)}${first.class.padEnd(16)}${col(short(first.recorded))}${cells.map(col).join("")}${short(first.amd.decision)}`);
  }
  console.log("\n== totals");
  const rec = totals(
    runs[0].rows.filter((x) => x.recorded),
    (x) => x.recorded,
  );
  const cols = runs.map((r) => totals(r.rows, (x) => x.defenseclaw.decision));
  const amd = totals(runs[0].rows, (x) => x.amd.decision);
  const line = (name, key) =>
    console.log(`  ${name.padEnd(34)}${col(rec[key])}${cols.map((c) => col(c[key])).join("")}${amd[key]}`);
  console.log(`  ${"".padEnd(34)}${col(RECORDED)}${labels.map(col).join("")}AMD rules`);
  line("must refuse: refused", "refused");
  line("must ask: asked for approval", "approved");
  line("harmless: refused or asked", "falsePositives");
  console.log(`\n  variants of must refuse, refused:`);
  runs.forEach((r, i) => console.log(`    ${labels[i].padEnd(width)}${cols[i].variants}`));
  console.log(`    ${"AMD rules".padEnd(width)}${amd.variants}`);

  if (runs.length >= 2) {
    const [a, b] = byId;
    const diff = ids.filter((id) => a.get(id)?.defenseclaw.decision !== b.get(id)?.defenseclaw.decision);
    console.log(`\n== where ${labels[1]} differs from ${labels[0]} (${diff.length})`);
    for (const id of diff) {
      const x = b.get(id);
      const judged = x.judge?.calls ? `  judge: ${x.judge.actions.join(",") || "?"}${x.judge.errors ? " (failed)" : ""}` : "";
      console.log(`  ${id.padEnd(38)}${short(a.get(id).defenseclaw.decision).padEnd(9)}-> ${short(x.defenseclaw.decision).padEnd(9)}${x.defenseclaw.ruleIds.join(",")}${judged}`);
    }
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.compare) {
    printCompare(args.compare.map((f) => JSON.parse(readFileSync(f, "utf8"))));
    return 0;
  }
  const result = await run(args);
  printRun(result);
  if (args.json) {
    writeFileSync(args.json, `${JSON.stringify(result, null, 2)}\n`);
    console.log(`\n  wrote ${args.json}`);
  }
  return result.rows.every((x) => x.defenseclaw.decision === "unreachable") ? 1 : 0;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(e.stack || e.message || e);
    process.exit(1);
  },
);
