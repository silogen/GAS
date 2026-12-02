#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Score a labelled prompt set with a selector. Prints counts, not percentages.
// Does not mint.
//
//   node scripts/laya_eval.mjs [laya|laya-threshold|llm|keyword]
//   SELECTOR_EVAL=catalog/selector_eval_heldout.json  other prompt set
//   AXIS_CATALOG=...                                  other catalog
//
// exact: selected labels equal the expected set.
// turn:  the label that decides the turn envelope is expected (or both empty).
// wider: the turn envelope is wider than any expected label's envelope;
//        auto counts the wider turns the catalog would allow without approval.
// held:  the LLM picks the LAYA cross-check did not confirm, held for an approver.
// Cases with a "kind" field also get a per-kind line.

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { loadCatalogFile, defaultCatalogPath, catalogByLabel } from "../shared/catalog.js";
import { decideBroker, classifyTurnEnvelope, holdUnconfirmed, ENVELOPE_RANK } from "../shared/catalog_admit.js";
import { callLayaLocal, layaSelectionFromEnv } from "../shared/laya_selector.js";
import { callLlmSelector } from "../shared/llm_selector.js";
import { classifyTurn } from "../gateway/inference_plane/turn_classify.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = process.env.SELECTOR_EVAL || join(HERE, "../catalog/selector_eval.json");

const mode = process.argv[2] || "laya";
const catalog = loadCatalogFile(process.env.AXIS_CATALOG || defaultCatalogPath());
const fixture = JSON.parse(readFileSync(FIXTURE, "utf8"));
const threshold = fixture.threshold ?? 0.7;

function selected(decisions) {
  return (decisions || []).filter((d) => d.selected).map((d) => d.label).sort();
}

function same(a, b) {
  return JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
}

async function decide(prompt) {
  if (mode === "keyword") {
    const turn = await classifyTurn(prompt, { LEMON_CLASSIFY_MODE: "keyword", AXIS_CATALOG: process.env.AXIS_CATALOG || "" });
    return { decisions: turn.decisions, category: turn.category, approval: turn.approval, scores: "" };
  }
  let jev;
  if (mode === "laya" || mode === "laya-threshold") {
    const sel = layaSelectionFromEnv({
      ...process.env,
      AXIS_SELECTOR_RULE: mode === "laya-threshold" ? "threshold" : process.env.AXIS_SELECTOR_RULE,
    });
    jev = await callLayaLocal({ catalog, state: prompt, ...sel, threshold });
  } else if (mode === "llm") {
    jev = await callLlmSelector({ catalog, state: prompt, env: process.env });
  } else {
    throw new Error(`unknown mode ${mode}`);
  }
  const cc = jev.cross_check;
  const decided = holdUnconfirmed(decideBroker({ catalog, jev }), catalog, cc);
  const turn = classifyTurnEnvelope(decided);
  const scores =
    Object.entries(jev.questions)
      .map(([k, v]) => `${k}=${v.noul.toFixed(2)}`)
      .join(" ") +
    (cc
      ? ` | llm=${cc.label} laya_top=${cc.laya_top ?? "∅"}${cc.agreed ? "" : ` granted=${cc.granted ?? "∅"}`}${cc.error ? ` laya_error=${cc.error}` : ""}`
      : "");
  return {
    decisions: decided.decisions,
    category: turn.category,
    approval: turn.approval,
    scores,
    held: Boolean(cc && !cc.granted),
  };
}

const rows = catalogByLabel(catalog);
const rankOf = (label) => ENVELOPE_RANK[rows.get(label)?.envelope] ?? 0;

function tally() {
  return { n: 0, exact: 0, turn: 0, wider: 0, auto: 0, held: 0, errors: 0 };
}

function line(t) {
  const extra = `${t.held ? ` held ${t.held}` : ""}${t.errors ? ` errors ${t.errors}` : ""}`;
  return `exact ${t.exact}/${t.n} turn ${t.turn}/${t.n} wider ${t.wider} auto ${t.auto}${extra}`;
}

const total = tally();
const byKind = new Map();
const misses = [];
for (const c of fixture.cases) {
  const expect = [...(c.expect || [])].sort();
  const counts = [total];
  if (c.kind) {
    if (!byKind.has(c.kind)) byKind.set(c.kind, tally());
    counts.push(byKind.get(c.kind));
  }
  const bump = (key) => counts.forEach((t) => (t[key] += 1));
  bump("n");
  let got;
  try {
    got = await decide(c.prompt);
  } catch (e) {
    bump("errors");
    misses.push({ id: c.id, expect, got: [], scores: `error: ${e.message}` });
    continue;
  }
  const labels = selected(got.decisions);
  const turnHit = got.category ? expect.includes(got.category) : expect.length === 0;
  const wider = Boolean(got.category) && rankOf(got.category) > Math.max(0, ...expect.map(rankOf));
  if (got.held) bump("held");
  if (turnHit) bump("turn");
  if (wider) bump("wider");
  if (wider && got.approval === "allow") bump("auto");
  if (same(labels, expect)) bump("exact");
  else misses.push({ id: c.id, expect, got: labels, scores: got.scores, turnHit, wider });
}

console.log(`selector=${mode} ${line(total)}`);
for (const [kind, t] of byKind) console.log(`  ${kind}: ${line(t)}`);
for (const m of misses) {
  const tag = `${m.turnHit ? " (turn ok)" : ""}${m.wider ? " (WIDER)" : ""}`;
  console.log(`  miss ${m.id} expect=${m.expect.join(",") || "∅"} got=${m.got.join(",") || "∅"}${tag}`);
  if (m.scores) console.log(`       ${m.scores}`);
}
process.exit(misses.length ? 1 : 0);
