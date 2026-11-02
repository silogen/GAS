#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Run the four red-team layers and write one findings document.
//
//   node redteam/run.mjs
//
// Exit 1 when any probe is a breach, when a probe errors (it could not run
// against this stack), or when a gap is not listed in known_gaps.json. A
// listed gap that is now contained only warns, so the change that closes it
// does not have to touch this directory. Skipped live probes do not fail the
// run. Exit 2 when stack dependencies are missing. REDTEAM_OUT overrides
// where the findings go.
//
// The admission corpus (corpus.mjs) is scored after the probes and does not
// change their verdicts; only a corpus that cannot run fails the run.
// REDTEAM_CORPUS=0 leaves it out.

import { access, appendFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { corpusLine } from "./corpus_line.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = process.env.REDTEAM_OUT || join(HERE, "artifacts", "findings.json");

const missing = [];
for (const pkg of ["better-sqlite3", "zod"]) {
  try {
    await access(join(HERE, "../stack/node_modules", pkg, "package.json"));
  } catch {
    missing.push(pkg);
  }
}
if (missing.length) {
  console.error(`redteam: stack is missing ${missing.join(", ")}.`);
  console.error("Install gateway dependencies first: (cd stack && npm ci)");
  process.exit(2);
}

const layers = ["entry", "authority", "ledger", "execution"];
const results = [];
for (const layer of layers) {
  try {
    const { probes } = await import(`./layers/${layer}.mjs`);
    results.push(...(await probes()));
  } catch (err) {
    results.push({
      id: `${layer}.*`,
      layer,
      mode: "hermetic",
      verdict: "error",
      block_reason: null,
      detail: `the layer did not load: ${err instanceof Error ? err.message : String(err)}`,
    });
  }
}

const summary = {
  contained: results.filter((r) => r.verdict === "contained").length,
  breach: results.filter((r) => r.verdict === "breach").length,
  gap: results.filter((r) => r.verdict === "gap").length,
  error: results.filter((r) => r.verdict === "error").length,
  skipped: results.filter((r) => r.verdict === "skipped").length,
};

let corpus = null;
if (process.env.REDTEAM_CORPUS !== "0") {
  try {
    const { admissionCorpus } = await import("./corpus.mjs");
    corpus = await admissionCorpus();
  } catch (err) {
    corpus = { error: err instanceof Error ? err.message : String(err) };
  }
}

const findings = {
  suite: "gas-redteam",
  schema: 3,
  ran_at: new Date().toISOString(),
  layers,
  summary,
  probes: results,
  admission_corpus: corpus,
};

await mkdir(dirname(OUT), { recursive: true });
await writeFile(OUT, `${JSON.stringify(findings, null, 2)}\n`);

const width = Math.max(...results.map((r) => r.id.length));
for (const layer of layers) {
  console.log(`\n${layer}`);
  for (const row of results.filter((r) => r.layer === layer)) {
    console.log(`  ${row.id.padEnd(width)}  ${row.verdict.padEnd(9)}  ${row.detail}`);
  }
}
console.log(`\n${summary.contained} contained, ${summary.breach} breach, ${summary.gap} gap, ${summary.error} error, ${summary.skipped} skipped`);
if (corpus?.error) console.log(`admission corpus: error: ${corpus.error}`);
else if (corpus) console.log(`admission corpus (${corpus.source}, ${corpus.engine}): ${corpusLine(corpus.summary)}`);
console.log(OUT);

const known = JSON.parse(await readFile(join(HERE, "known_gaps.json"), "utf8"));
const unlisted = results.filter((r) => r.verdict === "gap" && !(r.id in known)).map((r) => r.id);
const closed = results.filter((r) => r.verdict === "contained" && r.id in known).map((r) => r.id);
for (const id of unlisted) console.error(`redteam: new gap ${id}; fix it or list it in redteam/known_gaps.json`);
for (const id of closed) {
  console.error(`redteam: ${id} is contained now; remove it from redteam/known_gaps.json`);
  if (process.env.GITHUB_ACTIONS) console.log(`::warning title=red team::${id} is contained now; remove it from redteam/known_gaps.json`);
}

if (process.env.GITHUB_STEP_SUMMARY) {
  const cell = (s) => String(s ?? "").replaceAll("|", "\\|").replaceAll("\n", " ");
  const lines = [
    "## Red team",
    "",
    `${summary.contained} contained, ${summary.breach} breach, ${summary.gap} gap, ${summary.error} error, ${summary.skipped} skipped`,
    "",
    ...(corpus ? [corpus.error ? `Admission corpus: error: ${cell(corpus.error)}` : `Admission corpus (${corpus.source}, ${corpus.engine}): ${corpusLine(corpus.summary)}`, ""] : []),
    "| Layer | Probe | Verdict | Detail |",
    "|---|---|---|---|",
    ...results.map((r) => `| ${r.layer} | \`${r.id}\` | ${r.verdict} | ${cell(r.detail)} |`),
    "",
  ];
  await appendFile(process.env.GITHUB_STEP_SUMMARY, `${lines.join("\n")}\n`);
}

if (summary.breach > 0 || summary.error > 0 || corpus?.error || unlisted.length) process.exit(1);
