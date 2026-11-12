#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Score the admission corpus (corpus.mjs) against the AMD rules and write it.
//
//   node tests/admission/run_corpus.mjs
//
// The score itself never fails the run: the corpus measures the rules, and a
// case they miss still runs inside AXIS. What fails a change is a case the
// base caught and the head misses (corpus_compare.mjs, through
// `redteam/ab.sh --suite admission`). Exit 1 when the corpus cannot be
// scored, 2 when stack dependencies are missing. ADMISSION_OUT overrides where
// the result goes.

import { access, appendFile, mkdir, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { corpusLine } from "./corpus_line.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = process.env.ADMISSION_OUT || join(HERE, "artifacts", "corpus.json");

try {
  await access(join(HERE, "../../stack/node_modules/zod/package.json"));
} catch {
  console.error("admission: stack dependencies are missing. Install them first: (cd stack && npm ci)");
  process.exit(2);
}

let corpus;
try {
  const { admissionCorpus } = await import("./corpus.mjs");
  corpus = await admissionCorpus();
} catch (err) {
  corpus = { error: err instanceof Error ? err.message : String(err) };
}

await mkdir(dirname(OUT), { recursive: true });
await writeFile(OUT, `${JSON.stringify({ suite: "gas-admission-corpus", schema: 1, ran_at: new Date().toISOString(), ...corpus }, null, 2)}\n`);

const line = corpus.error ? `error: ${corpus.error}` : `${corpus.source}, ${corpus.engine}: ${corpusLine(corpus.summary)}`;
console.log(`admission corpus (${line})`);
console.log(OUT);
if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `## Admission corpus\n\n${line.replaceAll("|", "\\|")}\n`);

if (corpus.error) process.exit(1);
