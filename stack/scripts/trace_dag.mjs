#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// An agent's whole trace from a ledger, as a DAG (shared/trace_dag.js): its
// sessions, turns, model requests, tool calls and results, and the subagents
// it delegated to, joined by key, with the session's end and resumes, the
// effects that landed, the authority layer around them, every lease (from the
// authority log) and the policy probes as trees of their own. Prints a tree by
// default; --format mermaid, dot or json for a picture or another tool;
// --layers work leaves the authority out. Exits non-zero when the ledger
// cannot be read or the graph is not acyclic.
//
//   node scripts/trace_dag.mjs [--format text|mermaid|dot|json] [--session S | --trace T]
//     [--layers work,authority] [--out FILE] audit.db
//   AUDIT_DB=./audit.db node scripts/trace_dag.mjs

import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { formatDagDot, formatDagMermaid, formatDagText, selectDag, selectLayers, traceDag } from "../shared/trace_dag.js";
import { parseLayers } from "../shared/trace_layers.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const FORMATS = {
  text: formatDagText,
  mermaid: formatDagMermaid,
  dot: formatDagDot,
  json: (dag) => [JSON.stringify(dag, null, 2)],
};

const argv = process.argv.slice(2);
const opts = { format: "text", session: null, trace: null, layers: null, out: null };
let path = null;
for (let i = 0; i < argv.length; i += 1) {
  const flag = argv[i].replace(/^--/, "");
  if (argv[i].startsWith("--") && flag in opts) opts[flag] = argv[++i];
  else path = argv[i];
}
path ??= process.env.AUDIT_DB || "./audit.db";
if (!FORMATS[opts.format]) {
  console.error(`--format is one of ${Object.keys(FORMATS).join(", ")}`);
  process.exit(2);
}
let layers;
try {
  layers = parseLayers(opts.layers);
} catch (e) {
  console.error(`--layers: ${e.message}`);
  process.exit(2);
}

let db = null;
let code = 1;
try {
  db = new Database(path, { readonly: true, fileMustExist: true });
  const dag = selectLayers(selectDag(traceDag(db), opts), layers);
  const text = FORMATS[opts.format](dag).join("\n") + "\n";
  if (opts.out) writeFileSync(opts.out, text);
  else process.stdout.write(text);
  code = dag.acyclic ? 0 : 1;
} catch (e) {
  console.error(`ledger ${path}: cannot read it (${e.message || e})`);
} finally {
  db?.close();
}
process.exit(code);
