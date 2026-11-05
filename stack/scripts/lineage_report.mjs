#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What each ledger can link today, from a prompt to the next call
// (shared/lineage_report.js), with the scripted API's request log when the run
// had one (fake_anthropic.js --log-shape). A report, not a check: it exits
// non-zero only when a ledger cannot be read.
//
//   node scripts/lineage_report.mjs [--requests requests.jsonl] audit.db [audit.db ...]
//   AUDIT_DB=./audit.db node scripts/lineage_report.mjs

import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { formatLineageReport, lineageReport, parseRequestsLog } from "../shared/lineage_report.js";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const argv = process.argv.slice(2);
let requests = null;
const ledgers = [];
for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === "--requests") requests = parseRequestsLog(readFileSync(argv[++i], "utf8"));
  else ledgers.push(argv[i]);
}
if (!ledgers.length) ledgers.push(process.env.AUDIT_DB || "./audit.db");

let unreadable = 0;
for (const path of ledgers) {
  let db = null;
  try {
    db = new Database(path, { readonly: true, fileMustExist: true });
    console.log(formatLineageReport(path, lineageReport(db, { requests })).join("\n"));
  } catch (e) {
    console.log(`ledger ${path}: cannot read it (${e.message || e})`);
    unreadable += 1;
  } finally {
    db?.close();
  }
}
process.exit(unreadable ? 1 : 0);
