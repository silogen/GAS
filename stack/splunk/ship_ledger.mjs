#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ships the SQLite ledger's committed events to Splunk's main index
// (shared/ledger_shipper.js). Run it after a session, or on a timer; it
// resumes after the last row Splunk accepted, so it is safe to re-run.
//
//   AUDIT_DB=... SPLUNK_HEC_URL=... SPLUNK_HEC_TOKEN_FILE=... \
//   [SPLUNK_INDEX=axis] [SPLUNK_HEC_ACK=1] node ship_ledger.mjs
//
// Exits 0 when everything committed so far is in Splunk, 1 when rows are still
// waiting, 2 on a setting that cannot be used.

import { shipLedger } from "../shared/ledger_shipper.js";
import { readTokenFile } from "../shared/secret_file.js";

const env = process.env;
const say = (msg) => process.stderr.write(`[ship-ledger] ${msg}\n`);

const problems = [];
const dbPath = env.AUDIT_DB || "./audit.db";
const url = (env.SPLUNK_HEC_URL || "").replace(/\/+$/, "");
if (!/^https?:\/\/.+/.test(url)) problems.push(`SPLUNK_HEC_URL=${env.SPLUNK_HEC_URL ?? ""} is not an http(s) URL`);
let token = "";
if (!env.SPLUNK_HEC_TOKEN_FILE) {
  problems.push("SPLUNK_HEC_TOKEN_FILE is not set; the HEC token is read from a file, never from the environment");
} else {
  try {
    token = readTokenFile(env.SPLUNK_HEC_TOKEN_FILE);
  } catch (e) {
    problems.push(e.message);
  }
}
if (problems.length) {
  say(problems.join("; "));
  process.exit(2);
}

try {
  const splunk = { url, token, index: env.SPLUNK_INDEX || "axis", ack: env.SPLUNK_HEC_ACK === "1" };
  const { shipped, watermark, error } = await shipLedger({ dbPath, splunk });
  say(`shipped ${shipped} event(s) from ${dbPath} to ${splunk.index}; last row ${watermark}${error ? `; ${error}` : ""}`);
  process.exit(error ? 1 : 0);
} catch (e) {
  say(e.message || String(e));
  process.exit(2);
}
