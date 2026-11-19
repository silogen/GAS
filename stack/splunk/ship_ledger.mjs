#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ships the SQLite ledger's committed events to Splunk's main index
// (shared/ledger_shipper.js). Run it after a session, or on a timer; it
// resumes after the last row Splunk accepted, so it is safe to re-run.
//
//   AUDIT_DB=... SPLUNK_HEC_URL=... SPLUNK_HEC_TOKEN_FILE=... \
//   [SPLUNK_INDEX=axis] [SPLUNK_HEC_ACK=1] [SPLUNK_SHIP_LAYERS=all] node ship_ledger.mjs
//
// SPLUNK_SHIP_LAYERS: the layers of the record to ship (shared/trace_layers.js),
// comma-separated from work, authority, ledger; all by default.
//
// Exits 0 when everything committed so far is in Splunk, 1 when rows are still
// waiting, 2 on a setting that cannot be used.

import { shipLedger } from "../shared/ledger_shipper.js";
import { readTokenFile } from "../shared/secret_file.js";
import { parseLayers } from "../shared/trace_layers.js";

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
let layers = null;
try {
  layers = parseLayers(env.SPLUNK_SHIP_LAYERS);
} catch (e) {
  problems.push(`SPLUNK_SHIP_LAYERS: ${e.message}`);
}
if (problems.length) {
  say(problems.join("; "));
  process.exit(2);
}

try {
  const splunk = { url, token, index: env.SPLUNK_INDEX || "axis", ack: env.SPLUNK_HEC_ACK === "1" };
  const { shipped, withheld, watermark, error } = await shipLedger({ dbPath, splunk, layers });
  const left = withheld === undefined ? "" : ` (${withheld} of other layers left out)`;
  say(`shipped ${shipped} event(s)${left} from ${dbPath} to ${splunk.index}; last row ${watermark}${error ? `; ${error}` : ""}`);
  process.exit(error ? 1 : 0);
} catch (e) {
  say(e.message || String(e));
  process.exit(2);
}
