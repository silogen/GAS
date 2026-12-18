#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ships the SQLite ledger's committed events to Splunk's main index
// (shared/ledger_shipper.js). Run it after a session, or on a timer; it
// resumes after the last row Splunk accepted, so it is safe to re-run.
//
//   AUDIT_DB=... SPLUNK_HEC_URL=... SPLUNK_HEC_TOKEN_FILE=... \
//   [SPLUNK_INDEX=axis] [SPLUNK_HEC_ACK=1] [SPLUNK_SHIP_LAYERS=all] [SPLUNK_HEC_VIA_COLLECTOR=1] node ship_ledger.mjs
//
// SPLUNK_SHIP_LAYERS: the layers of the record to ship (shared/trace_layers.js),
// comma-separated from work, authority, ledger; all by default. With the
// authority layer, the authority log goes too, as its own stream
// (sourcetype axis:authority_log).
//
// SPLUNK_HEC_VIA_COLLECTOR=1: SPLUNK_HEC_URL is the Splunk OpenTelemetry
// Collector's splunk_hec receiver on this host (platforms/halo/
// install_collector.sh), which holds Splunk's token, so SPLUNK_HEC_TOKEN_FILE
// is optional. Each event goes as a string, which the collector passes on as
// written. Its acknowledgement means Splunk answered 200, not that it indexed:
// the collector's HEC exporter has no indexer acknowledgement.
//
// Exits 0 when everything committed so far is in Splunk, 1 when rows are still
// waiting, 2 on a setting, a ledger or an authority log chain that cannot be
// used.

import { shipAuthorityLog, shipLedger } from "../shared/ledger_shipper.js";
import { readTokenFile } from "../shared/secret_file.js";
import { parseLayers } from "../shared/trace_layers.js";

const env = process.env;
const say = (msg) => process.stderr.write(`[ship-ledger] ${msg}\n`);

const problems = [];
const dbPath = env.AUDIT_DB || "./audit.db";
const url = (env.SPLUNK_HEC_URL || "").replace(/\/+$/, "");
if (!/^https?:\/\/.+/.test(url)) problems.push(`SPLUNK_HEC_URL=${env.SPLUNK_HEC_URL ?? ""} is not an http(s) URL`);
const viaCollector = env.SPLUNK_HEC_VIA_COLLECTOR === "1";
const onThisHost = (u) => {
  try {
    return ["127.0.0.1", "localhost", "[::1]"].includes(new URL(u).hostname);
  } catch {
    return false;
  }
};
if (viaCollector && !onThisHost(url)) {
  problems.push("SPLUNK_HEC_VIA_COLLECTOR=1 needs SPLUNK_HEC_URL on this host, e.g. http://127.0.0.1:8088");
}
// The collector's receiver does not check the token; Splunk's is in the collector's own file.
let token = viaCollector ? "gas-collector" : "";
if (!env.SPLUNK_HEC_TOKEN_FILE) {
  if (!viaCollector) problems.push("SPLUNK_HEC_TOKEN_FILE is not set; the HEC token is read from a file, never from the environment");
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

// Each stream on its own: one that cannot be used does not hold back the other.
const splunk = { url, token, index: env.SPLUNK_INDEX || "axis", ack: env.SPLUNK_HEC_ACK === "1", eventAsString: viaCollector };
let code = 0;
try {
  const { shipped, withheld, watermark, error } = await shipLedger({ dbPath, splunk, layers });
  const left = withheld === undefined ? "" : ` (${withheld} of other layers left out)`;
  say(`shipped ${shipped} event(s)${left} from ${dbPath} to ${splunk.index}; last row ${watermark}${error ? `; ${error}` : ""}`);
  if (error) code = 1;
} catch (e) {
  say(e.message || String(e));
  code = 2;
}
if (layers.has("authority")) {
  try {
    const { shipped, seq, absent, error } = await shipAuthorityLog({ dbPath, splunk });
    say(absent
      ? `${dbPath} has no authority log`
      : `shipped ${shipped} authority log record(s) to ${splunk.index}; last seq ${seq}${error ? `; ${error}` : ""}`);
    if (error && code === 0) code = 1;
  } catch (e) {
    say(e.message || String(e));
    code = 2;
  }
}
process.exit(code);
