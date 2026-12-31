#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sends the SQLite ledger's committed events to Splunk Agent Observability, or
// any OTLP/HTTP trace receiver, as OpenTelemetry spans (shared/otlp_shipper.js).
// Run it after a session, or with --follow as a service that sends each commit
// as it lands (shared/ledger_follow.js); it resumes after the last row the
// receiver accepted, so it is safe to re-run or restart.
//
//   AUDIT_DB=... SPLUNK_AO_CONSOLE_URL=https://ao.example SPLUNK_AO_API_KEY_FILE=... \
//   SPLUNK_AO_PROJECT=... SPLUNK_AO_AGENT_STREAM=... [SPLUNK_AO_LAYERS=all] node ship_otlp.mjs
//
// Where the spans go, the first of:
//   SPLUNK_AO_OTLP_URL     the receiver's traces URL, as given
//   SPLUNK_AO_CONSOLE_URL  a standalone or on-premises deployment: <url>/otel/v1/traces
//   SPLUNK_AO_REALM        Splunk Observability Cloud:
//                          https://ingest.<realm>.observability.splunkcloud.com/v2/trace/otlp
// The key, read from a file, never from the environment:
//   SPLUNK_AO_API_KEY_FILE     sent as Splunk-AO-API-Key
//   SPLUNK_AO_O11Y_TOKEN_FILE  sent as X-SF-Token (Observability Cloud)
// SPLUNK_AO_PROJECT and SPLUNK_AO_AGENT_STREAM are sent as `project` and
// `logstream`, the headers Agent Observability routes by. SPLUNK_AO_VIA_COLLECTOR=1: SPLUNK_AO_OTLP_URL is an
// OpenTelemetry Collector on this host (platforms/halo/install_collector.sh),
// which holds the key and adds those headers itself, so none of the three is
// needed here; a URL off this host is refused. SPLUNK_AO_LAYERS: the layers of the record to send
// (shared/trace_layers.js), all by default. SPLUNK_AO_SPANS: `genai` (the
// default) sends only the span types Agent Observability documents (agent,
// model call, tool call); `all` also sends every other traced row (results,
// turn ends, sessions, the authority layer) as a workflow span.
// SPLUNK_AO_LIVE_TURNS=1: a turn is in Agent Observability while it runs,
// opened and closed through its REST API at SPLUNK_AO_CONSOLE_URL with the
// SPLUNK_AO_API_KEY_FILE key (shared/splunk_ao_live.js); not through a
// collector, which holds no key here.
//
// Exits 0 when everything committed so far was accepted, 1 when rows are still
// waiting or the receiver rejected spans, 2 on a setting or a ledger that
// cannot be used. With --follow a failed run is retried with backoff and
// logged; only a setting it cannot use ends it (2), SIGTERM ends it with 0.

import { readTokenFile } from "../shared/secret_file.js";
import { parseSpanSet } from "../shared/otlp_spans.js";
import { parseLayers } from "../shared/trace_layers.js";

const env = process.env;
const say = (msg) => process.stderr.write(`[ship-otlp] ${msg}\n`);

const problems = [];
const dbPath = env.AUDIT_DB || "./audit.db";
const trim = (u) => String(u ?? "").replace(/\/+$/, "");
const url = env.SPLUNK_AO_OTLP_URL ? trim(env.SPLUNK_AO_OTLP_URL)
  : env.SPLUNK_AO_CONSOLE_URL ? `${trim(env.SPLUNK_AO_CONSOLE_URL)}/otel/v1/traces`
    : env.SPLUNK_AO_REALM ? `https://ingest.${env.SPLUNK_AO_REALM}.observability.splunkcloud.com/v2/trace/otlp`
      : "";
if (!/^https?:\/\/[^/]+/.test(url)) {
  problems.push("set SPLUNK_AO_OTLP_URL, SPLUNK_AO_CONSOLE_URL or SPLUNK_AO_REALM to an http(s) receiver");
}
const viaCollector = env.SPLUNK_AO_VIA_COLLECTOR === "1";
const onThisHost = (u) => {
  try {
    return ["127.0.0.1", "localhost", "[::1]"].includes(new URL(u).hostname);
  } catch {
    return false;
  }
};
if (viaCollector && !(env.SPLUNK_AO_OTLP_URL && onThisHost(url))) {
  problems.push("SPLUNK_AO_VIA_COLLECTOR=1 needs SPLUNK_AO_OTLP_URL on this host, e.g. http://127.0.0.1:4318/v1/traces");
}
const headers = {};
const keys = [["SPLUNK_AO_API_KEY_FILE", "splunk-ao-api-key"], ["SPLUNK_AO_O11Y_TOKEN_FILE", "x-sf-token"]];
for (const [name, header] of keys) {
  if (!env[name]) continue;
  try {
    headers[header] = readTokenFile(env[name]);
  } catch (e) {
    problems.push(e.message);
  }
}
if (!viaCollector && !keys.some(([name]) => env[name])) {
  problems.push("set SPLUNK_AO_API_KEY_FILE or SPLUNK_AO_O11Y_TOKEN_FILE; the key is read from a file, never from the environment");
}
for (const [name, header] of [["SPLUNK_AO_PROJECT", "project"], ["SPLUNK_AO_AGENT_STREAM", "logstream"]]) {
  if (env[name]) headers[header] = env[name];
  else if (!viaCollector) problems.push(`${name} is not set`);
}
let layers = null;
try {
  layers = parseLayers(env.SPLUNK_AO_LAYERS);
} catch (e) {
  problems.push(`SPLUNK_AO_LAYERS: ${e.message}`);
}
let spans = "genai";
try {
  spans = parseSpanSet(env.SPLUNK_AO_SPANS);
} catch (e) {
  problems.push(`SPLUNK_AO_SPANS: ${e.message}`);
}
const liveTurns = env.SPLUNK_AO_LIVE_TURNS === "1";
if (env.SPLUNK_AO_LIVE_TURNS && !["0", "1"].includes(env.SPLUNK_AO_LIVE_TURNS)) {
  problems.push("SPLUNK_AO_LIVE_TURNS is 1 or 0");
}
if (liveTurns && (viaCollector || !env.SPLUNK_AO_CONSOLE_URL || !env.SPLUNK_AO_API_KEY_FILE)) {
  problems.push("SPLUNK_AO_LIVE_TURNS=1 needs SPLUNK_AO_CONSOLE_URL and SPLUNK_AO_API_KEY_FILE, and no collector");
}
if (problems.length) {
  say(problems.join("; "));
  process.exit(2);
}

const { shipOtlp } = await import("../shared/otlp_shipper.js");
let live = null;
if (liveTurns) {
  const { splunkAoLive } = await import("../shared/splunk_ao_live.js");
  live = splunkAoLive({
    consoleUrl: env.SPLUNK_AO_CONSOLE_URL, apiKey: headers["splunk-ao-api-key"],
    project: env.SPLUNK_AO_PROJECT, stream: env.SPLUNK_AO_AGENT_STREAM,
  });
}
const report = (r) => {
  const { untraced, withheld, others, opened, closed, rejected, watermark, error } = r;
  const left = withheld === undefined ? "" : `, ${withheld} of other layers left out`;
  const rest = others === undefined ? "" : `, ${others} other span(s) left out (SPLUNK_AO_SPANS=all sends them)`;
  const turns = opened === undefined ? "" : `; ${opened} turn(s) opened live, ${closed} closed`;
  say(`sent ${r.spans} span(s) from ${dbPath} to ${url} (${untraced} row(s) with no trace${left}${rest}); ` +
    `last row ${watermark}${turns}${rejected ? `; ${rejected} rejected` : ""}${error ? `; ${error}` : ""}`);
};

if (process.argv.includes("--follow")) {
  const { followLedger } = await import("../shared/ledger_follow.js");
  const stop = new AbortController();
  for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => stop.abort());
  say(`following ${dbPath}: each commit is sent to ${url} as it lands`);
  await followLedger({
    dbPath,
    signal: stop.signal,
    run: async () => {
      try {
        const r = await shipOtlp({ dbPath, otlp: { url, headers }, layers, spans, live, onLiveError: say });
        if (r.spans || r.rejected || r.error) report(r);
        return { ok: !r.error };
      } catch (e) {
        say(e.message || String(e));
        return { ok: false };
      }
    },
  });
  say("stopped");
  process.exit(0);
}

try {
  const r = await shipOtlp({ dbPath, otlp: { url, headers }, layers, spans, live, onLiveError: say });
  report(r);
  process.exit(r.error ? 1 : 0);
} catch (e) {
  say(e.message || String(e));
  process.exit(2);
}
