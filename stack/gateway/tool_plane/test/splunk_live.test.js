// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The Splunk sink, the ledger shipper, the reader and the hook stream against
// a real Splunk, set up with the settings in SETUP.md. Skipped unless
// SPLUNK_LIVE=1:
//
//   SPLUNK_LIVE=1
//   SPLUNK_HEC_URL=http://127.0.0.1:8088          SPLUNK_HEC_TOKEN_FILE=.../hec_canonical.token
//   CLAUDE_HOOK_SPLUNK_TOKEN_FILE=.../hec_cc_hook.token
//   SPLUNK_INDEX=axis  CLAUDE_HOOK_SPLUNK_INDEX=axis_cc_hook   (the defaults)
//   SPLUNK_SEARCH_URL=https://127.0.0.1:8089
//   SPLUNK_SEARCH_USER=admin  SPLUNK_SEARCH_PASSWORD_FILE=.../admin.pass
//   NODE_EXTRA_CA_CERTS=<CA of the management port's certificate>
//
// The main index's token must have indexer acknowledgement on. Splunk keeps
// its indexes between runs, so every test scopes what it reads to what it
// wrote: a session id of its own, or, for the shared conformance suite's fixed
// sample events, Splunk's event addresses.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SplunkHecSink } from "../../../shared/splunk_hec_sink.js";
import { SqliteSink } from "../../../shared/sqlite_sink.js";
import { shipLedger } from "../../../shared/ledger_shipper.js";
import { SqliteAuditReader, SplunkAuditReader } from "../../../shared/audit_reader.js";
import { describeSinkContract, sampleEvent } from "../../../shared/sink_conformance.js";
import { readTokenFile } from "../../../shared/secret_file.js";
import { buildHookEvent, hookIdentity } from "../../../claude_code_hook/hook_event.js";
import { shipToHookIndex } from "../../../claude_code_hook/hook_sink.js";

const env = process.env;
const LIVE = env.SPLUNK_LIVE === "1";
const NEEDED = [
  "SPLUNK_HEC_URL",
  "SPLUNK_HEC_TOKEN_FILE",
  "CLAUDE_HOOK_SPLUNK_TOKEN_FILE",
  "SPLUNK_SEARCH_URL",
  "SPLUNK_SEARCH_USER",
  "SPLUNK_SEARCH_PASSWORD_FILE",
];
if (LIVE) {
  const missing = NEEDED.filter((k) => !env[k]);
  if (missing.length) throw new Error(`SPLUNK_LIVE=1 also needs ${missing.join(", ")}`);
}

const HEC_URL = env.SPLUNK_HEC_URL;
const INDEX = env.SPLUNK_INDEX || "axis";
const HOOK_INDEX = env.CLAUDE_HOOK_SPLUNK_INDEX || "axis_cc_hook";
const SEARCH_URL = (env.SPLUNK_SEARCH_URL ?? "").replace(/\/+$/, "");
const canonicalToken = () => readTokenFile(env.SPLUNK_HEC_TOKEN_FILE);
const hookToken = () => readTokenFile(env.CLAUDE_HOOK_SPLUNK_TOKEN_FILE);
const password = () => readTokenFile(env.SPLUNK_SEARCH_PASSWORD_FILE);
const quiet = () => {};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const reader = (index) =>
  new SplunkAuditReader({ url: SEARCH_URL, index, username: env.SPLUNK_SEARCH_USER, password: password() });

/** Raw SPL through the export endpoint: the rows, with Splunk's own fields. */
async function spl(search) {
  const res = await fetch(`${SEARCH_URL}/services/search/v2/jobs/export`, {
    method: "POST",
    headers: {
      authorization: `Basic ${Buffer.from(`${env.SPLUNK_SEARCH_USER}:${password()}`).toString("base64")}`,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ search: `search ${search}`, output_mode: "json" }),
  });
  assert.equal(res.status, 200, `search failed: ${await res.clone().text()}`);
  return (await res.text())
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l))
    .filter((r) => r.result && !r.preview)
    .map((r) => r.result);
}

/** Poll until `get` returns at least `want` rows; with `settle`, also until two
 *  polls in a row agree, for callers that do not know how many to expect. */
async function eventually(get, { want = 1, settle = false, timeoutMs = 30_000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  let rows = [];
  let last = -1;
  while (Date.now() < deadline) {
    rows = await get();
    if (rows.length >= want && (!settle || rows.length === last)) return rows;
    last = rows.length;
    await sleep(750);
  }
  return rows;
}

function scoped(i, { run, event = "axis.toolcall", session = "s1", trace = "t1", t0 }) {
  const e = sampleEvent({
    event,
    time: t0 + i,
    event_id: randomUUID(),
    ingest_source: event.startsWith("llm.") ? "lemonade-proxy" : "axis-mcp",
    trace_id: trace === null ? null : `${run}-${trace}`,
  });
  e.identity = { ...e.identity, session: `live-${run}-${session}` };
  return e;
}

if (!LIVE) {
  test("live Splunk suite (set SPLUNK_LIVE=1 and the Splunk variables to run it)", { skip: true }, () => {});
} else {
  // The shared interface, against real HEC with indexer acknowledgement on.
  describeSinkContract("SplunkHecSink (live Splunk, ack)", async () => {
    const sampleFilter = `index=${INDEX} source="axis-mcp" host="test-device" event_id="${sampleEvent().event_id}"`;
    const before = new Set((await spl(`${sampleFilter} | fields _cd`)).map((r) => r._cd));
    let broken = false;
    const fetchImpl = (url, init) =>
      broken ? fetch(url, { ...init, headers: { ...init.headers, authorization: "Splunk not-a-real-token" } }) : fetch(url, init);
    return {
      sink: new SplunkHecSink({ url: HEC_URL, token: canonicalToken(), index: INDEX, ack: true, log: quiet, fetchImpl }),
      readBack: async () => {
        const fresh = async () =>
          (await spl(`${sampleFilter} | sort 0 _time | fields _cd _raw _time`)).filter((r) => !before.has(r._cd));
        return (await eventually(fresh, { settle: true })).map((r) => JSON.parse(r._raw));
      },
      breakIt: () => {
        broken = true;
      },
    };
  });

  test("live: events written through both sinks come back alike from SQLite and Splunk", async () => {
    const run = randomUUID().slice(0, 8);
    const t0 = Math.floor(Date.now() / 1000) - 60;
    const o = { run, t0 };
    const events = [
      scoped(0, { ...o, event: "axis.session_start", trace: null }),
      scoped(1, { ...o, event: "llm.request" }),
      scoped(2, o),
      scoped(3, { ...o, trace: "t2" }),
      scoped(4, { ...o, event: "llm.request", trace: "t2" }),
      scoped(5, { ...o, session: "s2", trace: "t9" }),
      scoped(6, { ...o, event: "axis.session_end", trace: null }),
    ];
    const dir = await mkdtemp(join(tmpdir(), "splunk-live-"));
    try {
      const dbPath = join(dir, "audit.db");
      const ledger = new SqliteSink({ dbPath });
      const splunkSink = new SplunkHecSink({ url: HEC_URL, token: canonicalToken(), index: INDEX, ack: true, log: quiet });
      for (const e of events) {
        ledger.emit(e);
        splunkSink.emit(e);
      }
      await Promise.all([ledger.close(), splunkSink.close()]);
      assert.equal(splunkSink.ok(), true, JSON.stringify(splunkSink.health()));

      const sqlite = new SqliteAuditReader({ dbPath });
      const splunk = reader(INDEX);
      const s1 = `live-${run}-s1`;
      await eventually(() => splunk.query({ session: s1 }), { want: 6 });
      const queries = [
        { session: s1 },
        { session: `live-${run}-s2` },
        { session: s1, event: "axis.toolcall" },
        { session: s1, event: "llm.request" },
        { traceId: `${run}-t2` },
        { session: s1, since: t0 + 3 },
        { session: s1, limit: 2 },
        { session: `live-${run}-nobody` },
      ];
      for (const q of queries) {
        assert.deepEqual(await splunk.query(q), await sqlite.query(q), `divergence for ${JSON.stringify(q)}`);
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  const commit = (dbPath, events) => {
    const ledger = new SqliteSink({ dbPath });
    for (const e of events) ledger.emit(e);
    ledger.close();
  };
  const hec = () => ({ url: HEC_URL, token: canonicalToken(), index: INDEX, ack: true });

  test("live: after Splunk was unreachable the shipper catches up, and every event is there once", async () => {
    const run = randomUUID().slice(0, 8);
    const t0 = Math.floor(Date.now() / 1000) - 60;
    const events = Array.from({ length: 8 }, (_, i) => scoped(i, { run, t0, session: "outage" }));
    const dir = await mkdtemp(join(tmpdir(), "splunk-live-"));
    try {
      const dbPath = join(dir, "audit.db");
      commit(dbPath, events.slice(0, 3));
      assert.deepEqual(await shipLedger({ dbPath, splunk: hec() }), { shipped: 3, watermark: 3, error: null });
      commit(dbPath, events.slice(3));
      const down = await shipLedger({
        dbPath,
        splunk: { ...hec(), url: "http://127.0.0.1:9" },
        sinkOptions: { maxRetries: 0 },
      });
      assert.equal(down.shipped, 0);
      assert.equal(down.watermark, 3);
      assert.ok(down.error, "an unreachable Splunk was not reported");
      assert.deepEqual(await shipLedger({ dbPath, splunk: hec() }), { shipped: 5, watermark: 8, error: null });

      const session = `live-${run}-outage`;
      const inSplunk = await eventually(() => reader(INDEX).query({ session }), { want: 8, settle: true });
      assert.deepEqual(inSplunk, await new SqliteAuditReader({ dbPath }).query({ session }));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("live: an acknowledged event is searchable, and a 60 KB one arrives whole", async () => {
    const run = randomUUID().slice(0, 8);
    const t0 = Math.floor(Date.now() / 1000);
    const small = scoped(0, { run, t0, session: "ack" });
    const big = scoped(1, { run, t0, session: "ack" });
    big.command = { seq: 1, argv_redacted: ["bash", "-c", `printf '%s' ${"x".repeat(60_000)}`] };
    const sink = new SplunkHecSink({ url: HEC_URL, token: canonicalToken(), index: INDEX, ack: true, log: quiet });
    sink.emit(small);
    sink.emit(big);
    await sink.flush();
    assert.equal(sink.ok(), true, JSON.stringify(sink.health()));
    assert.equal(sink.health().pending ?? 0, 0);
    await sink.close();
    const rows = await eventually(() => reader(INDEX).query({ session: `live-${run}-ack` }), { want: 2 });
    assert.deepEqual(rows, [small, big], "the record read back is not the record written");
  });

  test("live: each HEC token is refused by the other stream's index", async () => {
    const run = randomUUID().slice(0, 8);
    const t0 = Math.floor(Date.now() / 1000);
    const attempts = [
      { what: "the hook token writing the canonical index", token: hookToken(), index: INDEX },
      { what: "the canonical token writing the hook index", token: canonicalToken(), index: HOOK_INDEX },
    ];
    for (const [i, a] of attempts.entries()) {
      const e = scoped(i, { run, t0, session: `x${i}` });
      const sink = new SplunkHecSink({ url: HEC_URL, token: a.token, index: a.index, log: quiet });
      sink.emit(e);
      await sink.close();
      assert.equal(sink.ok(), false, `${a.what} was accepted`);
      assert.match(sink.health().lastError, /incorrect index|code 7/i, a.what);
    }
    await sleep(3000);
    for (const idx of [INDEX, HOOK_INDEX]) {
      const rows = await spl(`index=${idx} identity.session="live-${run}-*"`);
      assert.equal(rows.length, 0, `a refused event reached ${idx}`);
    }
  });

  test("live: a hook event lands in the hook index, typed and searchable by its join key", async () => {
    const run = randomUUID().slice(0, 8);
    const toolUseId = `toolu_live${run}`;
    const e = buildHookEvent({
      payload: { session_id: "cc-live", hook_event_name: "PreToolUse", tool_name: "mcp__axis__run", tool_input: { command: "ls" }, tool_use_id: toolUseId },
      identity: hookIdentity({ AXIS_SESSION: `live-${run}-hook`, AXIS_USER: "tester" }),
      trace: null,
    });
    const { sent, error } = await shipToHookIndex([e], {
      hecUrl: HEC_URL,
      hecTokenFile: env.CLAUDE_HOOK_SPLUNK_TOKEN_FILE,
      index: HOOK_INDEX,
      ack: false,
    });
    assert.equal(error, null);
    assert.deepEqual(sent, [e.event_id]);
    const rows = await eventually(() => reader(HOOK_INDEX).query({ session: `live-${run}-hook` }));
    assert.deepEqual(rows, [e]);
    const typed = await spl(`index=${HOOK_INDEX} sourcetype="axis:cc_hook" harness.tool_use_id="${toolUseId}"`);
    assert.equal(typed.length, 1, "the hook event is not searchable by harness.tool_use_id");
    assert.equal((await spl(`index=${INDEX} harness.tool_use_id="${toolUseId}"`)).length, 0);
  });
}
