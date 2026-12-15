// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The read side of the audit store. The main property: events written through
// both implementations of the sink interface come back alike, since one query
// answered by SQLite and by Splunk returns the same events. Evidence checks
// then do not depend on which store they read.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteSink } from "../../../shared/sqlite_sink.js";
import { AUTHORITY_LOG_SOURCETYPE, SplunkHecSink } from "../../../shared/splunk_hec_sink.js";
import {
  SqliteAuditReader,
  SplunkAuditReader,
  splunkSearchFor,
  splunkQuote,
} from "../../../shared/audit_reader.js";
import { startFakeHec } from "../../../shared/testing/fake_hec.js";
import { sampleEvent } from "../../../shared/sink_conformance.js";
import { parseSince } from "../../../scripts/audit_read.mjs";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const AUDIT_READ = join(HERE, "..", "..", "..", "scripts", "audit_read.mjs");

function ev(i, { event = "axis.toolcall", session = "s1", trace = "t1" } = {}) {
  const e = sampleEvent({
    event,
    time: 1_700_000_000 + i,
    event_id: `00000000-0000-0000-0000-${String(i).padStart(12, "0")}`,
    ingest_source: event.startsWith("llm.") ? "lemonade-proxy" : "axis-mcp",
    trace_id: trace,
  });
  e.identity = { ...e.identity, session };
  return e;
}

const EVENTS = [
  ev(0, { event: "axis.session_start", trace: null }),
  ev(1, { event: "llm.request" }),
  ev(2),
  ev(3, { trace: "t2" }),
  ev(4, { event: "llm.request", trace: "t2" }),
  ev(5, { session: "s2", trace: "t9" }),
  ev(6, { event: "axis.session_end", trace: null }),
];

// Authority log records as ship_ledger.mjs sends them to the same index,
// timed between the events, so a search that counted them would differ.
const AUTHORITY = [0, 2, 3, 5].map((i) => ({
  stream: "authority_log", seq: i + 1, time: 1_700_000_000 + i + 0.5, lease_id: `L${i}`, state: "ACTIVE",
}));

async function bothStores({ authority = false } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "audit-reader-"));
  const dbPath = join(dir, "audit.db");
  const hec = await startFakeHec({ tokens: { tok: { indexes: ["axis"] } }, searchToken: "read-tok" });
  const cleanup = async () => {
    await hec.close();
    await rm(dir, { recursive: true, force: true });
  };
  try {
    const ledger = new SqliteSink({ dbPath });
    const splunk = new SplunkHecSink({ url: hec.url, token: "tok", index: "axis", log: () => {} });
    // The ledger first: it stamps prev_hash on the event, and Splunk's copy
    // carries it as recorded.
    for (const e of EVENTS) {
      ledger.emit(e);
      splunk.emit(e);
    }
    await Promise.all([ledger.close(), splunk.close()]);
    assert.equal(ledger.ok(), true);
    assert.equal(splunk.ok(), true, JSON.stringify(splunk.health()));
    if (authority) {
      const log = new SplunkHecSink({
        url: hec.url, token: "tok", index: "axis", log: () => {}, sourcetype: AUTHORITY_LOG_SOURCETYPE, source: "authority_log",
      });
      for (const r of AUTHORITY) log.emit(r);
      await log.close();
      assert.equal(log.ok(), true, JSON.stringify(log.health()));
      assert.equal(hec.events("axis").length, EVENTS.length + AUTHORITY.length);
    }
  } catch (e) {
    await cleanup();
    throw e;
  }
  return {
    sqlite: new SqliteAuditReader({ dbPath }),
    splunk: new SplunkAuditReader({ url: hec.url, index: "axis", token: "read-tok" }),
    dbPath,
    cleanup,
  };
}

test("SQLite and Splunk answer every query with the same events, in the same order", async () => {
  const { sqlite, splunk, cleanup } = await bothStores();
  try {
    const queries = [
      {},
      { session: "s1" },
      { session: "s2" },
      { event: "axis.toolcall" },
      { event: "llm.request", session: "s1" },
      { traceId: "t2" },
      { since: 1_700_000_003 },
      { since: 1_700_000_003, event: "axis.toolcall" },
      { limit: 2 },
      { session: "nobody" },
    ];
    for (const q of queries) {
      const a = await sqlite.query(q);
      const b = await splunk.query(q);
      assert.deepEqual(b, a, `divergence for ${JSON.stringify(q)}`);
    }
  } finally {
    await cleanup();
  }
});

test("the authority log in the same index is not read as events: a broad, time-only or limited search answers as SQLite does", async () => {
  const { sqlite, splunk, cleanup } = await bothStores({ authority: true });
  try {
    for (const q of [{}, { limit: 2 }, { limit: 4 }, { since: 1_700_000_002 }, { since: 1_700_000_002, limit: 2 }]) {
      assert.deepEqual(await splunk.query(q), await sqlite.query(q), `divergence for ${JSON.stringify(q)}`);
    }
  } finally {
    await cleanup();
  }
});

test("SqliteAuditReader filters, orders and limits", async () => {
  const { sqlite, cleanup } = await bothStores();
  try {
    assert.deepEqual(
      (await sqlite.query({})).map((e) => e.time - 1_700_000_000),
      [0, 1, 2, 3, 4, 5, 6],
    );
    assert.equal((await sqlite.query({ session: "s1" })).length, 6);
    assert.deepEqual(
      (await sqlite.query({ traceId: "t2" })).map((e) => e.event),
      ["axis.toolcall", "llm.request"],
    );
    assert.equal((await sqlite.query({ limit: 3 })).length, 3);
    assert.deepEqual(await sqlite.query({ event: "axis.toolcall", session: "s2" }), [EVENTS[5]]);
  } finally {
    await cleanup();
  }
});

test("SqliteAuditReader refuses a database that does not exist rather than creating one", async () => {
  const reader = new SqliteAuditReader({ dbPath: join(tmpdir(), "no-such-audit-dir", "audit.db") });
  await assert.rejects(() => reader.query({}));
});

test("the SPL puts filters in the base search and quotes every value", () => {
  assert.equal(
    splunkSearchFor("axis", { session: 's"1', event: "axis.toolcall", limit: 5 }),
    'search index="axis" sourcetype!="axis:authority_log" identity.session="s\\"1" event="axis.toolcall" | sort 0 _time | head 5',
  );
  assert.equal(splunkQuote("a\\b"), '"a\\\\b"');
  assert.equal(splunkSearchFor("axis_cc_hook"), 'search index="axis_cc_hook" sourcetype!="axis:authority_log" | sort 0 _time');
});

test("SplunkAuditReader authenticates with a token or a username and password", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push(init.headers.authorization);
    return new Response("", { status: 200 });
  };
  await new SplunkAuditReader({ url: "https://s:8089", index: "axis", token: "abc", fetchImpl }).query();
  await new SplunkAuditReader({
    url: "https://s:8089",
    index: "axis",
    username: "reader",
    password: "pw",
    fetchImpl,
  }).query();
  assert.equal(seen[0], "Bearer abc");
  assert.equal(seen[1], `Basic ${Buffer.from("reader:pw").toString("base64")}`);
  assert.throws(() => new SplunkAuditReader({ url: "https://s:8089", index: "axis" }));
});

test("SplunkAuditReader skips preview rows and surfaces search errors", async () => {
  const final = { preview: false, result: { _raw: JSON.stringify({ event: "x", time: 1 }) } };
  const preview = { preview: true, result: { _raw: JSON.stringify({ event: "partial" }) } };
  const ok = new SplunkAuditReader({
    url: "https://s:8089",
    index: "axis",
    token: "t",
    fetchImpl: async () =>
      new Response(`${JSON.stringify(preview)}\n${JSON.stringify(final)}\n`, { status: 200 }),
  });
  assert.deepEqual(await ok.query(), [{ event: "x", time: 1 }]);

  const denied = new SplunkAuditReader({
    url: "https://s:8089",
    index: "axis",
    token: "t",
    fetchImpl: async () => new Response("Unauthorized", { status: 401 }),
  });
  await assert.rejects(() => denied.query(), /HTTP 401/);
});

test("audit_read.mjs prints what the reader returns", async () => {
  const { dbPath, cleanup } = await bothStores();
  try {
    const out = execFileSync(
      process.execPath,
      [AUDIT_READ, "--store", "sqlite", "--db", dbPath, "--session", "s2"],
      { encoding: "utf8" },
    );
    const lines = out.trim().split("\n").map((l) => JSON.parse(l));
    assert.deepEqual(lines, [EVENTS[5]]);
  } finally {
    await cleanup();
  }
});

test("--since accepts epoch seconds or a relative offset", () => {
  assert.equal(parseSince("1700000000"), 1_700_000_000);
  assert.equal(parseSince("-15m", 10_000), 10_000 - 900);
  assert.equal(parseSince("-2h", 10_000), 10_000 - 7200);
  assert.throws(() => parseSince("yesterday"));
});
