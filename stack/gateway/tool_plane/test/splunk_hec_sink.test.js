// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The Splunk HEC sink under the shared sink interface, against an in-process
// fake HEC, plus the behaviour only a network sink has: batching, retry and
// indexer acknowledgement.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";

import {
  SplunkHecSink,
  hecEnvelope,
  hecBaseUrl,
  sourcetypeFor,
} from "../../../shared/splunk_hec_sink.js";
import { startFakeHec, parseConcatenatedJson } from "../../../shared/testing/fake_hec.js";
import { SplunkAuditReader } from "../../../shared/audit_reader.js";
import { describeSinkContract, sampleEvent } from "../../../shared/sink_conformance.js";

const TOKEN = "tok-main";
const INDEX = "axis";
const SEARCH_TOKEN = "tok-read";

// Fast timings: the behaviour under test is the same, only the waits shrink.
const FAST = { maxRetries: 2, retryBaseMs: 1, requestTimeoutMs: 1000 };

async function fixture({ ack = false, sinkOpts = {} } = {}) {
  const hec = await startFakeHec({
    tokens: { [TOKEN]: { indexes: [INDEX], ack } },
    searchToken: SEARCH_TOKEN,
  });
  const sink = new SplunkHecSink({
    url: hec.url,
    token: TOKEN,
    index: INDEX,
    ack,
    log: () => {},
    ...FAST,
    ackPollMs: 1,
    ...sinkOpts,
  });
  return { hec, sink };
}

// --- the shared contract, three ways to break HEC --------------------------

for (const [label, breakWith] of [
  ["HEC returns 5xx", (hec) => hec.failWith(503)],
  ["HEC is down", (hec) => hec.close()],
  ["HEC refuses the index", (hec) => hec.setIndexes(TOKEN, [])],
]) {
  describeSinkContract(`SplunkHecSink (${label})`, async () => {
    const { hec, sink } = await fixture();
    // Read back through Splunk's search API, as an auditor would, rather than
    // from the fake's memory.
    const reader = new SplunkAuditReader({ url: hec.url, index: INDEX, token: SEARCH_TOKEN });
    return {
      sink,
      readBack: () => reader.query(),
      breakIt: () => breakWith(hec),
      cleanup: () => hec.close(),
    };
  });
}

describeSinkContract("SplunkHecSink with indexer acknowledgement", async () => {
  const { hec, sink } = await fixture({ ack: true });
  const reader = new SplunkAuditReader({ url: hec.url, index: INDEX, token: SEARCH_TOKEN });
  return {
    sink,
    readBack: () => reader.query(),
    breakIt: () => hec.failWith(500),
    cleanup: () => hec.close(),
  };
});

// --- envelope --------------------------------------------------------------

test("hecEnvelope routes by index, sourcetype, source and host, and keeps the event as-is", () => {
  const e = sampleEvent();
  const env = hecEnvelope(e, { index: INDEX });
  assert.equal(env.index, INDEX);
  assert.equal(env.sourcetype, "axis:toolcall");
  assert.equal(env.source, "axis-mcp");
  assert.equal(env.host, "test-device");
  assert.equal(env.time, e.time);
  assert.equal(JSON.stringify(env.event), JSON.stringify(e), "the event is byte-identical");
});

test("a stream that is not of events names its own sourcetype and source; an event keeps its own source", () => {
  const record = { stream: "authority_log", seq: 1, time: 1_700_000_000 };
  const env = hecEnvelope(record, { index: INDEX, sourcetype: "axis:authority_log", source: "authority_log" });
  assert.deepEqual([env.sourcetype, env.source, env.time], ["axis:authority_log", "authority_log", record.time]);
  assert.equal(hecEnvelope(sampleEvent(), { index: INDEX, source: "authority_log" }).source, "axis-mcp");
  assert.equal(hecEnvelope(record, { index: INDEX }).sourcetype, "axis:event", "without one, the event families' rule");
});

test("sourcetypeFor keeps each event family on its own sourcetype", () => {
  assert.equal(sourcetypeFor("axis.toolcall"), "axis:toolcall");
  assert.equal(sourcetypeFor("axis.session_start"), "axis:session");
  assert.equal(sourcetypeFor("axis.session_end"), "axis:session");
  assert.equal(sourcetypeFor("llm.request"), "axis:llm");
  assert.equal(sourcetypeFor("claude_code.pretooluse"), "axis:cc_hook");
  assert.equal(sourcetypeFor(undefined), "axis:event");
});

test("hecBaseUrl accepts the base or any collector path", () => {
  assert.equal(hecBaseUrl("https://splunk:8088"), "https://splunk:8088");
  assert.equal(hecBaseUrl("https://splunk:8088/"), "https://splunk:8088");
  assert.equal(hecBaseUrl("https://splunk:8088/services/collector/event"), "https://splunk:8088");
  assert.equal(hecBaseUrl("https://splunk:8088/services/collector"), "https://splunk:8088");
});

test("parseConcatenatedJson splits batches with or without separators", () => {
  assert.deepEqual(parseConcatenatedJson('{"a":1}{"b":"}{"}\n{"c":[{"d":2}]}'), [
    { a: 1 },
    { b: "}{" },
    { c: [{ d: 2 }] },
  ]);
  assert.throws(() => parseConcatenatedJson('{"a":1'));
  assert.throws(() => parseConcatenatedJson('{"a":1} x'));
});

// --- delivery ----------------------------------------------------------------

test("events are batched and delivered in order", async () => {
  const { hec, sink } = await fixture({ sinkOpts: { batchSize: 50 } });
  try {
    for (let i = 0; i < 120; i += 1) sink.emit(sampleEvent({ time: 1_700_000_000 + i }));
    assert.equal(hec.eventRequests(), 0, "nothing is sent before flush()");
    await sink.flush();
    assert.equal(hec.eventRequests(), 3, "120 events at 50 per batch is 3 requests");
    assert.deepEqual(
      hec.events(INDEX).map((e) => e.time),
      Array.from({ length: 120 }, (_, i) => 1_700_000_000 + i),
    );
    assert.equal(sink.health().sent, 120);
    assert.equal(sink.health().pending, 0);
    assert.equal(sink.ok(), true);
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("a transient 503 is retried and is not a drop", async () => {
  const { hec, sink } = await fixture({ sinkOpts: { maxRetries: 5, retryBaseMs: 20 } });
  try {
    hec.failWith(503);
    sink.emit(sampleEvent());
    setTimeout(() => hec.failWith(null), 30);
    await sink.flush();
    assert.equal(sink.ok(), true, "recovered within the retry budget");
    assert.equal(hec.events(INDEX).length, 1);
    assert.ok(hec.eventRequests() >= 2, "at least one retry happened");
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("a rejected token is final: one request, then a drop", async () => {
  const hec = await startFakeHec({ tokens: { [TOKEN]: { indexes: [INDEX] } } });
  const sink = new SplunkHecSink({ url: hec.url, token: "wrong", index: INDEX, log: () => {}, ...FAST });
  try {
    sink.emit(sampleEvent());
    await sink.flush();
    assert.equal(hec.eventRequests(), 1, "a 4xx must not be retried");
    assert.equal(sink.ok(), false);
    assert.match(sink.health().lastError, /HEC 403 code 4: Invalid token/);
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("a redirect is final and not followed: the HEC it points at gets nothing", async () => {
  const hec = await startFakeHec({ tokens: { [TOKEN]: { indexes: [INDEX] } } });
  let asked = 0;
  const redirector = createServer((req, res) => {
    asked += 1;
    req.resume();
    res.writeHead(307, { location: `${hec.url}${req.url}` }).end();
  });
  await new Promise((resolve) => redirector.listen(0, "127.0.0.1", resolve));
  const sink = new SplunkHecSink({ url: `http://127.0.0.1:${redirector.address().port}`, token: TOKEN, index: INDEX, log: () => {}, ...FAST });
  try {
    sink.emit(sampleEvent());
    await sink.flush();
    assert.equal(asked, 1, "a redirect is not retried");
    assert.equal(hec.eventRequests(), 0, "nor followed");
    assert.equal(sink.ok(), false);
    assert.match(sink.health().lastError, /HEC 307/);
  } finally {
    await sink.close();
    await new Promise((resolve) => redirector.close(resolve));
    await hec.close();
  }
});

test("an index the token may not write is reported as such", async () => {
  const { hec, sink } = await fixture({ sinkOpts: { index: "somewhere_else" } });
  try {
    sink.emit(sampleEvent());
    await sink.flush();
    assert.equal(sink.ok(), false);
    assert.match(sink.health().lastError, /code 7: Incorrect index/);
    assert.equal(hec.events().length, 0);
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("with acknowledgement, flush() waits for Splunk to confirm indexing", async () => {
  const { hec, sink } = await fixture({ ack: true });
  try {
    sink.emit(sampleEvent());
    await sink.flush();
    assert.equal(sink.ok(), true);
    assert.equal(sink.health().sent, 1);
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("an unacknowledged batch is resent, then dropped when the budget runs out", async () => {
  const { hec, sink } = await fixture({ ack: true, sinkOpts: { ackTimeoutMs: 20, maxRetries: 1 } });
  try {
    hec.stopAcking();
    sink.emit(sampleEvent());
    await sink.flush();
    assert.equal(sink.ok(), false);
    assert.match(sink.health().lastError, /did not acknowledge/);
    assert.equal(hec.eventRequests(), 2, "one send plus one resend");
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("ack requested against a token without acknowledgement is a drop, not a silent success", async () => {
  const hec = await startFakeHec({ tokens: { [TOKEN]: { indexes: [INDEX], ack: false } } });
  const sink = new SplunkHecSink({ url: hec.url, token: TOKEN, index: INDEX, ack: true, log: () => {}, ...FAST });
  try {
    sink.emit(sampleEvent());
    await sink.flush();
    assert.equal(sink.ok(), false);
    assert.match(sink.health().lastError, /no ackId/);
  } finally {
    await sink.close();
    await hec.close();
  }
});

test("requests carry the HEC token and a request channel", async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, headers: init.headers });
    return new Response(JSON.stringify({ text: "Success", code: 0 }), { status: 200 });
  };
  const sink = new SplunkHecSink({ url: "https://splunk.example:8088", token: TOKEN, index: INDEX, fetchImpl, log: () => {} });
  sink.emit(sampleEvent());
  await sink.flush();
  assert.equal(seen[0].url, "https://splunk.example:8088/services/collector/event");
  assert.equal(seen[0].headers.authorization, `Splunk ${TOKEN}`);
  assert.match(seen[0].headers["x-splunk-request-channel"], /^[0-9a-f-]{36}$/);
  await sink.close();
});

test("a sink without a URL, token or index is unhealthy from the start and drops everything", () => {
  for (const opts of [
    { url: "", token: TOKEN, index: INDEX },
    { url: "ftp://x", token: TOKEN, index: INDEX },
    { url: "http://127.0.0.1:1", token: "", index: INDEX },
    { url: "http://127.0.0.1:1", token: TOKEN, index: "" },
  ]) {
    const sink = new SplunkHecSink({ ...opts, log: () => {} });
    assert.equal(sink.ok(), false, JSON.stringify(opts));
    sink.emit(sampleEvent());
    sink.emit(sampleEvent());
    assert.equal(sink.health().dropped, 2, "every event is a drop, not just the first");
    assert.equal(sink.health().pending, 0);
  }
});
