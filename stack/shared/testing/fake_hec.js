// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A Splunk HTTP Event Collector stand-in for tests. It reproduces the parts of
// HEC the audit sinks depend on, including the failure modes, because a fake
// that only ever says "Success" would let a sink pass without its failure
// handling ever running:
//
//   POST /services/collector/event   token auth, per-token allowed indexes
//                                    (code 7 "Incorrect index"), concatenated
//                                    JSON event batches, optional ackId
//   POST /services/collector/ack     indexer acknowledgement per channel
//   GET  /services/collector/health  liveness
//   GET|POST /services/search/v2/jobs/export
//                                    a minimal search: `index=<name>` plus
//                                    optional `field="value"` terms, answered
//                                    as Splunk's JSON-lines export shape
//
//   const hec = await startFakeHec({ tokens: { "tok-main": { indexes: ["axis"] } } });
//   ... hec.url, hec.events("axis"), hec.failWith(503), hec.close()

import { createServer } from "node:http";
import { appendFileSync } from "node:fs";

/** Split a HEC request body into its JSON objects. HEC accepts objects
 *  concatenated with or without whitespace between them, so this tracks
 *  nesting rather than splitting on newlines. Throws on malformed input. */
export function parseConcatenatedJson(body) {
  const out = [];
  let depth = 0;
  let start = -1;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (c === "\\") escaped = true;
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') {
      inString = true;
    } else if (c === "{") {
      if (depth === 0) start = i;
      depth += 1;
    } else if (c === "}") {
      depth -= 1;
      if (depth < 0) throw new Error("unbalanced braces");
      if (depth === 0) out.push(JSON.parse(body.slice(start, i + 1)));
    } else if (depth === 0 && !/\s/.test(c)) {
      throw new Error(`unexpected character ${JSON.stringify(c)} between events`);
    }
  }
  if (depth !== 0 || inString) throw new Error("truncated event");
  return out;
}

/** Split SPL on the pipes that are not inside a quoted value. */
function splitPipeline(query) {
  const stages = [];
  let inQuote = false;
  let start = 0;
  for (let i = 0; i < query.length; i += 1) {
    if (query[i] === '"' && query[i - 1] !== "\\") inQuote = !inQuote;
    else if (query[i] === "|" && !inQuote) {
      stages.push(query.slice(start, i).trim());
      start = i + 1;
    }
  }
  stages.push(query.slice(start).trim());
  return stages;
}

/** Evaluate the tiny search language the reader emits: `search index=X` plus
 *  zero or more `a.b="value"` or `a.b!="value"` terms, AND-ed, then optionally `| sort 0 _time`
 *  (a no-op: results are already in time order) and `| head N`. Anything else
 *  is rejected, so a reader that starts emitting something this fake cannot
 *  answer fails loudly. Returns the predicate and the row limit. */
function matchSearch(query) {
  const [base, ...rest] = splitPipeline(query);
  const q = base.replace(/^\s*search\s+/, "").trim();
  const term = /([\w.]+)(!?)=(?:"((?:[^"\\]|\\.)*)"|([^\s"]+))\s*/y;
  const preds = [];
  let pos = 0;
  while (pos < q.length) {
    term.lastIndex = pos;
    const m = term.exec(q);
    if (!m) throw new Error(`fake HEC search cannot evaluate: ${q.slice(pos)}`);
    const [, field, not, quoted, bare] = m;
    preds.push({ field, not: not === "!", value: quoted !== undefined ? quoted.replace(/\\(.)/g, "$1") : bare });
    pos = term.lastIndex;
  }
  let limit = Infinity;
  for (const stage of rest) {
    if (/^sort\s+0\s+_time$/.test(stage)) continue;
    const head = /^head\s+(\d+)$/.exec(stage);
    if (head) limit = Number(head[1]);
    else throw new Error(`fake HEC search cannot evaluate stage: ${stage}`);
  }
  // `field!="v"`, as in Splunk, matches events that have the field with another value.
  const pred = (envelope) =>
    preds.every(({ field, not, value }) => {
      let got;
      if (field === "index") got = envelope.index;
      else if (field === "sourcetype") got = envelope.sourcetype;
      else got = field.split(".").reduce((o, k) => (o == null ? undefined : o[k]), envelope.event);
      return got !== undefined && (String(got) === value) !== not;
    });
  return { pred, limit };
}

const json = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
};

/**
 * @param {{
 *   tokens?: Record<string, { indexes: string[], ack?: boolean }>,
 *   searchToken?: string,
 *   port?: number,
 *   dumpPath?: string,
 * }} opts  dumpPath: append every accepted envelope to this file, for a fake
 *          running in a process of its own.
 */
export async function startFakeHec({ tokens = {}, searchToken = null, port = 0, dumpPath = null } = {}) {
  const tokenTable = new Map(
    Object.entries(tokens).map(([t, v]) => [t, { indexes: [...(v.indexes ?? [])], ack: Boolean(v.ack) }]),
  );
  const received = [];
  const channels = new Map();
  let failure = null;
  let acking = true;
  let eventRequests = 0;

  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      try {
        route(req, res, body);
      } catch (e) {
        json(res, 500, { text: `fake HEC error: ${e.message}`, code: 8 });
      }
    });
  });

  function authToken(req) {
    const m = /^Splunk\s+(.+)$/.exec(req.headers.authorization ?? "");
    return m ? m[1].trim() : null;
  }

  function route(req, res, body) {
    const url = new URL(req.url, "http://fake");
    if (url.pathname === "/services/collector/health") {
      json(res, 200, { text: "HEC is healthy", code: 17 });
    } else if (url.pathname === "/services/collector/event" && req.method === "POST") {
      handleEvent(req, res, body);
    } else if (url.pathname === "/services/collector/ack" && req.method === "POST") {
      handleAck(req, res, body, url);
    } else if (url.pathname === "/services/search/v2/jobs/export") {
      handleSearch(req, res, body, url);
    } else {
      json(res, 404, { text: "Not found", code: 404 });
    }
  }

  function handleEvent(req, res, body) {
    eventRequests += 1;
    const token = authToken(req);
    if (!token) return json(res, 401, { text: "Token is required", code: 2 });
    const entry = tokenTable.get(token);
    if (!entry) return json(res, 403, { text: "Invalid token", code: 4 });
    if (failure) return json(res, failure.status, failure.body);
    let batch;
    try {
      batch = parseConcatenatedJson(body);
    } catch {
      return json(res, 400, { text: "Invalid data format", code: 6 });
    }
    if (batch.length === 0) return json(res, 400, { text: "No data", code: 5 });
    for (let i = 0; i < batch.length; i += 1) {
      const env = batch[i];
      if (!("event" in env)) {
        return json(res, 400, { text: "Event field is required", code: 12, "invalid-event-number": i });
      }
      if (!entry.indexes.includes(env.index)) {
        return json(res, 400, { text: "Incorrect index", code: 7, "invalid-event-number": i });
      }
    }
    for (const envelope of batch) {
      received.push({ token, envelope });
      if (dumpPath) appendFileSync(dumpPath, `${JSON.stringify(envelope)}\n`);
    }
    if (!entry.ack) return json(res, 200, { text: "Success", code: 0 });
    const channel = req.headers["x-splunk-request-channel"];
    if (!channel) return json(res, 400, { text: "Data channel is missing", code: 10 });
    const state = channels.get(channel) ?? { next: 0, acked: new Set() };
    channels.set(channel, state);
    const ackId = state.next;
    state.next += 1;
    if (acking) state.acked.add(ackId);
    return json(res, 200, { text: "Success", code: 0, ackId });
  }

  function handleAck(req, res, body, url) {
    const token = authToken(req);
    const entry = token && tokenTable.get(token);
    if (!entry) return json(res, 403, { text: "Invalid token", code: 4 });
    if (!entry.ack) return json(res, 400, { text: "ACK is disabled", code: 14 });
    const channel = url.searchParams.get("channel") ?? req.headers["x-splunk-request-channel"];
    const state = channel && channels.get(channel);
    if (!state) return json(res, 400, { text: "Invalid data channel", code: 11 });
    const ids = JSON.parse(body || "{}").acks ?? [];
    const acks = {};
    for (const id of ids) acks[String(id)] = state.acked.has(id);
    return json(res, 200, { acks });
  }

  function handleSearch(req, res, body, url) {
    const bearer = /^Bearer\s+(.+)$/.exec(req.headers.authorization ?? "")?.[1];
    if (!searchToken || bearer !== searchToken) {
      return json(res, 401, { messages: [{ type: "ERROR", text: "Unauthorized" }] });
    }
    const params = req.method === "POST" ? new URLSearchParams(body) : url.searchParams;
    const query = params.get("search") ?? "";
    let pred;
    let limit;
    try {
      ({ pred, limit } = matchSearch(query));
    } catch (e) {
      return json(res, 400, { messages: [{ type: "FATAL", text: e.message }] });
    }
    const earliestParam = params.get("earliest_time");
    const earliest = earliestParam === null ? NaN : Number(earliestParam);
    const inWindow = (env) =>
      !Number.isFinite(earliest) || (typeof env.time === "number" && env.time >= earliest);
    res.writeHead(200, { "content-type": "application/json" });
    const hits = received
      .map((r) => r.envelope)
      .filter((env) => pred(env) && inWindow(env))
      .slice(0, limit);
    for (const [i, env] of hits.entries()) {
      const result = { _raw: JSON.stringify(env.event), _time: String(env.time ?? ""), index: env.index };
      res.write(`${JSON.stringify({ preview: false, offset: i, result })}\n`);
    }
    res.end();
  }

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  // A fake that a test forgot to close must not keep the test runner alive.
  server.unref();
  const { port: boundPort } = server.address();
  let closed = false;

  return {
    url: `http://127.0.0.1:${boundPort}`,
    port: boundPort,
    /** Every accepted envelope, optionally only those for one index. */
    envelopes: (index) =>
      received.map((r) => r.envelope).filter((e) => index === undefined || e.index === index),
    /** The audit events themselves, as a store would read them back. */
    events: (index) =>
      received.map((r) => r.envelope).filter((e) => index === undefined || e.index === index).map((e) => e.event),
    /** Which token wrote each accepted envelope. */
    writers: () => received.map((r) => ({ token: r.token, index: r.envelope.index })),
    eventRequests: () => eventRequests,
    /** Answer every event POST with this status until cleared with null. */
    failWith: (status, body) => {
      failure =
        status === null
          ? null
          : { status, body: body ?? { text: status === 503 ? "Server is busy" : "Internal server error", code: status === 503 ? 9 : 8 } };
    },
    setIndexes: (token, indexes) => {
      const entry = tokenTable.get(token);
      if (entry) entry.indexes = [...indexes];
    },
    /** Stop acknowledging new batches (they are still stored). */
    stopAcking: () => {
      acking = false;
    },
    close: () =>
      new Promise((resolve) => {
        if (closed) return resolve();
        closed = true;
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}
