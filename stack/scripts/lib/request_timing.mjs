// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Request timing for a gateway under test, loaded before it:
//
//   GAS_TIMING_LOG=timing.jsonl node --import ./scripts/lib/request_timing.mjs gateway/unified_server.js
//
// One JSON line per HTTP request the process serves ("serve": path, method,
// start, end) and per fetch it makes ("fetch": host and path, the hook event
// or inspect direction of a JSON body, start, headers, end of body). Times
// are epoch milliseconds with sub-millisecond precision, from one clock, so
// a reader can lay a session's requests on one timeline. Nothing about the
// content is written. Without GAS_TIMING_LOG this does nothing.

import { appendFileSync } from "node:fs";
import http from "node:http";
import { performance } from "node:perf_hooks";

const out = process.env.GAS_TIMING_LOG;

const now = () => performance.timeOrigin + performance.now();

function write(record) {
  try {
    appendFileSync(out, `${JSON.stringify(record)}\n`);
  } catch {
    /* timing is best-effort */
  }
}

/** What a JSON request body is, by its kind of field only. */
function labelOf(init) {
  if (typeof init?.body !== "string") return null;
  try {
    const b = JSON.parse(init.body);
    if (typeof b?.hook_event_name === "string") return b.hook_event_name;
    if (b?.tool === "message") return `message:${b.direction ?? ""}`;
    if (typeof b?.tool === "string") return `tool:${b.tool}`;
  } catch {
    /* not JSON */
  }
  return null;
}

function where(url) {
  try {
    const u = new URL(url);
    return { host: u.host, path: u.pathname };
  } catch {
    return { host: "", path: String(url).split("?")[0] };
  }
}

if (out) {
  const original = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input?.url ?? String(input);
    const { host, path } = where(url);
    const base = { k: "fetch", host, path, m: init?.method ?? "GET", ev: labelOf(init) };
    const t0 = now();
    let res;
    try {
      res = await original(input, init);
    } catch (e) {
      write({ ...base, t0, t1: now(), t2: now(), err: String(e?.name || "error") });
      throw e;
    }
    const t1 = now();
    if (!res.body) {
      write({ ...base, t0, t1, t2: t1, s: res.status });
      return res;
    }
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      write({ ...base, t0, t1, t2: now(), s: res.status });
    };
    const body = res.body.pipeThrough(new TransformStream({ flush: finish, cancel: finish }));
    return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
  };

  const emit = http.Server.prototype.emit;
  http.Server.prototype.emit = function (event, req, res) {
    if (event === "request" && req && res) {
      const t0 = now();
      const path = String(req.url || "").split("?")[0];
      const m = req.method;
      let written = false;
      const end = (aborted) => {
        if (written) return;
        written = true;
        write({ k: "serve", path, m, t0, t2: now(), s: res.statusCode, ...(aborted ? { aborted: true } : {}) });
      };
      res.once("finish", () => end(false));
      res.once("close", () => end(!res.writableFinished));
    }
    return emit.apply(this, arguments);
  };
}
