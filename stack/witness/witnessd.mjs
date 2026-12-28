#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The ledger witness. Runs on a host IT controls, never on a desk. Plain Node,
// no native modules. See README.md beside this file.
//
//   POST /v1/ledgers/:id/challenge           a fresh nonce for the next checkpoint's TPM quote
//   POST /v1/checkpoints                     a desk's signed checkpoint + proofs (+ quote)
//   GET  /v1/ledgers/:id/latest              last accepted checkpoint (hashes only)
//   POST /v1/ledgers/:id/self-report         a desk's own audit failure, signed
//   GET  /v1/healthz
//
// Config (env):
//   WITNESS_STATE_DIR         state directory (required; see store.js)
//   WITNESS_BIND / _PORT      listen address (default 0.0.0.0:13470)
//   WITNESS_TLS_CERT / _KEY   serve HTTPS with these PEM files
//   WITNESS_MAX_SILENCE_S     silence alarm threshold (default 900)
//   WITNESS_SILENCE_CHECK_S   how often to look (default 60; 0 = off)
//   WITNESS_ALARM_WEBHOOK     optional URL; every alarm is POSTed there as JSON

import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

import { WitnessStore } from "./store.js";
import { acceptCheckpoint, acceptSelfReport, checkSilence } from "./core.js";
import { Challenges } from "./attestation.js";

const MAX_BODY = 1 << 20;

function send(res, status, json) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(json));
}

async function readJson(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw Object.assign(new Error("body too large"), { status: 413 });
    chunks.push(c);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8") || "null");
  } catch {
    throw Object.assign(new Error("body is not JSON"), { status: 400 });
  }
}

/** Build the request handler and the background silence check. Exported for tests. */
export function createWitness({ store, maxSilenceS = 900, onAlarm = () => {}, now = () => Date.now() / 1000 }) {
  const queues = new Map();
  const silenceSeen = new Set();
  const challenges = new Challenges();

  const record = (alarm, at = {}) => {
    const rec = store.alarm({ ...at, ...alarm });
    try {
      onAlarm(rec);
    } catch {
      /* alarms are already on disk */
    }
    return rec;
  };

  /** One submission at a time per ledger, so two racing desks cannot both extend the same head. */
  const serial = (ledgerId, fn) => {
    const prev = queues.get(ledgerId) || Promise.resolve();
    const next = prev.then(fn, fn);
    queues.set(ledgerId, next.catch(() => {}));
    return next;
  };

  async function handle(req, res) {
    const url = new URL(req.url, "http://witness");
    try {
      if (req.method === "GET" && url.pathname === "/v1/healthz") {
        return send(res, 200, { ok: true, witness_key_id: store.witnessKey().keyId });
      }
      const latest = url.pathname.match(/^\/v1\/ledgers\/([^/]+)\/latest$/);
      if (req.method === "GET" && latest) {
        const ledgerId = decodeURIComponent(latest[1]);
        if (!store.enrolled().ledgers[ledgerId]) return send(res, 403, { ok: false, alarm: "not_enrolled" });
        const rec = store.latest(ledgerId);
        if (!rec) return send(res, 404, { ok: false, error: "no_checkpoints" });
        return send(res, 200, rec);
      }
      const challenge = url.pathname.match(/^\/v1\/ledgers\/([^/]+)\/challenge$/);
      if (req.method === "POST" && challenge) {
        const ledgerId = decodeURIComponent(challenge[1]);
        if (!store.enrolled().ledgers[ledgerId]) return send(res, 403, { ok: false, alarm: "not_enrolled" });
        return send(res, 200, { ok: true, ...challenges.issue(ledgerId, now()) });
      }
      if (req.method === "POST" && url.pathname === "/v1/checkpoints") {
        const payload = await readJson(req);
        const ledgerId = String(payload?.checkpoint?.ledger_id || "");
        const out = await serial(ledgerId, () => acceptCheckpoint(store, payload, { now: now(), challenges }));
        if (out.alarm) record(out.alarm);
        return send(res, out.status, out.json);
      }
      const self = url.pathname.match(/^\/v1\/ledgers\/([^/]+)\/self-report$/);
      if (req.method === "POST" && self) {
        const ledgerId = decodeURIComponent(self[1]);
        const out = acceptSelfReport(store, ledgerId, await readJson(req));
        if (out.alarm) record(out.alarm, { ledger_id: ledgerId });
        return send(res, out.status, out.json);
      }
      return send(res, 404, { ok: false, error: "not_found" });
    } catch (e) {
      const status = e.status || 500;
      if (status === 400 || status === 413) record({ alarm: "malformed", detail: e.message });
      return send(res, status, { ok: false, error: e.message || String(e) });
    }
  }

  function silenceTick() {
    for (const alarm of checkSilence(store, { now: now(), maxSilenceS, seen: silenceSeen })) record(alarm);
  }

  return { handle, silenceTick };
}

function webhook(url) {
  if (!url) return () => {};
  return (alarm) => {
    fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(alarm) }).catch(
      (e) => console.error(`[witness] alarm webhook: ${e.message || e}`),
    );
  };
}

function invokedAsMain() {
  return Boolean(process.argv[1]) && import.meta.url === pathToFileURL(process.argv[1]).href;
}

if (invokedAsMain()) {
  const env = process.env;
  const store = new WitnessStore(env.WITNESS_STATE_DIR);
  const key = store.witnessKey();
  const maxSilenceS = Number(env.WITNESS_MAX_SILENCE_S || 900);
  const witness = createWitness({
    store,
    maxSilenceS,
    onAlarm: (a) => {
      const detail = typeof a.detail === "string" ? a.detail : JSON.stringify(a.detail ?? "");
      console.error(`[witness] ALARM ${a.alarm} ledger=${a.ledger_id ?? "-"} seq=${a.seq ?? "-"} ${detail}`);
      webhook(env.WITNESS_ALARM_WEBHOOK)(a);
    },
  });
  const tls = env.WITNESS_TLS_CERT && env.WITNESS_TLS_KEY;
  const server = tls
    ? createHttpsServer({ cert: readFileSync(env.WITNESS_TLS_CERT), key: readFileSync(env.WITNESS_TLS_KEY) }, witness.handle)
    : createHttpServer(witness.handle);
  const port = Number(env.WITNESS_PORT || 13470);
  const bind = env.WITNESS_BIND || "0.0.0.0";
  server.listen(port, bind, () => {
    console.error(
      `[witness] ${tls ? "https" : "http"}://${bind}:${port} state=${store.dir} key=${key.keyId} max_silence=${maxSilenceS}s`,
    );
  });
  const every = Number(env.WITNESS_SILENCE_CHECK_S ?? 60);
  if (every > 0) setInterval(() => witness.silenceTick(), every * 1000).unref();
  const shutdown = () => server.close(() => process.exit(0));
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
