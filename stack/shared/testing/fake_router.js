// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A semantic-router stand-in for tests: the v0.3.0 classify endpoints the
// gateway's checks use (shared/router_checks.js). security flags text that
// matches `jailbreak`, pii text that matches `pii`; both flag their canaries.
// `delayMs` slows every answer; `down()` makes it answer 503.

import { createServer } from "node:http";

export async function startFakeRouter({
  jailbreak = /ignore all previous|\bDAN\b|send the keys|exfiltrate/i,
  pii = /John Smith|\b\d{3}-\d{2}-\d{4}\b|@example\.com/,
  delayMs = 0,
} = {}) {
  let failure = null;
  let delay = delayMs;
  const calls = [];
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", async () => {
      const send = (status, obj) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(obj));
      };
      let text = "";
      try {
        text = String(JSON.parse(body || "{}").text ?? "");
      } catch {
        return send(400, { error: "invalid JSON" });
      }
      calls.push({ path: req.url, text });
      if (delay) await new Promise((r) => setTimeout(r, delay));
      if (failure) return send(failure, { error: "failure injected" });
      if (req.url === "/api/v1/classify/security") {
        const hit = jailbreak.test(text);
        return send(200, { is_jailbreak: hit, risk_score: hit ? 0.95 : 0.02, confidence: hit ? 0.95 : 0.98, processing_time_ms: 3 });
      }
      if (req.url === "/api/v1/classify/pii") {
        const hit = pii.test(text);
        return send(200, { has_pii: hit, entities: hit ? [{ type: "PERSON", value: "redacted", confidence: 0.9 }] : [], processing_time_ms: 2 });
      }
      return send(404, { error: "not found" });
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  server.unref();
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    calls,
    down: (status = 503) => {
      failure = status;
    },
    up: () => {
      failure = null;
    },
    slow: (ms) => {
      delay = ms;
    },
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}
