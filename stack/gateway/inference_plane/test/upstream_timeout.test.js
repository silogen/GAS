// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";

import { applyUpstreamTimeout } from "../upstream_timeout.js";

const quiet = () => {};

// An upstream that holds the response headers back for `delayMs` (a slow prefill).
async function slowUpstream(delayMs) {
  const server = http.createServer((_req, res) => {
    setTimeout(() => res.end("ok"), delayMs);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { server, url: `http://127.0.0.1:${server.address().port}/` };
}

test("unset or invalid UPSTREAM_TIMEOUT_MS leaves the dispatcher alone", async () => {
  assert.equal(await applyUpstreamTimeout({}, quiet), null);
  assert.equal(await applyUpstreamTimeout({ UPSTREAM_TIMEOUT_MS: "" }, quiet), null);
  assert.equal(await applyUpstreamTimeout({ UPSTREAM_TIMEOUT_MS: "-1" }, quiet), null);
  assert.equal(await applyUpstreamTimeout({ UPSTREAM_TIMEOUT_MS: "1.5" }, quiet), null);
});

test("UPSTREAM_TIMEOUT_MS governs the built-in fetch", async () => {
  // undici's timers tick at ~1 s, so a 100 ms timeout fires at ~1 s.
  const { server, url } = await slowUpstream(1500);
  try {
    assert.equal(await applyUpstreamTimeout({ UPSTREAM_TIMEOUT_MS: "100" }, quiet), 100);
    await assert.rejects(() => fetch(url));

    assert.equal(await applyUpstreamTimeout({ UPSTREAM_TIMEOUT_MS: "0" }, quiet), 0);
    const res = await fetch(url);
    assert.equal(await res.text(), "ok");
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
