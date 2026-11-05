// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createRegistryFetcher } from "./fetch.js";
import { sha256Hex } from "./test_fixtures.js";

const LIMITS = { maxBytes: 4096, timeoutMs: 2000 };
const respond = (body, status = 200, headers = {}) => new Response(body, { status, headers });

test("only HTTPS GETs, to the hosts the catalog names, with redirects off in fetch itself", async () => {
  const calls = [];
  const f = createRegistryFetcher({
    hosts: ["pypi.test", "files.test"],
    fetchImpl: async (url, init) => {
      calls.push([url, init.method, init.redirect]);
      return respond("ok");
    },
  });
  for (const [url, reason] of [
    ["http://pypi.test/simple/", "not_https"],
    ["https://user:pw@pypi.test/simple/", "credentials_in_url"],
    ["https://10.0.0.1/simple/", "address_not_name"],
    ["https://[::1]/simple/", "address_not_name"],
    ["https://evil.test/simple/", "host_not_named"],
    ["not a url", "not_a_url"],
  ]) {
    await assert.rejects(f.get(url, LIMITS), { reason }, url);
  }
  assert.equal(calls.length, 0, "nothing was asked of the network");
  assert.equal((await f.get("https://pypi.test/simple/", LIMITS)).body.toString(), "ok");
  assert.deepEqual(calls, [["https://pypi.test/simple/", "GET", "manual"]]);
});

test("every redirect is checked again, and there are at most five", async () => {
  const routes = {
    "https://pypi.test/a": () => respond(null, 302, { location: "https://files.test/b" }),
    "https://files.test/b": () => respond("b"),
    "https://pypi.test/out": () => respond(null, 301, { location: "https://evil.test/x" }),
    "https://pypi.test/plain": () => respond(null, 302, { location: "http://files.test/b" }),
    "https://pypi.test/loop": () => respond(null, 302, { location: "/loop" }),
    "https://pypi.test/nowhere": () => respond(null, 302),
  };
  const f = createRegistryFetcher({ hosts: ["pypi.test", "files.test"], fetchImpl: async (url) => routes[url]() });
  assert.equal((await f.get("https://pypi.test/a", LIMITS)).body.toString(), "b");
  await assert.rejects(f.get("https://pypi.test/out", LIMITS), { reason: "host_not_named" });
  await assert.rejects(f.get("https://pypi.test/plain", LIMITS), { reason: "not_https" });
  await assert.rejects(f.get("https://pypi.test/loop", LIMITS), { reason: "too_many_redirects" });
  await assert.rejects(f.get("https://pypi.test/nowhere", LIMITS), { reason: "http_status" });
});

test("a response is capped in size and time, and checked against its hash before it is kept", async () => {
  const dir = await mkdtemp(join(tmpdir(), "registry-fetch-"));
  try {
    const body = Buffer.alloc(2048, 7);
    const f = createRegistryFetcher({
      hosts: ["files.test"],
      fetchImpl: async (url, { signal }) => {
        if (url.endsWith("/hang")) {
          // A real fetch holds a socket open while it waits; AbortSignal.timeout's own timer does not hold the loop.
          return new Promise((_, reject) => {
            const socket = setTimeout(() => {}, 5000);
            signal.addEventListener("abort", () => {
              clearTimeout(socket);
              reject(signal.reason);
            });
          });
        }
        if (url.endsWith("/missing")) return respond("no", 404);
        if (url.endsWith("/down")) throw new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } });
        return respond(body);
      },
    });
    await assert.rejects(f.get("https://files.test/x", { ...LIMITS, maxBytes: 1024 }), { reason: "too_large" });
    await assert.rejects(f.get("https://files.test/missing", LIMITS), { reason: "http_status" });
    await assert.rejects(f.get("https://files.test/hang", { ...LIMITS, timeoutMs: 50 }), { reason: "timeout" });
    await assert.rejects(f.get("https://files.test/down", LIMITS), { reason: "network" });
    const target = join(dir, "x.whl");
    await assert.rejects(f.get("https://files.test/x", { ...LIMITS, toFile: target, sha256: "0".repeat(64) }), { reason: "hash_mismatch" });
    assert.ok(!existsSync(target) && !existsSync(`${target}.part`), "nothing is kept of a file whose hash is wrong");
    await assert.rejects(f.get("https://files.test/x", { ...LIMITS, maxBytes: 1024, toFile: target }), { reason: "too_large" });
    assert.ok(!existsSync(`${target}.part`), "nor of one that is too large");
    const got = await f.get("https://files.test/x", { ...LIMITS, toFile: target, sha256: sha256Hex(body) });
    assert.equal(got.bytes, 2048);
    assert.equal(got.body, null);
    assert.deepEqual(readFileSync(target), body);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
