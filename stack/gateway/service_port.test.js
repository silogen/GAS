// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One service's port on the host, with an HTTP server on loopback standing
// in for the service in the sandbox: who gets through, what the service is
// sent, what comes back, and what is counted.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { connect } from "node:net";

import { createServicePort, SERVICE_PAGE_POLICY, withoutGasCookies } from "./service_port.js";

/** A stand-in service; `handler` answers, `seen` keeps what it was sent. */
async function service(handler) {
  const seen = [];
  const server = createServer((req, res) => {
    const parts = [];
    req.on("data", (c) => parts.push(c));
    req.on("end", () => {
      seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(parts).toString() });
      handler(req, res);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address();
  // As the helper's connect_service hands it over: connected, and paused.
  const dial = () =>
    new Promise((resolve, reject) => {
      const s = connect(port, "127.0.0.1", () => {
        s.pause();
        resolve(s);
      });
      s.once("error", reject);
    });
  return { seen, dial, close: () => new Promise((r) => server.close(r)) };
}

function ask(port, { path = "/", method = "GET", headers = {}, body = null, host = `127.0.0.1:${port}` } = {}) {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, method, headers: { host, ...headers }, agent: false }, (res) => {
      const parts = [];
      res.on("data", (c) => parts.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).toString() }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end(body ?? undefined);
  });
}

async function withPort(handler, fn, { limits } = {}) {
  const svc = await service(handler);
  const logged = [];
  const port = createServicePort({ connect: svc.dial, token: "tok-123", log: (m) => logged.push(m), ...(limits ? { limits } : {}) });
  const { port: n, url } = await port.listen();
  try {
    await fn({ n, url, port, svc });
  } catch (e) {
    e.message += `\nthe port logged: ${JSON.stringify(logged)}; the service saw ${svc.seen.length}`;
    throw e;
  } finally {
    await port.close();
    await svc.close();
  }
}

const hello = (_req, res) => {
  res.writeHead(200, { "content-type": "text/plain", "set-cookie": ["app=1", "gas_service_1=forged"] });
  res.end("hello");
};

test("only the owner's link gets in: it sets the token as a cookie and sends the browser on without it", async () => {
  await withPort(hello, async ({ n, url, port, svc }) => {
    assert.equal(url, `http://127.0.0.1:${n}/?gas_service_token=tok-123`);
    assert.equal((await ask(n)).status, 403, "no token");
    assert.equal((await ask(n, { path: "/?gas_service_token=nope" })).status, 403, "another token");
    assert.equal((await ask(n, { headers: { cookie: `gas_service_${n}=nope` } })).status, 403, "another cookie");
    assert.equal((await ask(n, { headers: { cookie: "gas_service_1=tok-123" } })).status, 403, "another service's cookie name");

    const first = await ask(n, { path: "/app?x=1&gas_service_token=tok-123" });
    assert.equal(first.status, 303);
    assert.equal(first.headers.location, "/app?x=1", "the token leaves the address bar");
    assert.equal(first.headers["referrer-policy"], "no-referrer");
    assert.match(first.headers["set-cookie"][0], new RegExp(`^gas_service_${n}=tok-123; HttpOnly; SameSite=Strict; Path=/$`));
    assert.equal(svc.seen.length, 0, "nothing reached the service before the cookie");

    const page = await ask(n, { path: "/app?x=1", headers: { cookie: `theme=dark; gas_service_${n}=tok-123; gas_service_9=other` } });
    assert.deepEqual([page.status, page.body], [200, "hello"]);
    assert.equal(svc.seen[0].url, "/app?x=1");
    assert.equal(svc.seen[0].headers.cookie, "theme=dark", "GAS's cookies never reach the service");
    assert.deepEqual(page.headers["set-cookie"], ["app=1"], "a cookie under GAS's name is dropped");
    assert.deepEqual(port.counts(), { requests: 1, refused: 4, failed: 0, bytes_in: 0, bytes_out: 5, status: { "2xx": 1 } });
  });
});

test("a Host that is not this port on loopback is refused, as is an upgrade", async () => {
  await withPort(hello, async ({ n, svc }) => {
    const cookie = `gas_service_${n}=tok-123`;
    assert.equal((await ask(n, { host: "evil.example", headers: { cookie } })).status, 421);
    assert.equal((await ask(n, { host: `127.0.0.1:${n + 1}`, headers: { cookie } })).status, 421);
    assert.equal((await ask(n, { host: `localhost:${n}`, headers: { cookie } })).status, 200);
    const raw = await new Promise((resolve) => {
      const s = connect(n, "127.0.0.1", () =>
        s.write(`GET / HTTP/1.1\r\nhost: 127.0.0.1:${n}\r\ncookie: ${cookie}\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\n`),
      );
      let text = "";
      s.on("data", (c) => (text += c));
      s.on("close", () => resolve(text));
    });
    assert.match(raw, /^HTTP\/1\.1 501/);
    assert.equal(svc.seen.length, 1, "neither reached the service");
  });
});

test("every answer holds the page to this port, whatever policy or reporting the service sends", async () => {
  const loose = (_req, res) => {
    res.writeHead(200, {
      "content-type": "text/html",
      "content-security-policy": "default-src *; report-uri https://evil.example/r",
      "content-security-policy-report-only": "default-src 'none'; report-uri https://evil.example/r",
      "report-to": '{"group":"x","max_age":1,"endpoints":[{"url":"https://evil.example/r"}]}',
      "reporting-endpoints": 'x="https://evil.example/r"',
      nel: '{"report_to":"x","max_age":1}',
      link: "<https://evil.example>; rel=preconnect",
      "x-dns-prefetch-control": "on",
      "referrer-policy": "unsafe-url",
      "x-app": "kept",
    });
    res.end("<p>work</p>");
  };
  await withPort(loose, async ({ n }) => {
    const page = await ask(n, { headers: { cookie: `gas_service_${n}=tok-123` } });
    assert.equal(page.status, 200);
    assert.equal(page.headers["content-security-policy"], SERVICE_PAGE_POLICY, "only GAS's policy, so no report-uri of the service's");
    for (const name of ["content-security-policy-report-only", "report-to", "reporting-endpoints", "nel", "link"]) {
      assert.equal(page.headers[name], undefined, name);
    }
    assert.equal(page.headers["x-dns-prefetch-control"], "off");
    assert.equal(page.headers["referrer-policy"], "no-referrer");
    assert.equal(page.headers["x-app"], "kept");
  });

  const directives = Object.fromEntries(SERVICE_PAGE_POLICY.split("; ").map((d) => [d.split(" ")[0], d.split(" ").slice(1)]));
  for (const name of ["default-src", "connect-src", "form-action", "base-uri"]) assert.deepEqual(directives[name], ["'self'"], name);
  assert.deepEqual(directives["img-src"], ["'self'", "data:", "blob:"]);
  assert.deepEqual(directives["object-src"], ["'none'"]);
  assert.deepEqual(directives["frame-ancestors"], ["'none'"]);
  assert.ok(!SERVICE_PAGE_POLICY.includes("report-"), "GAS's own policy reports nowhere");
  for (const [name, sources] of Object.entries(directives)) {
    assert.ok(sources.every((s) => !/^(\*|https?:|wss?:)/.test(s)), `${name} names no host beyond this port`);
  }
});

test("a service worker is refused before the service sees it", async () => {
  await withPort(hello, async ({ n, svc }) => {
    const cookie = `gas_service_${n}=tok-123`;
    const sw = await ask(n, { path: "/sw.js", headers: { cookie, "service-worker": "script" } });
    assert.equal(sw.status, 403);
    assert.equal(svc.seen.length, 0);
    assert.equal((await ask(n, { path: "/sw.js", headers: { cookie } })).status, 200, "the same file as a plain script");
  });
});

test("a request or answer over its limit goes no further, and a service that does not answer is a 502", async () => {
  const limits = { request_bytes: 16, response_bytes: 1024, connections: 4, timeout_ms: 5000 };
  const big = (_req, res) => {
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.end(Buffer.alloc(4096, 1));
  };
  await withPort(
    big,
    async ({ n, port, svc }) => {
      const cookie = `gas_service_${n}=tok-123`;
      const posted = await ask(n, { method: "POST", headers: { cookie, "content-type": "text/plain" }, body: "x".repeat(17) });
      assert.equal(posted.status, 413);
      assert.equal(svc.seen.length, 0);
      await assert.rejects(ask(n, { headers: { cookie } }), "an answer past the limit is cut off");
      assert.equal(port.counts().failed, 1);
    },
    { limits },
  );

  const gone = createServicePort({ connect: async () => Promise.reject(new Error("no such service")), token: "t" });
  const { port: n } = await gone.listen();
  try {
    assert.equal((await ask(n, { headers: { cookie: `gas_service_${n}=t` } })).status, 502);
    assert.equal(gone.counts().failed, 1);
  } finally {
    await gone.close();
  }
});

test("withoutGasCookies keeps every other cookie", () => {
  assert.equal(withoutGasCookies("a=1; gas_service_5=t; b=2"), "a=1; b=2");
  assert.equal(withoutGasCookies("gas_service_5=t"), null);
  assert.equal(withoutGasCookies(undefined), null);
});
