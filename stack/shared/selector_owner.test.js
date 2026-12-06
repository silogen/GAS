// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createServer as createTcpServer } from "node:net";

import { listenerUids, ownedFetch, peerUid, selectorPortFetch, selectorUid } from "./selector_owner.js";

const HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const row = (local, remote, st, uid) => `   0: ${local} ${remote} ${st} 00000000:00000000 00:00000000 00000000 ${uid} 0 4242 1 0 100 0 0 10 0`;
const ANY4 = "00000000:0000";
const ANY6 = "00000000000000000000000000000000:0000";
const LEMONADE_V4 = row("0100007F:33F9", ANY4, "0A", 999);
const LEMONADE_V6 = row("00000000000000000000000001000000:33F9", ANY6, "0A", 999);

/** A read over these /proc/net tables; a table left out is missing (ENOENT). */
const tables = (byName) => (file) => {
  if (!(file in byName)) throw Object.assign(new Error(`ENOENT ${file}`), { code: "ENOENT" });
  if (byName[file] instanceof Error) throw byName[file];
  return [HEAD, ...byName[file]].join("\n") + "\n";
};
const procNet = { skip: process.platform !== "linux" && "reads /proc/net/tcp" };

test("the uids listening on a port, from both tables; connections and other ports do not count", () => {
  const read = tables({
    "/proc/net/tcp": [LEMONADE_V4, row("0100007F:33F9", "0100007F:9C40", "01", 1000), row("0100007F:1F90", ANY4, "0A", 1001)],
    "/proc/net/tcp6": [LEMONADE_V6, row("00000000000000000000000000000000:33F9", ANY6, "0A", 1002)],
  });
  assert.deepEqual([...listenerUids(13305, { read })].sort(), [1002, 999]);
  assert.deepEqual([...listenerUids(8080, { read })], [1001]);
});

test("only a missing tcp6 is skipped: an unreadable one, or no tcp, is an error", () => {
  assert.deepEqual([...listenerUids(13305, { read: tables({ "/proc/net/tcp": [LEMONADE_V4] }) })], [999]);
  const denied = Object.assign(new Error("EACCES"), { code: "EACCES" });
  assert.throws(() => listenerUids(13305, { read: tables({ "/proc/net/tcp": [LEMONADE_V4], "/proc/net/tcp6": denied }) }), /cannot read \/proc\/net\/tcp6.*EACCES/);
  assert.throws(() => listenerUids(13305, { read: tables({ "/proc/net/tcp6": [LEMONADE_V6] }) }), /cannot read \/proc\/net\/tcp\b/);
});

test("the other end of a connection is the socket whose ends are its ends swapped, in either table", () => {
  // 127.0.0.1:40000 -> 127.0.0.1:13305
  const conn = { localAddress: "127.0.0.1", localPort: 40000, remoteAddress: "127.0.0.1", remotePort: 13305 };
  const ours = row("0100007F:9C40", "0100007F:33F9", "01", 990);
  const theirs = row("0100007F:33F9", "0100007F:9C40", "01", 999);
  assert.equal(peerUid(conn, { read: tables({ "/proc/net/tcp": [LEMONADE_V4, ours, theirs] }) }), 999);
  // Accepted on [::] as ::ffff:127.0.0.1.
  const mapped = row("0000000000000000FFFF00000100007F:33F9", "0000000000000000FFFF00000100007F:9C40", "01", 1000);
  assert.equal(peerUid(conn, { read: tables({ "/proc/net/tcp": [ours], "/proc/net/tcp6": [mapped] }) }), 1000);
  const v6 = { localAddress: "::1", localPort: 40000, remoteAddress: "::1", remotePort: 13305 };
  const theirs6 = row("00000000000000000000000001000000:33F9", "00000000000000000000000001000000:9C40", "01", 999);
  assert.equal(peerUid(v6, { read: tables({ "/proc/net/tcp": [], "/proc/net/tcp6": [theirs6] }) }), 999);
  assert.throws(() => peerUid(conn, { read: tables({ "/proc/net/tcp": [LEMONADE_V4, ours] }) }), /not in the TCP tables/);
});

test("peerUid retries a changing TCP snapshot once and refuses a persistent ambiguity", () => {
  const conn = { localAddress: "127.0.0.1", localPort: 40000, remoteAddress: "127.0.0.1", remotePort: 13305 };
  const peer = row("0100007F:33F9", "0100007F:9C40", "01", 999);
  const ambiguous = tables({ "/proc/net/tcp": [peer, peer] });
  const stable = tables({ "/proc/net/tcp": [peer] });
  let reads = 0;
  assert.equal(peerUid(conn, { read: (file) => (file === "/proc/net/tcp" && ++reads === 1 ? ambiguous : stable)(file) }), 999);
  assert.equal(reads, 2);
  reads = 0;
  assert.throws(() => peerUid(conn, { read: (file) => {
    if (file === "/proc/net/tcp") reads += 1;
    return ambiguous(file);
  } }), /more than one socket/);
  assert.equal(reads, 2);
});

test("AXIS_SELECTOR_UID: unset is null, a value that is not a uid is an error", () => {
  assert.equal(selectorUid({}), null);
  assert.equal(selectorUid({ AXIS_SELECTOR_UID: " 0 " }), 0);
  assert.equal(selectorUid({ AXIS_SELECTOR_UID: "4294967294" }), 4294967294);
  for (const bad of ["lemonade", "-1", "9 9", "1e3", "4294967295", "9007199254740993"]) {
    assert.throws(() => selectorUid({ AXIS_SELECTOR_UID: bad }), /is not a uid/);
  }
});

/** An HTTP server on 127.0.0.1 run by this process's account. */
async function withServer(fn, respond = (_req, res, seen) => {
  res.writeHead(200, { "content-type": "application/json", "x-seen": String(seen.requests.length) });
  res.end(JSON.stringify({ ok: true }));
}) {
  const seen = { requests: [], connections: 0, closed: 0 };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d)).on("end", () => {
      seen.requests.push({ method: req.method, url: req.url, headers: req.headers, body });
      respond(req, res, seen);
    });
  });
  server.on("connection", (s) => {
    seen.connections += 1;
    s.on("close", () => (seen.closed += 1));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    return await fn({ url: `http://127.0.0.1:${server.address().port}`, port: server.address().port, seen });
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
}

test("ownedFetch sends to an end AXIS_SELECTOR_UID owns, one connection per call, each closed", procNet, async () => {
  await withServer(async ({ url, seen }) => {
    for (const n of [1, 2]) {
      const res = await ownedFetch(`${url}/api/v1/chat?x=1`, { method: "POST", headers: { "content-type": "application/json" }, body: '{"q":1}' }, { uid: process.getuid() });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("x-seen"), String(n));
      assert.deepEqual(await res.json(), { ok: true });
    }
    assert.equal(seen.connections, 2);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(seen.closed, 2);
    assert.equal(seen.requests[0].url, "/api/v1/chat?x=1");
    assert.equal(seen.requests[0].body, '{"q":1}');
    assert.equal(seen.requests[0].headers.connection, "close");
  });
});

test("a kept-alive connection to an earlier holder of the port is not used: the call reaches the one listening now", procNet, async () => {
  const got = { earlier: 0, now: 0 };
  // A program that answers keep-alive, then stops listening and keeps its connections.
  const kept = [];
  const earlier = createTcpServer((s) => {
    kept.push(s);
    s.on("data", (d) => {
      for (const _ of String(d).matchAll(/^GET /gm)) {
        got.earlier += 1;
        s.write("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nearlier");
      }
    });
  });
  await new Promise((r) => earlier.listen(0, "127.0.0.1", r));
  const port = earlier.address().port;
  const url = `http://127.0.0.1:${port}`;
  const now = createServer((req, res) => (got.now += 1, req.resume(), res.end("now")));
  try {
    assert.equal(await (await fetch(url)).text(), "earlier");
    earlier.close();
    await new Promise((r) => now.listen(port, "127.0.0.1", r));
    assert.equal(kept.filter((s) => !s.destroyed).length, 1, "the earlier connection is still open");
    assert.equal(await (await ownedFetch(url, {}, { uid: process.getuid() })).text(), "now");
    assert.deepEqual(got, { earlier: 1, now: 1 });
  } finally {
    for (const s of kept) s.destroy();
    now.closeAllConnections();
    await new Promise((r) => now.close(r));
  }
});

test("ownedFetch sends nothing to an end another account owns", procNet, async () => {
  await withServer(async ({ url, port, seen }) => {
    await assert.rejects(
      () => ownedFetch(url, { method: "POST", body: "secret plan" }, { uid: process.getuid() + 1 }),
      (e) => e.code === "selector_owner" && e.message === `the selector's port ${port} is answered by uid ${process.getuid()}, not AXIS_SELECTOR_UID=${process.getuid() + 1}`,
    );
    const unreadable = () => {
      throw Object.assign(new Error("EACCES"), { code: "EACCES" });
    };
    await assert.rejects(() => ownedFetch(url, {}, { uid: process.getuid(), read: unreadable }), (e) => e.code === "selector_owner" && /cannot read/.test(e.message));
    assert.deepEqual(seen.requests, []);
  });
});

test("ownedFetch refuses https and a missing uid, and stops on its signal", async () => {
  await assert.rejects(() => ownedFetch("https://127.0.0.1:1/", {}, { uid: 0 }), /http only/);
  await assert.rejects(() => ownedFetch("http://127.0.0.1:1/", {}, {}), /no uid/);
  await assert.rejects(
    () => ownedFetch("http://127.0.0.1:1/", { signal: AbortSignal.abort() }, { uid: 0, connect: () => assert.fail("already aborted") }),
    { name: "AbortError" },
  );
});

test("ownedFetch times out a silent upstream before headers and during a body", procNet, async () => {
  await withServer(async ({ url }) => {
    const signal = AbortSignal.timeout(2000);
    const fetchOwned = (path) => ownedFetch(`${url}${path}`, { signal }, { uid: process.getuid(), timeoutMs: 100 });
    await assert.rejects(fetchOwned("/headers"), /upstream idle timeout/);
    const response = await fetchOwned("/body");
    await assert.rejects(response.text());
    assert.equal(signal.aborted, false, "the socket timeout, not the test watchdog, ended the body");
  }, (req, res) => {
    if (req.url === "/body") res.write("part of a reply");
  });
});

test("ownedFetch can leave the idle timer disabled and rejects a disconnected upstream", procNet, async () => {
  await withServer(async ({ url }) => {
    const init = { signal: AbortSignal.timeout(2000) };
    const opts = { uid: process.getuid(), timeoutMs: 0 };
    assert.equal(await (await ownedFetch(url, init, opts)).text(), "ok");
    await assert.rejects(ownedFetch(`${url}/close`, init, opts), /socket hang up|closed before/);
  }, (req, res) => {
    if (req.url === "/close") req.socket.destroy();
    else setTimeout(() => res.end("ok"), 30);
  });
});

test("ownedFetch does not count consumer backpressure as upstream idle time", procNet, async () => {
  const body = "x".repeat(512 * 1024);
  await withServer(async ({ url }) => {
    const res = await ownedFetch(url, {}, { uid: process.getuid(), timeoutMs: 200 });
    await new Promise((resolve) => setTimeout(resolve, 450));
    assert.equal((await res.text()).length, body.length);
  }, (_req, res) => res.end(body));
});

test("ownedFetch rejects unsupported content encoding and does not follow redirects", procNet, async () => {
  await withServer(async ({ url, seen }) => {
    const opts = { uid: process.getuid() };
    await assert.rejects(ownedFetch(`${url}/encoding`, {}, opts), /unsupported content encoding/);
    await assert.rejects(ownedFetch(`${url}/moved`, {}, opts), /redirect/);
    assert.equal((await ownedFetch(`${url}/moved`, { redirect: "manual" }, opts)).status, 302);
    assert.deepEqual(seen.requests.map(({ url: path }) => path), ["/encoding", "/moved", "/moved"]);
  }, (req, res) => {
    if (req.url === "/encoding") res.writeHead(200, { "content-encoding": "gzip" }).end();
    else res.writeHead(302, { location: "/next" }).end();
  });
});

test("selectorPortFetch checks calls to the selector's loopback port only, and only with AXIS_SELECTOR_UID set", procNet, async () => {
  await withServer(async ({ url, port, seen }) => {
    const fallback = [];
    const viaFallback = async (u) => (fallback.push(u), new Response("fallback"));
    const wrong = { AXIS_SELECTOR_UID: String(process.getuid() + 1) };
    const send = selectorPortFetch(wrong, url, viaFallback);
    await assert.rejects(() => send(`${url}/api/v1/health`), (e) => e.code === "selector_owner");
    await assert.rejects(() => send(`http://localhost:${port}/v1/messages`), (e) => e.code === "selector_owner");
    await send(`http://127.0.0.1:${port + 1}/v1/messages`);
    await send(`https://api.anthropic.com/v1/messages`);
    assert.deepEqual(fallback, [`http://127.0.0.1:${port + 1}/v1/messages`, "https://api.anthropic.com/v1/messages"]);
    assert.deepEqual(seen.requests, []);

    assert.equal((await selectorPortFetch({ AXIS_SELECTOR_UID: String(process.getuid()) }, url, viaFallback)(`${url}/x`)).status, 200);
    assert.equal(seen.requests.length, 1);
    await selectorPortFetch({}, url, viaFallback)(`${url}/y`);
    assert.equal(fallback.at(-1), `${url}/y`, "unset: not checked");
    await assert.rejects(() => selectorPortFetch({ AXIS_SELECTOR_UID: "x" }, url, viaFallback)(`${url}/z`), /is not a uid/);
  });
});

test("selectorPortFetch blocks automatic redirects while an owner is pinned", async () => {
  const calls = [];
  const fallback = async (url, init) => calls.push({ url, init });
  const selector = "http://127.0.0.1:13305";
  const target = "https://upstream.example/v1/messages";
  const send = selectorPortFetch({ AXIS_SELECTOR_UID: "999" }, selector, fallback);
  await send(target, { method: "POST" });
  await send(target, { redirect: "manual" });
  await selectorPortFetch({}, selector, fallback)(target);
  assert.deepEqual(calls, [
    { url: target, init: { method: "POST", redirect: "error" } },
    { url: target, init: { redirect: "manual" } },
    { url: target, init: undefined },
  ]);
  await assert.rejects(send("https://[::ffff:127.0.0.1]:13305/"), /http only/);
});
