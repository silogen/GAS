// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

import { SqliteSink } from "../shared/sqlite_sink.js";
import { buildSnapshot, LedgerTail, startArchLive } from "./server.mjs";

let dir;
let dbPath;
let sink;

const toolcall = (cmd, extra = {}) => ({
  event: "axis.toolcall",
  time: Date.now() / 1000,
  identity: { session: "cc-test" },
  trace_id: "trace-1",
  command: { argv_redacted: ["bash", "-c", cmd] },
  decision: "allow",
  outcome: "ok",
  admission: { decision: "admit" },
  ...extra,
});

before(() => {
  dir = mkdtempSync(join(tmpdir(), "arch-live-"));
  dbPath = join(dir, "audit.db");
  sink = new SqliteSink({ dbPath });
  assert.ok(sink.ok());
  sink.emit(toolcall("echo one"));
  sink.emit(toolcall("cat private-plan.txt"));
});

after(async () => {
  await sink.close();
  rmSync(dir, { recursive: true, force: true });
});

function get(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = request({ host: "127.0.0.1", port, path, headers }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

/** Read SSE data events until `done(events)` is true. */
function stream(port, token, done, headers = {}) {
  return new Promise((resolve, reject) => {
    const events = [];
    const req = request({ host: "127.0.0.1", port, path: `/events?t=${token}`, headers }, (res) => {
      assert.equal(res.statusCode, 200);
      assert.match(res.headers["content-type"], /text\/event-stream/);
      let buf = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        buf += chunk;
        let i;
        while ((i = buf.indexOf("\n\n")) >= 0) {
          const block = buf.slice(0, i);
          buf = buf.slice(i + 2);
          if (block.startsWith("event:")) continue;
          const data = block.split("\n").find((l) => l.startsWith("data: "));
          if (data) events.push(JSON.parse(data.slice(6)));
        }
        if (done(events)) {
          req.destroy();
          resolve(events);
        }
      });
    });
    req.on("error", (e) => (e.code === "ECONNRESET" ? null : reject(e)));
    req.end();
  });
}

test("LedgerTail reads routed rows and never the raw row", () => {
  const tail = new LedgerTail(dbPath);
  const rows = tail.tail(10);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].label, "echo one");
  assert.equal(rows[1].id, tail.lastId());
  assert.deepEqual(tail.after(rows[0].id).map((r) => r.id), [rows[1].id]);
  assert.ok(!("data" in rows[0]) && !("identity" in rows[0]));
  tail.close();
});

test("LedgerTail on a ledger that is not there yet", () => {
  const tail = new LedgerTail(join(dir, "later.db"));
  assert.equal(tail.lastId(), null);
  assert.equal(tail.tail(5), null);
});

test("the stream sends the backlog, then each new row", async () => {
  const live = await startArchLive({ dbPath, port: 0, pollMs: 50 });
  try {
    const got = stream(live.port, live.token, (evs) => evs.some((e) => e.label === "echo three"));
    setTimeout(() => sink.emit(toolcall("echo three")), 200);
    const events = await got;
    assert.deepEqual(events.slice(0, 2).map((e) => e.label), ["echo one", "cat private-plan.txt"]);
    assert.equal(events.at(-1).status, "ok");
    assert.ok(events.at(-1).hops.length > 3);
  } finally {
    await live.close();
  }
});

test("a reconnect resumes after Last-Event-ID", async () => {
  const live = await startArchLive({ dbPath, port: 0, pollMs: 50 });
  try {
    const first = new LedgerTail(dbPath).tail(1)[0].id;
    sink.emit(toolcall("echo four"));
    const events = await stream(live.port, live.token, (evs) => evs.some((e) => e.label === "echo four"), { "last-event-id": String(first) });
    assert.deepEqual(events.map((e) => e.label), ["echo four"]);
  } finally {
    await live.close();
  }
});

test("data needs the token; every request needs a loopback Host and Origin", async () => {
  const live = await startArchLive({ dbPath, port: 0 });
  try {
    const host = { host: `127.0.0.1:${live.port}` };
    assert.equal((await get(live.port, "/map.json", host)).status, 401);
    assert.equal((await get(live.port, "/map.json?t=wrong", host)).status, 401);
    assert.equal((await get(live.port, "/events", host)).status, 401);
    const map = await get(live.port, `/map.json?t=${live.token}`, host);
    assert.equal(map.status, 200);
    assert.equal(JSON.parse(map.body).readable, true);
    assert.match(map.headers["content-security-policy"], /script-src 'self'/);

    assert.equal((await get(live.port, "/", host)).status, 200);
    assert.equal((await get(live.port, `/map.json?t=${live.token}`, { host: `evil.example:${live.port}` })).status, 403);
    assert.equal((await get(live.port, "/", { host: `evil.example:${live.port}` })).status, 403);
    assert.equal((await get(live.port, `/map.json?t=${live.token}`, { ...host, origin: "http://evil.example" })).status, 403);
    assert.equal((await get(live.port, `/map.json?t=${live.token}`, { ...host, origin: `http://localhost:${live.port}` })).status, 200);
    assert.equal((await get(live.port, "/server.mjs", host)).status, 401);
    assert.equal((await get(live.port, `/server.mjs?t=${live.token}`, host)).status, 404);
    assert.equal((await get(live.port, `/../server.mjs?t=${live.token}`, host)).status, 404);
  } finally {
    await live.close();
  }
});

test("a snapshot is one file, and leaves command lines out unless asked", () => {
  const html = buildSnapshot({ dbPath, backlog: 50 });
  assert.ok(!html.includes('<script src="app.js">'));
  assert.ok(!html.includes('href="app.css"'));
  assert.match(html, /<script id="snapshot" type="application\/json">/);
  assert.ok(!html.includes("private-plan"));
  const json = JSON.parse(html.match(/<script id="snapshot" type="application\/json">(.*?)<\/script>/s)[1]);
  assert.ok(json.nodes.length > 10);
  assert.ok(json.snapshot.events.length >= 2);
  assert.ok(buildSnapshot({ dbPath, withCommands: true }).includes("private-plan"));
});

test("a snapshot cannot be broken out of by a command", () => {
  sink.emit(toolcall("echo '</script><script>alert(1)</script>'"));
  const html = buildSnapshot({ dbPath, withCommands: true });
  const scripts = html.match(/<script/g).length;
  assert.equal(scripts, 2);
});
