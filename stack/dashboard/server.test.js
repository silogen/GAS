// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteSink } from "../shared/sqlite_sink.js";
import { parseArgs, startDashboard } from "./server.mjs";

const id = (session, user) => ({ session, user, user_source: "kernel" });
const EVENTS = [
  { event: "axis.session_start", time: 100, identity: id("cc-dev-1", "dev") },
  { event: "llm.turn_classified", time: 101, identity: id("cc-dev-1", "dev"), trace_id: "t", turn: 1, category: "Testing", envelope: "ExecuteLocal" },
  { event: "axis.toolcall", time: 102, identity: id("cc-dev-1", "dev"), trace_id: "t", command: { seq: 0, argv_redacted: ["bash", "-c", "echo <b>hi</b>"] }, decision: "allow", outcome: "ok", result: { exit: 0, duration_ms: 5 } },
  { event: "axis.approval.pending", time: 103, identity: id("cc-dev-1", "dev"), trace_id: "t", approval: { approval_id: "A1", kind: "plan", turn: 1, needs: "WriteCapable" } },
  { event: "axis.session_start", time: 200, identity: id("cc-erin-1", "erin") },
];

function get(port, path, { host = `127.0.0.1:${port}`, origin, method = "GET" } = {}) {
  return new Promise((resolve, reject) => {
    const headers = { host };
    if (origin) headers.origin = origin;
    const req = request({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      let body = "";
      res.on("data", (d) => (body += d));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

async function withDashboard(opts, fn) {
  const dir = mkdtempSync(join(tmpdir(), "dashboard-"));
  const dbPath = join(dir, "audit.db");
  if (opts.events) {
    const sink = new SqliteSink({ dbPath });
    for (const e of opts.events) sink.emit(e);
    sink.close();
  }
  const d = await startDashboard({ dbPath, port: 0, token: "tok-123", user: opts.user ?? null });
  try {
    await fn(d, dbPath);
  } finally {
    await d.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("dashboard: the page loads without the token, its data only with it", async () => {
  await withDashboard({ events: EVENTS }, async (d) => {
    const page = await get(d.port, "/");
    assert.equal(page.status, 200);
    assert.match(page.headers["content-security-policy"], /default-src 'none'; script-src 'self'/);
    assert.equal(page.headers["x-frame-options"], "DENY");
    assert.equal(page.headers["cache-control"], "no-store");
    assert.equal((await get(d.port, "/api/sessions")).status, 401);
    assert.equal((await get(d.port, "/api/sessions?t=tok-12")).status, 401, "a prefix of the token is not the token");
    assert.equal((await get(d.port, "/api/session?t=wrong&id=cc-dev-1")).status, 401);
    assert.equal((await get(d.port, "/api/sessions?t=tok-123")).status, 200);
    assert.equal(d.url, `http://127.0.0.1:${d.port}/?t=tok-123`);
  });
});

test("dashboard: another Host or Origin is refused (DNS rebinding), and only GET is served", async () => {
  await withDashboard({ events: EVENTS }, async (d) => {
    assert.equal((await get(d.port, "/api/sessions?t=tok-123", { host: `evil.example:${d.port}` })).status, 403);
    assert.equal((await get(d.port, "/", { host: "127.0.0.1:1" })).status, 403);
    assert.equal((await get(d.port, "/api/sessions?t=tok-123", { origin: "http://evil.example" })).status, 403);
    assert.equal((await get(d.port, "/api/sessions?t=tok-123", { host: `localhost:${d.port}`, origin: `http://localhost:${d.port}` })).status, 200);
    assert.equal((await get(d.port, "/api/sessions?t=tok-123", { method: "POST" })).status, 405);
    assert.equal((await get(d.port, "/nothing?t=tok-123")).status, 404);
  });
});

test("dashboard: your sessions and what waits for you; a session turn by turn; an unknown one is 404", async () => {
  await withDashboard({ events: EVENTS, user: "dev" }, async (d) => {
    const list = JSON.parse((await get(d.port, "/api/sessions?t=tok-123")).body);
    assert.equal(list.readable, true);
    assert.equal(list.user, "dev");
    assert.deepEqual(list.sessions.map((s) => s.session), ["cc-dev-1"]);
    assert.deepEqual(list.pending.map((p) => [p.approval_id, p.answered_by]), [["A1", "you"]]);
    assert.equal(list.snapshot_at, null);

    const story = JSON.parse((await get(d.port, "/api/session?t=tok-123&id=cc-dev-1")).body);
    assert.equal(story.turns[0].steps[0].command, "echo <b>hi</b>", "ledger text is sent as data, as it is");
    assert.equal((await get(d.port, "/api/session?t=tok-123&id=cc-nope")).status, 404);
  });
  await withDashboard({ events: EVENTS }, async (d) => {
    const all = JSON.parse((await get(d.port, "/api/sessions?t=tok-123")).body);
    assert.deepEqual(all.sessions.map((s) => s.session), ["cc-erin-1", "cc-dev-1"]);
  });
});

test("dashboard: a ledger that is not there yet is reported, not fatal", async () => {
  await withDashboard({}, async (d) => {
    const list = JSON.parse((await get(d.port, "/api/sessions?t=tok-123")).body);
    assert.deepEqual([list.readable, list.sessions, list.pending], [false, [], []]);
  });
});

test("dashboard: the page sets ledger text as text, and loads no inline script", () => {
  const here = (f) => readFileSync(fileURLToPath(new URL(f, import.meta.url)), "utf8");
  assert.doesNotMatch(here("app.js"), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function/);
  assert.doesNotMatch(here("index.html"), /<script>[^<]|\son[a-z]+=/i);
  assert.match(here("index.html"), /<script src="app\.js"><\/script>/);
});

test("dashboard: arguments, each refused with the reason", () => {
  assert.deepEqual(parseArgs([], { AUDIT_DB: "/x.db" }), { db: "/x.db", port: 13490, user: null, all: false });
  assert.deepEqual(parseArgs(["--port", "0", "--user", "dev"], {}).port, 0);
  for (const [args, why] of [
    [["--port", "70000"], /--port must be 0-65535/],
    [["--db"], /--db needs a value/],
    [["--user", "--all"], /--user needs a value/],
    [["--all", "--user", "dev"], /--user NAME or --all, not both/],
    [["--open"], /unknown argument --open/],
  ]) {
    assert.throws(() => parseArgs(args, {}), why, JSON.stringify(args));
  }
});
