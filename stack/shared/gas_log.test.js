// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// scripts/gas_log.mjs, the command behind `gas log`: its arguments, what it
// prints from a ledger, and what it refuses.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { SqliteSink } from "./sqlite_sink.js";
import { parseArgs } from "../scripts/gas_log.mjs";

const CLI = fileURLToPath(new URL("../scripts/gas_log.mjs", import.meta.url));

function ledger(dir, events) {
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteSink({ dbPath });
  for (const e of events) sink.emit(e);
  sink.close();
  return dbPath;
}

function log(args, env = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...process.env, AUDIT_DB: "", ...env } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

const id = (session, user) => ({ session, user, user_source: "kernel" });
const EVENTS = [
  { event: "axis.session_start", time: 100, identity: id("cc-dev-1", "dev") },
  { event: "llm.turn_classified", time: 101, identity: id("cc-dev-1", "dev"), trace_id: "t", turn: 1, category: "Testing", envelope: "ExecuteLocal" },
  { event: "axis.toolcall", time: 102, identity: id("cc-dev-1", "dev"), trace_id: "t", command: { seq: 0, argv_redacted: ["bash", "-c", "pytest"] }, decision: "allow", outcome: "ok", result: { exit: 0, duration_ms: 5 } },
  { event: "axis.session_start", time: 200, identity: id("cc-erin-1", "erin") },
  { event: "axis.session_start", time: 300, identity: id("cc-dev-2", "dev") },
];

test("gas log: arguments, each refused with the reason", () => {
  assert.deepEqual(parseArgs([], { AUDIT_DB: "/x.db" }), { db: "/x.db", user: null, all: false, limit: 10, json: false, last: false, session: null });
  assert.equal(parseArgs(["--db", "a.db", "cc-1"], {}).session, "cc-1");
  for (const [args, why] of [
    [["--db"], /--db needs a value/],
    [["--user", "--all"], /--user needs a value/],
    [["--limit", "0"], /--limit must be a whole number above 0/],
    [["--limit", "x"], /--limit must be a whole number above 0/],
    [["--bogus"], /unknown option --bogus/],
    [["a", "b"], /one SESSION \(b is extra\)/],
    [["a", "--last"], /SESSION or --last, not both/],
    [["--all", "--user", "dev"], /--user NAME or --all, not both/],
  ]) {
    assert.throws(() => parseArgs(args, {}), why, JSON.stringify(args));
  }
});

test("gas log: your sessions, one by the start of its id, the newest with --last, and JSON", () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-log-"));
  try {
    const db = ledger(dir, EVENTS);
    const mine = log(["--db", db, "--user", "dev"]);
    assert.equal(mine.code, 0, mine.err);
    assert.match(mine.out, /^cc-dev-2 .*\n^cc-dev-1 /m);
    assert.doesNotMatch(mine.out, /cc-erin-1/);
    assert.match(mine.out, /\(ledger .*audit\.db, last written \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\)\n$/);
    assert.match(log(["--db", db, "--all"]).out, /cc-erin-1/);

    const one = log(["--db", db, "cc-dev-1"]);
    assert.equal(one.code, 0, one.err);
    assert.match(one.out, /^Turn 1 .* Testing \(ExecuteLocal\)$/m);
    assert.match(one.out, /^ {2}ok {8}pytest {2}\(5 ms\)$/m);

    assert.match(log(["--db", db, "--user", "dev", "--last"]).out, /^Session cc-dev-2, dev$/m);
    const json = JSON.parse(log(["--db", db, "--json", "cc-dev-1"]).out);
    assert.equal(json.counts.commands, 1);

    const nobody = log(["--db", db, "--user", "zed"]);
    assert.match(nobody.out, /No sessions of zed in this ledger yet; gas log --all shows everyone's/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("gas log: an unknown or ambiguous session, and a ledger it cannot read, are refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-log-"));
  try {
    const db = ledger(dir, EVENTS);
    const none = log(["--db", db, "cc-zzz"]);
    assert.equal(none.code, 2);
    assert.match(none.err, /no session starts with cc-zzz/);
    const many = log(["--db", db, "cc-dev"]);
    assert.equal(many.code, 2);
    assert.match(many.err, /cc-dev could be any of cc-dev-2, cc-dev-1: give more of the id/);
    const last = log(["--db", db, "--user", "zed", "--last"]);
    assert.equal(last.code, 2);
    assert.match(last.err, /no session of zed in .*; --all shows everyone's/);
    const missing = log(["--db", join(dir, "missing.db")]);
    assert.equal(missing.code, 1);
    assert.match(missing.err, /cannot read the ledger at .*missing\.db/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("gas log: a gas-audit snapshot says when it was taken, and that it lags", () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-log-"));
  try {
    const db = ledger(dir, EVENTS);
    const w = new Database(db);
    w.exec("CREATE TABLE IF NOT EXISTS ledger_meta (key TEXT PRIMARY KEY, value TEXT)");
    w.prepare("INSERT OR REPLACE INTO ledger_meta (key, value) VALUES ('snapshot_at', ?)").run(String(Date.UTC(2026, 11, 16, 10, 0, 0) / 1000));
    w.close();
    const r = log(["--db", db, "--all"]);
    assert.match(r.out, /\(snapshot .*audit\.db, taken 2026-12-16 \d\d:00:00; the broker refreshes it after its checkpoints \(every 15 minutes by default\) and when the session stops\)/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("gas log: a damaged file, or one with no events, is refused in a line, not a stack trace; an unreadable row is not fatal", () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-log-"));
  try {
    const garbage = join(dir, "garbage.db");
    writeFileSync(garbage, "this is not a database, and is longer than a header ".repeat(40));
    const empty = join(dir, "empty.db");
    new Database(empty).exec("CREATE TABLE other (x)").close();
    for (const [db, why] of [[garbage, /not a database/], [empty, /no such table: events/]]) {
      for (const args of [["--all"], ["--last", "--all"], ["cc-dev-1"]]) {
        const r = log(["--db", db, ...args]);
        assert.equal(r.code, 1, args.join(" "));
        assert.match(r.err, /^gas log: cannot read the ledger at .*\.db \(.*\)\n$/);
        assert.match(r.err, why);
        assert.equal(r.out, "");
      }
    }
    const db = ledger(dir, EVENTS);
    const w = new Database(db);
    w.prepare("INSERT INTO events (time, event, session, data) VALUES (1, 'axis.toolcall', 'cc-dev-1', '{cut')").run();
    w.close();
    const list = log(["--db", db, "--user", "dev"]);
    assert.equal(list.code, 0, list.err);
    assert.match(list.out, /^cc-dev-1 /m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("gas log: neither the lines, the messages nor the JSON pass a terminal escape on", () => {
  const dir = mkdtempSync(join(tmpdir(), "gas-log-"));
  try {
    const argv = ["bash", "-c", "ls \u009b2K\u202e\u001b[1A \u{e0041}"];
    const db = ledger(dir, [
      ...EVENTS,
      { event: "axis.session_start", time: 400, identity: id("cc-x\u001b[1A1", "dev") },
      { event: "axis.session_start", time: 401, identity: id("cc-x\u001b[1A2", "dev") },
      { event: "axis.toolcall", time: 402, identity: id("cc-dev-1", "dev"), command: { seq: 1, argv_redacted: argv }, decision: "allow", outcome: "ok" },
    ]);
    const raw = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u202e\u{e0041}]/u;
    for (const args of [["--all"], ["cc-dev-1"], ["cc-x"], ["--json", "cc-dev-1"]]) {
      const r = log(["--db", db, ...args]);
      assert.doesNotMatch(r.out + r.err, raw, args.join(" "));
    }
    const story = JSON.parse(log(["--db", db, "--json", "cc-dev-1"]).out);
    assert.equal(story.turns.at(-1).steps.at(-1).command, argv[2], "the JSON still says exactly what the ledger does");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
