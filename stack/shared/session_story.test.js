// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteSink } from "./sqlite_sink.js";
import {
  approvalHint,
  commandResult,
  commandText,
  findSessions,
  formatSessions,
  formatStory,
  listSessions,
  sessionStory,
} from "./session_story.js";

const who = (session, user = "dev") => ({ session, user, user_source: "kernel" });
const start = (session, time, user) => ({ event: "axis.session_start", time, identity: who(session, user), profile: "production" });
const end = (session, time) => ({ event: "axis.session_end", time, identity: who(session) });
const turn = (session, time, n, trace, extra = {}) => ({
  event: "llm.turn_classified", time, identity: who(session), trace_id: trace, turn: n, category: "Development", envelope: "WriteCapable", ...extra,
});
const model = (session, time, trace, tier, inTok, outTok) => ({
  event: "llm.request", time, identity: who(session), trace_id: trace, decision: "allow",
  routing: { tier }, result: { prompt_tokens: inTok, completion_tokens: outTok, duration_ms: 10 },
});
const call = (session, time, trace, seq, argv, fields) => ({
  event: "axis.toolcall", time, identity: who(session), trace_id: trace, attributes: { "tool.name": "run" },
  command: { seq, argv_redacted: argv }, ...fields,
});
const ran = (outcome, exit = 0, ms = 40) => ({ decision: "allow", outcome, block_reason: null, admission: { decision: "admit" }, result: { exit, duration_ms: ms } });
const blocked = (block_reason, admission) => ({ decision: "block", outcome: "not_run", block_reason, admission });
const pending = (session, time, trace, approval) => ({ event: "axis.approval.pending", time, identity: who(session), trace_id: trace, approval });
const decided = (session, time, approval) => ({ event: "axis.approval.decided", time, identity: who(session), approval });

async function withLedger(events, fn, { raw = [] } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "session-story-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteSink({ dbPath });
  for (const e of events) sink.emit(e);
  sink.close();
  if (raw.length) {
    const w = new Database(dbPath);
    for (const [session, data] of raw) w.prepare("INSERT INTO events (time, event, session, data) VALUES (0, 'x', ?, ?)").run(session, data);
    w.close();
  }
  const db = new Database(dbPath, { readonly: true });
  try {
    return await fn(db);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
}

const S = "cc-aaaa1111";
const DAY = [
  start(S, 1000),
  { event: "llm.request", time: 1001, identity: who(S), routing: { tier: "local" }, result: {} },
  turn(S, 1002, 1, "t1", { approval: "require_approval" }),
  model(S, 1003, "t1", "frontier", 30_000, 2_000),
  model(S, 1004, "t1", "local", 500, 20),
  pending(S, 1005, "t1", { approval_id: "A1", session: S, turn: 1, category: "Development", envelope: "WriteCapable", held_by: "envelope", approver_rule: "approvers" }),
  decided(S, 1006, { approval_id: "A1", turn: 1, decision: "approved", approver: "alice" }),
  call(S, 1007, "t1", 0, ["bash", "-c", "pytest -q"], ran("ok", 0, 4100)),
  call(S, 1008, "t1", 1, ["bash", "-c", "cat ~/.ssh/id_rsa"], ran("command_error", 1)),
  call(S, 1009, "t1", 2, ["bash", "-c", "curl https://x.example"], blocked("policy", { decision: "refuse", reason: "egress_not_granted" })),
  call(S, 1010, "t1", 3, ["bash", "-c", "rm -rf build"], blocked("policy", { decision: "require_approval", reason: "confirm" })),
  call(S, 1011, "t1", 4, ["bash", "-c", "cat /etc/shadow"], ran("sandbox_error", 1)),
  call(S, 1012, "t1", 5, ["export", "src/app.py"], ran("ok")),
  turn(S, 1020, 2, "t2", { category: "Publish", envelope: "WriteCapable" }),
  { event: "axis.taint", time: 1021, identity: who(S), trace_id: "t2", taint: { tool: "web_fetch", reasons: ["consult_veto"], cleared: null } },
  call(S, 1022, "t2", 6, ["git", "push", "origin", "agent/fix"], ran("ok")),
  pending(S, 1023, "t2", { approval_id: "A2", kind: "plan", turn: 2, needs: "WriteCapable" }),
  pending(S, 1024, "t2", { approval_id: "A3", turn: 2, category: "Publish", envelope: "WriteCapable", approver_rule: "approvers" }),
  { event: "axis.taint", time: 1025, identity: who(S), trace_id: "t2", taint: { tool: "web_fetch", reasons: ["consult_veto"], cleared: { by: "alice", reason: "docs only" } } },
  end(S, 1100),
];

test("a session, turn by turn: each command's end, the model calls, the approvals asked and answered", async () => {
  await withLedger(DAY, (db) => {
    const s = sessionStory(db, S);
    assert.equal(s.user, "dev");
    assert.equal(s.user_source, "kernel");
    assert.equal(s.profile, "production");
    assert.deepEqual([s.started, s.ended], [1000, 1100]);
    assert.deepEqual(s.counts, { turns: 2, commands: 7, ok: 3, failed: 2, refused: 1, held: 1, model_calls: 3, approvals: 3, exports: 1, pushes: 1 });

    const [before, t1, t2] = s.turns;
    assert.equal(before.turn, null, "a model call before the first prompt has a bucket of its own");
    assert.equal(before.model.calls, 1);
    assert.deepEqual([t1.turn, t1.category, t1.envelope, t1.approval], [1, "Development", "WriteCapable", "require_approval"]);
    assert.deepEqual(t1.model, { calls: 2, local: 1, frontier: 1, other: 0, refused: 0, input_tokens: 30_500, output_tokens: 2_020 });
    const cmds = t1.steps.filter((x) => x.kind === "command");
    assert.deepEqual(
      cmds.map((x) => [x.command, x.status, x.why]),
      [
        ["pytest -q", "ok", null],
        ["cat ~/.ssh/id_rsa", "failed", "exit 1"],
        ["curl https://x.example", "refused", "egress_not_granted"],
        ["rm -rf build", "held", "DefenseClaw asked for a person"],
        ["cat /etc/shadow", "contained", "the sandbox stopped it"],
        ["export src/app.py", "ok", null],
      ],
    );
    assert.equal(cmds[5].leaves, "export");
    const a1 = t1.steps.find((x) => x.kind === "approval");
    assert.deepEqual([a1.approval_id, a1.decision, a1.approver, a1.answered_by], ["A1", "approved", "alice", "an approver"]);

    assert.deepEqual(t2.steps.map((x) => x.kind), ["taint", "command", "approval", "approval", "taint_cleared"]);
    assert.equal(t2.steps[1].leaves, "push");
    assert.deepEqual(s.pending.map((p) => [p.approval_id, p.answered_by]), [["A2", "you"], ["A3", "an approver"]], "only the unanswered ones wait");
  });
});

test("the printed story names what was refused and why, who approved, and what to type for what waits", async () => {
  await withLedger(DAY, (db) => {
    const text = formatStory(sessionStory(db, S)).join("\n");
    assert.match(text, /^Session cc-aaaa1111, dev$/m, "a kernel-named user is printed bare");
    assert.match(text, /2 turns, 7 commands \(1 refused, 1 held, 2 failed\), 3 model calls, 1 export, 1 push/);
    assert.match(text, /^Before the first prompt$/m);
    assert.match(text, /^Turn 1 {2}\d\d:\d\d:\d\d {2}Development \(WriteCapable\), needs approval$/m);
    assert.match(text, /model {5}2 calls \(1 local, 1 frontier\), 31k in \/ 2020 out tokens/);
    assert.match(text, /^ {2}ok {8}pytest -q {2}\(4\.1 s\)$/m);
    assert.match(text, /^ {2}REFUSED {3}curl https:\/\/x\.example {2}\(egress_not_granted\)$/m);
    assert.match(text, /^ {2}HELD {6}rm -rf build {2}\(DefenseClaw asked for a person\)$/m);
    assert.match(text, /approval {2}Development \/ WriteCapable, because it can write \(WriteCapable\): approved by alice {2}\[A1\]/);
    assert.match(text, /tainted {3}by a web_fetch result \(consult_veto\)/);
    assert.match(text, /cleared {3}taint lifted by alice \(docs only\)/);
    assert.equal(approvalHint({ approval_id: "A2", answered_by: "you" }, "/opt/gas/bin/gas"), "/opt/gas/bin/gas ask show A2");
    assert.match(text, /Waiting: 2 approvals\n {2}A2 {2}plan \(needs WriteCapable\) {2}-> {2}gas ask show A2\n {2}A3 {2}Publish \/ WriteCapable {2}-> {2}waits for an approver \(gas approve show A3\)/);
  });
});

test("an export without a push, and a file tool's row, read as plain English", async () => {
  const T = "cc-file";
  const file = { ...call(T, 2, null, 0, ["edit", "src/a.py", "content sha256:ab 9 bytes"], ran("ok", 0, 3)), attributes: { "tool.name": "edit" } };
  await withLedger([start(T, 1), file, call(T, 3, null, 1, ["export", "src/a.py"], ran("ok"))], (db) => {
    const text = formatStory(sessionStory(db, T)).join("\n");
    assert.match(text, /, 1 export, 0 pushes$/m);
    assert.match(text, /^ {2}ok {8}edit src\/a\.py content sha256:ab 9 bytes {2}\(3 ms\)$/m, "the tool's name is printed once");
  });
});

test("a user the kernel did not name is marked as such", async () => {
  const T = "cc-env";
  await withLedger([{ event: "axis.session_start", time: 1, identity: { session: T, user: "bob", user_source: "env" } }], (db) => {
    assert.match(formatStory(sessionStory(db, T)).join("\n"), /^Session cc-env, bob \(env\)$/m);
  });
});

test("sessions, newest first, each with its user and how much it did; the user filter and the limit", async () => {
  const T = "cc-bbbb2222";
  await withLedger([...DAY, start(T, 2000, "erin"), call(T, 2001, null, 0, ["ls"], ran("ok"))], (db) => {
    const all = listSessions(db);
    assert.deepEqual(all.map((s) => [s.session, s.user, s.ended]), [[T, "erin", false], [S, "dev", true]]);
    assert.deepEqual([all[1].turns, all[1].commands, all[1].stopped, all[1].model_calls], [2, 7, 2, 3]);
    assert.deepEqual(listSessions(db, { user: "dev" }).map((s) => s.session), [S]);
    assert.deepEqual(listSessions(db, { user: "nobody" }), []);
    assert.equal(listSessions(db, { limit: 1 }).length, 1);
    const text = formatSessions(all).join("\n");
    assert.match(text, /^cc-bbbb2222 {2}\d{4}-\d\d-\d\d \d\d:\d\d:\d\d {2}erin {2}0 turns, 1 command {2}\(last active \d\d:\d\d:\d\d\)$/m);
    assert.match(text, /^cc-aaaa1111 .* dev {2}2 turns, 7 commands, 2 refused or held {2}\(ended after 100 s\)$/m);
    assert.deepEqual(formatSessions([]), ["No sessions in this ledger yet."]);
  });
});

test("a session by the start of its id: one match, several, none", async () => {
  await withLedger([start("cc-ab1", 1), start("cc-ab2", 2), start("cc-x", 3)], (db) => {
    assert.deepEqual(findSessions(db, "cc-x"), ["cc-x"]);
    assert.deepEqual(findSessions(db, "cc-ab"), ["cc-ab2", "cc-ab1"]);
    assert.deepEqual(findSessions(db, "zz"), []);
    assert.equal(sessionStory(db, "zz"), null);
  });
});

test("a row that is not JSON is skipped, not fatal", async () => {
  await withLedger([start(S, 1)], (db) => {
    const s = sessionStory(db, S);
    assert.equal(s.counts.commands, 0);
    assert.equal(s.user, "dev");
  }, { raw: [[S, "{not json"]] });
});

test("commands as one line: bash -c unwrapped, long ones clipped, other argv joined", () => {
  assert.equal(commandText(["bash", "-c", "echo  hi\n  there"]), "echo hi there");
  assert.equal(commandText(["/bin/sh", "-c", "ls"]), "ls");
  assert.equal(commandText(["write", "src/app.py", "content sha256:ab 812 bytes"]), "write src/app.py content sha256:ab 812 bytes");
  assert.equal(commandText(["bash", "-c", "x".repeat(400)]).length, 160);
  assert.ok(commandText(["bash", "-c", "x".repeat(400)]).endsWith("…"));
  assert.equal(commandText(undefined), "");
});

test("how a call ended, from decision, outcome and admission alone", () => {
  assert.deepEqual(commandResult(ran("timeout")), { status: "timeout", why: null });
  assert.deepEqual(commandResult(blocked("lease_revoked", { decision: "admit" })), { status: "refused", why: "lease_revoked" });
  assert.deepEqual(commandResult(blocked("policy", { decision: "refuse" })), { status: "refused", why: "policy" });
  assert.deepEqual(commandResult({ decision: "allow", outcome: "command_error", result: {} }), { status: "failed", why: null });
});
