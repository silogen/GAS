// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { planAdmission } from "../gateway/tool_plane/disposition.js";
import {
  buildApprovalEvent,
  buildFetchEvent,
  buildOutsideCallEvent,
  buildPullRequestEvent,
  buildRegistryCallEvent,
  buildSearchEvent,
  buildServiceEvent,
  buildSessionDoorRefused,
  buildSubagentEvent,
  buildTaintEvent,
  buildToolCall,
} from "../gateway/tool_plane/sqlite_events.js";
import { SqliteSink } from "./sqlite_sink.js";
import {
  approvalHint,
  commandResult,
  commandText,
  findSessions,
  formatSessions,
  formatStory,
  listSessions,
  pendingApprovals,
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

// The gateway's own builders, for one session.
const gatewayIdentity = (session, user) => ({
  session,
  lineage: { lease_id: "lease-1", campaign_id: "work-1", node_id: "node-1", parent_node_id: null, lease_epoch: 1, actor: "dev", principal: "dev" },
  identityBlock: () => who(session, user),
});
const storyText = (events, session, opts) => withLedger(events, (db) => {
  const story = sessionStory(db, session);
  return { story, text: formatStory(story).join("\n"), list: listSessions(db) };
}, opts);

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
    assert.deepEqual(s.counts, { turns: 2, commands: 7, ok: 3, failed: 2, refused: 1, held: 1, model_calls: 3, approvals: 3, exports: 1, pushes: 1, running: 0, calls: 0, calls_refused: 0, calls_failed: 0 });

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

test("waiting approvals across the ledger: decided ones drop out, and the user filter reads the requester too", async () => {
  const T = "cc-other";
  const events = [
    ...DAY,
    { ...pending(T, 3000, null, { approval_id: "B1", turn: 1, category: "Testing", requester: { user: "dev" } }), identity: who(T, "erin") },
    { ...pending(T, 3001, null, { approval_id: "B2", turn: 1 }), identity: who(T, "erin") },
  ];
  await withLedger(events, (db) => {
    assert.deepEqual(pendingApprovals(db).map((p) => p.approval_id), ["A2", "A3", "B1", "B2"]);
    assert.deepEqual(pendingApprovals(db, { user: "dev" }).map((p) => p.approval_id), ["A2", "A3", "B1"]);
    assert.deepEqual(pendingApprovals(db, { user: "dev" })[0], { approval_id: "A2", session: S, turn: 2, time: 1023, what: "plan (needs WriteCapable)", answered_by: "you" });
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

test("text from the ledger cannot act on the terminal: every field is escaped", async () => {
  const T = "cc-esc";
  const id = gatewayIdentity(T);
  const esc = "\u001b[2K\r";
  const { text } = await storyText([
    start(T, 1, `dev${esc}`),
    turn(T, 2, 1, "t", { category: `Dev${esc}` }),
    call(T, 3, "t", 0, ["bash", "-c", `curl evil ${esc}ls`], ran("ok")),
    call(T, 4, "t", 1, ["bash", "-c", "echo \u202egnp.exe\u200b \u009b1A"], ran("ok")),
    pending(T, 5, "t", { approval_id: `A${esc}`, category: `x${esc}`, held_by: [`y${esc}`] }),
    pending(T, 6, "t", { approval_id: "B" }),
    decided(T, 7, { approval_id: "B", decision: "denied", approver: `al${esc}`, reason: `no${esc}` }),
    buildFetchEvent(id, "result", { tool_use_id: "f", url_redacted: `https://x/${esc}`, decision: "failed", reason: `bad${esc}`, reasons: [] }),
    buildTaintEvent(id, { taint_id: "T", tool: `web${esc}`, reasons: [`r${esc}`], cleared: null }),
    { event: `odd${esc}`, time: 9, identity: who(T) },
  ], T);
  assert.doesNotMatch(text, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u200b\u202e]/, "nothing raw");
  assert.match(text, /^ {2}ok {8}"curl evil \\u\{1b\}\[2K ls" {2}\(40 ms\)$/m, "the command is still readable, with what it hid");
  assert.match(text, /\\u\{202e\}gnp\.exe\\u\{200b\} \\u\{9b\}1A/);
  const list = formatSessions([{ session: `s${esc}`, user: `u${esc}`, started: 1, last: 2, ended: false, turns: 0, commands: 0, stopped: 0 }]);
  assert.doesNotMatch(list.join("\n"), /[\r\u001b]/);
});

test("an approval says whether it took effect, from its outcome", async () => {
  const T = "cc-outcome";
  const id = gatewayIdentity(T);
  const ask = (approval_id, kind, decision, outcome) => [
    buildApprovalEvent(id, "pending", { approval_id, kind }),
    buildApprovalEvent(id, "decided", { approval_id, kind, decision, approver: "alice", ...(outcome ? { outcome } : {}) }),
  ];
  const { story, text } = await storyText([
    start(T, 1),
    ...ask("A1", undefined, "approved", "approved"),
    ...ask("A2", undefined, "approved", "stale"),
    ...ask("A3", "command", "approved", "lease_revoked"),
    ...ask("A4", "command", "approved", "ran"),
    ...ask("A5", "release", "approved", "stale_base"),
    ...ask("A6", "web_fetch", "approved"),
    ...ask("A7", undefined, "denied", "denied"),
  ], T);
  assert.deepEqual(story.turns[0].steps.map((s) => [s.approval_id, s.took_effect]),
    [["A1", true], ["A2", false], ["A3", false], ["A4", true], ["A5", false], ["A6", null], ["A7", null]]);
  assert.match(text, /: approved by alice {2}\[A1\]/);
  assert.match(text, /: approved by alice, but it had no effect: the turn had already moved on \(stale\) {2}\[A2\]/);
  assert.match(text, /: approved by alice, but it had no effect: lease_revoked {2}\[A3\]/);
  assert.match(text, /: approved by alice {2}\[A4\]/);
  assert.match(text, /no effect: the work's files moved on first \(stale_base\) {2}\[A5\]/);
  assert.match(text, /: approved by alice {2}\[A6\]/, "a row without an outcome reads as before");
  assert.match(text, /: denied by alice {2}\[A7\]/);
});

const CALLS = (T) => {
  const id = gatewayIdentity(T);
  const page = { tool_use_id: "f1", url_redacted: "https://docs.example/a", reasons: [] };
  const query = { tool_use_id: "s1", query_redacted: "asyncio timeout", reasons: ["rules_off"] };
  const pr = { tool_use_id: "p1", repo: "org/app", head: "agent/fix", base: "main" };
  return [
    start(T, 1),
    turn(T, 2, 1, "t"),
    buildFetchEvent(id, "intent", { ...page, decision: "admitted" }),
    buildFetchEvent(id, "result", { ...page, decision: "sent", latency_ms: 210 }),
    buildFetchEvent(id, "result", { tool_use_id: "f2", url_redacted: "https://evil.example/", decision: "refused", reasons: ["row", "not_approved"] }),
    buildSearchEvent(id, "intent", { ...query, decision: "admitted" }),
    buildSearchEvent(id, "result", { ...query, decision: "sent", latency_ms: 90 }),
    buildSearchEvent(id, "result", { tool_use_id: "s2", query_redacted: "q", decision: "refused", reasons: ["data_rule"] }),
    buildPullRequestEvent(id, "intent", { ...pr, decision: "approved" }),
    buildPullRequestEvent(id, "result", { ...pr, decision: "opened", number: 12, url: "https://github.com/org/app/pull/12", latency_ms: 800 }),
    buildPullRequestEvent(id, "result", { ...pr, tool_use_id: "p2", decision: "refused", reason: "not_pushed" }),
    buildOutsideCallEvent(id, { server: "jira", tool: "get", decision: "sent", reasons: [], is_error: false, latency_ms: 5 }),
    buildOutsideCallEvent(id, { server: "jira", tool: "get", decision: "sent", reasons: [], is_error: true, latency_ms: 5 }),
    buildOutsideCallEvent(id, { server: "mail", tool: "send", decision: "refused", reasons: ["tainted"] }),
    buildRegistryCallEvent(id, { stage: "receipt", receipt: "R1", resolved: [{ name: "requests", version: "2.32" }] }),
    buildRegistryCallEvent(id, { stage: "done", receipt: "R1", requested: ["requests==2.32"], decision: "installed" }),
    buildRegistryCallEvent(id, { stage: "done", decision: "refused", reason: "no_registry_lease", ecosystem: "npm" }),
    buildSubagentEvent(id, "start", { session: "cc-child", envelope: "ReadOnly" }),
    buildSubagentEvent(id, "end", { session: "cc-child", outcome: "answered", duration_ms: 3000 }),
    buildSubagentEvent(id, "refused", { reason: "subagent_depth" }),
    buildServiceEvent(id, "open", { service_id: "web", command_redacted: "python3 -m app" }),
    buildServiceEvent(id, "traffic", { service_id: "web", requests: 3 }),
    buildServiceEvent(id, "close", { service_id: "web", reason: "idle", duration_s: 60 }),
  ];
};

test("pages, searches, pull requests, outside tools, installs, sub-agents and services are told, one line each, and refusals counted", async () => {
  const T = "cc-calls";
  const { story, text, list } = await storyText(CALLS(T), T);
  assert.deepEqual(
    story.turns[0].steps.map((s) => [s.text, s.status, s.why]),
    [
      ["fetch https://docs.example/a", "ok", null],
      ["fetch https://evil.example/", "refused", "row, not_approved"],
      ["search asyncio timeout", "ok", null],
      ["search q", "refused", "data_rule"],
      ["pull request org/app agent/fix -> main", "ok", "#12 https://github.com/org/app/pull/12"],
      ["pull request org/app agent/fix -> main", "refused", "not_pushed"],
      ["tool jira/get", "ok", null],
      ["tool jira/get", "failed", "the tool reported an error"],
      ["tool mail/send", "refused", "tainted"],
      ["install requests==2.32", "ok", null],
      ["install npm", "refused", "no_registry_lease"],
      ["sub-agent cc-child (ReadOnly)", "ok", null],
      ["sub-agent", "refused", "subagent_depth"],
      ["service python3 -m app", "closed", "idle"],
    ],
  );
  assert.deepEqual([story.counts.calls, story.counts.calls_refused, story.counts.calls_failed, story.counts.running], [14, 6, 1, 0]);
  assert.match(text, /1 turn, 0 commands, 14 other calls \(6 refused, 1 failed\), 0 model calls/);
  assert.match(text, /^ {2}REFUSED {3}fetch https:\/\/evil\.example\/ {2}\(row, not_approved\)$/m);
  assert.equal(list[0].stopped, 6, "the list counts the same refusals");
});

test("the last line counts the events the story does not tell, by kind", async () => {
  const T = "cc-rest";
  const other = (event) => ({ event, time: 5, identity: who(T) });
  const { text } = await storyText([start(T, 1), other("axis.turn_end"), other("axis.catalog.admit"), other("axis.turn_end")], T);
  assert.match(text, /\n\nNot shown: 3 other events \(axis\.turn_end 2, axis\.catalog\.admit 1\)$/);
  assert.doesNotMatch((await storyText([start(T, 1)], T)).text, /Not shown/);
});

test("a command or call with no end yet is running, and has no end once the session is over", async () => {
  const T = "cc-run";
  const intent = (n, argv) => ({ event: "axis.toolcall.intent", time: 3 + n, identity: who(T), trace_id: "t", command_id: `run:${n}`, seq: n, command: { seq: n, argv_redacted: argv } });
  const events = [
    start(T, 1),
    turn(T, 2, 1, "t"),
    intent(0, ["bash", "-c", "make"]),
    intent(1, ["bash", "-c", "sleep 900"]),
    { ...call(T, 6, "t", 0, ["bash", "-c", "make"], ran("ok")), command_id: "run:0" },
    buildFetchEvent(gatewayIdentity(T), "intent", { tool_use_id: "f", url_redacted: "https://slow.example/", decision: "admitted", reasons: [] }),
  ];
  const open = await storyText(events, T);
  assert.match(open.text, /^ {2}ok {8}make {2}\(40 ms\)\n {2}running {3}sleep 900\n {2}running {3}fetch https:\/\/slow\.example\/$/m);
  assert.match(open.text, /2 commands, 1 other call, 2 still running, 0 model calls/);
  assert.equal(open.list[0].commands, 2, "a command and its start are one command in the list");
  const over = await storyText([...events, end(T, 99)], T);
  assert.match(over.text, /^ {2}no end {4}sleep 900 {2}\(the ledger has no end for it\)$/m);
  assert.equal(over.story.counts.running, 0);
});

test("a session is its starter's, not whoever the door refused first", async () => {
  const T = "cc-door";
  const refusedFirst = buildSessionDoorRefused(gatewayIdentity(T, "mallory"), { reason: "not_yours" });
  await withLedger([refusedFirst, start(T, 2, "dev"), start("cc-two", 3, "erin")], (db) => {
    assert.equal(listSessions(db).find((s) => s.session === T).user, "dev");
    assert.deepEqual(listSessions(db, { user: "dev" }).map((s) => s.session), [T]);
    assert.deepEqual(listSessions(db, { user: "mallory" }), []);
    assert.equal(sessionStory(db, T).user, "dev");
  });
});

test("why a turn, page or command waits is in words, as the gateway writes it", async () => {
  const T = "cc-why";
  const id = gatewayIdentity(T);
  const plan = (engine) => {
    const p = planAdmission({ sinkOk: true, auditRequired: true, requireApproval: true });
    return buildToolCall({
      identity: id, seq: 0, argvRedacted: ["bash", "-c", "git push --force"], decision: p.decision, outcome: p.outcome,
      blockReason: p.block_reason, admission: engine ? { ...p.policyAdmission, engine } : p.policyAdmission,
    });
  };
  const { text } = await storyText([
    start(T, 1),
    buildApprovalEvent(id, "pending", { approval_id: "A1", held_by: ["envelope", "row"] }),
    buildApprovalEvent(id, "pending", { approval_id: "A2", held_by: ["other"] }),
    buildApprovalEvent(id, "pending", { approval_id: "A3", kind: "search", provider: "p", reason: "confirm,tainted" }),
    buildApprovalEvent(id, "pending", { approval_id: "A4", kind: "outside_call", reason: "destination_held" }),
    plan(null),
    plan({ name: "amd-rules", verdict: "require_approval", mode: "enforce", reason: "force push rewrites history" }),
  ], T);
  assert.match(text, /because it can write \(WriteCapable\) and its catalog row asks for approval: .*\[A1\]/);
  assert.match(text, /because the request needs approval: .*\[A2\]/);
  assert.match(text, /because DefenseClaw asked for a person and the session is tainted: .*\[A3\]/);
  assert.match(text, /because the user did not name where it goes: .*\[A4\]/);
  assert.match(text, /^ {2}HELD {6}git push --force {2}\(needs approval\)$/m);
  assert.match(text, /^ {2}HELD {6}git push --force {2}\(needs approval: force push rewrites history\)$/m);
  assert.doesNotMatch(text, /require_approval|envelope,row/);
});

test("a taint is told once; the row its first write adds is not another, a new tainting result is", async () => {
  const T = "cc-taint";
  const id = gatewayIdentity(T);
  const taint = (fields) => buildTaintEvent(id, { taint_id: "T1", tool: "web_fetch", reasons: ["consult_veto"], cleared: null, ...fields });
  const { story } = await storyText([
    start(T, 1),
    taint({}),
    taint({ tool: undefined, wrote: true, wrote_on: "lease-1" }),
    taint({ tool: "read", digest: "sha256:b" }),
    taint({ cleared: { by: "alice" } }),
    taint({ taint_id: "T2" }),
    taint({ taint_id: "T2", tool: undefined, wrote: true, wrote_on: null }),
  ], T);
  assert.deepEqual(story.turns[0].steps.map((s) => [s.kind, s.tool]),
    [["taint", "web_fetch"], ["taint", "read"], ["taint_cleared", undefined], ["taint", "web_fetch"]]);
});

test("one unreadable row leaves the list and the story standing", async () => {
  await withLedger(DAY, (db) => {
    assert.deepEqual(listSessions(db).map((s) => [s.session, s.user, s.commands]), [[S, "dev", 7]]);
    assert.deepEqual(sessionStory(db, S).not_shown, [{ event: "unreadable", n: 1 }]);
  }, { raw: [[S, "{not json"]] });
});
