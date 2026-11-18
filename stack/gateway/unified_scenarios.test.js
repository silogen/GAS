// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Scenario suite for the UNIFIED gateway (option 3) — the same per-turn,
// revocation, envelope, and escalation behaviors the two-process connector is
// tested for (test/scenarios.test.js), but driven through the daemon's real
// entry points: classifyRequest (inference plane) + runTool (tool plane), with
// the in-memory turn seam. AXIS is faked (an injected exec) so these verify the
// ORCHESTRATION; real-AXIS enforcement is covered by the Halo e2e.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { selectPolicyForLease, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { LEASE_OP, LEASE_STATE } from "../shared/lease_authority.js";
import { startFakeAnthropic } from "../shared/testing/fake_anthropic.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

async function withGateway(fn) {
  const dir = await mkdtemp(join(tmpdir(), "uni-scn-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-scn",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await fn({ gw, env, dir });
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
}

// ── per-turn: a new user prompt gets its own lease + envelope + policy ──
test("unified: classify mints the turn child before tools; runTool reuses it", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("investigate the logs"));
    const child = gw.identity.lineage.lease_id;
    const root = gw.identity.lineage.campaign_id;
    assert.ok(child);
    assert.notEqual(child, root);
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const row = db.prepare("SELECT parent_lease_id, envelope FROM leases WHERE lease_id = ?").get(child);
    db.close();
    assert.equal(row.parent_lease_id, root);
    assert.equal(row.envelope, "ReadOnly");
    const a = await gw.runTool("ls");
    assert.equal(a.event.lease_id, child);
    const b = await gw.runTool("cat file");
    assert.equal(b.event.lease_id, child);
  });
});

test("unified: two prompts -> two child leases with two distinct policies", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    const a = await gw.runTool("ls -la");
    assert.equal(a.event.envelope, "ReadOnly");
    const leaseA = a.event.lease_id;
    assert.equal(a.event.policy_digest, verifyEnvelopePolicyDigest("ReadOnly", env).actual);

    await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    const b = await gw.runTool("pytest -q");
    assert.equal(b.event.envelope, "ExecuteLocal");
    assert.notEqual(b.event.lease_id, leaseA);
    // The shipped catalog grants Testing the rocm capability: ExecuteLocal composed with it.
    assert.equal(b.event.policy_digest, selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["rocm"] }, env).policyDigest);
    assert.notEqual(a.event.policy_digest, b.event.policy_digest);

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const root = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").get();
    const kids = db.prepare("SELECT envelope FROM leases WHERE parent_lease_id = ?").all(root.lease_id);
    assert.deepEqual(kids.map((k) => k.envelope).sort(), ["ExecuteLocal", "ReadOnly"]);
    db.close();
  });
});

// ── Claude Code 2.1.317: its reminders as a system message after the user's ──
test("unified: a prompt followed by Claude Code's system reminder is classified; its tool results are not", async () => {
  const reminder = { role: "system", content: [{ type: "text", text: "# Environment\nPrimary working directory: /w" }] };
  await withGateway(async ({ gw, env }) => {
    const messages = [{ role: "user", content: [{ type: "text", text: "investigate the logs" }] }];
    assert.equal((await gw.classifyRequest({ messages: [...messages, reminder] })).classified, true);
    messages.push(
      { role: "assistant", content: [{ type: "tool_use", id: "toolu_1", name: "mcp__axis__run", input: { command: "ls" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "ok" }] },
    );
    assert.equal((await gw.classifyRequest({ messages: [...messages, reminder] })).classified, false);
    messages.push(
      { role: "assistant", content: [{ type: "text", text: "Done." }] },
      { role: "user", content: [{ type: "text", text: "run the pytest suite and build the project" }] },
    );
    assert.equal((await gw.classifyRequest({ messages: [...messages, reminder] })).classified, true);
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db.prepare("SELECT json_extract(data,'$.envelope') e FROM events WHERE event='llm.turn_classified' ORDER BY id").all();
    db.close();
    assert.deepEqual(rows.map((r) => r.e), ["ReadOnly", "ExecuteLocal"]);
  });
});

test("unified: multiple tool calls in one turn reuse the SAME child (mint once per turn)", async () => {
  await withGateway(async ({ gw }) => {
    await gw.classifyRequest(newTurn("investigate the logs"));
    const a = await gw.runTool("ls");
    const b = await gw.runTool("cat file");
    assert.equal(a.event.lease_id, b.event.lease_id);
    assert.equal(a.event.envelope, "ReadOnly");
  });
});

// ── a harness's retry: the same prompt re-sent through the model path ──
test("unified: the same prompt sent twice mints one turn lease; another prompt mints the next", async () => {
  const api = await startFakeAnthropic();
  const dir = await mkdtemp(join(tmpdir(), "uni-scn-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-scn-retry",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: api.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const post = async (text) => {
    const res = await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", max_tokens: 16, system: "agent", messages: [{ role: "user", content: text }] }),
    });
    await res.text();
    return res.status;
  };
  try {
    assert.equal(await post("run the pytest suite and build the project"), 200);
    const first = gw.identity.turnLeaseId;
    assert.equal(await post("run the pytest suite and build the project"), 200);
    assert.equal(gw.identity.turnLeaseId, first, "the retry keeps the turn's lease");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const root = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").get().lease_id;
    const turnLeases = () => db.prepare("SELECT lease_id, envelope FROM leases WHERE parent_lease_id = ?").all(root);
    const events = (e) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(e).map((r) => JSON.parse(r.data));
    try {
      assert.deepEqual(turnLeases(), [{ lease_id: first, envelope: "ExecuteLocal" }]);
      assert.equal(events("llm.turn_classified").length, 1);
      const requests = events("llm.request");
      assert.deepEqual(requests.map((r) => [r.lease_id, r.request.retry_of_turn]), [[first, undefined], [first, 0]]);

      assert.equal(await post("investigate the logs"), 200);
      assert.equal(turnLeases().length, 2);
      assert.equal(events("llm.turn_classified").length, 2);
    } finally {
      db.close();
    }
  } finally {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await api.close();
    await rm(dir, { recursive: true, force: true });
  }
});

// ── revocation cascade ──
test("unified: revoking the root refuses the next governed tool call (lease_revoked)", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("run the build"));
    const ok = await gw.runTool("echo before");
    assert.equal(ok.ran, true);
    const root = gw.identity.lineage.campaign_id;
    const rev = gw.sink.applyLeaseCommand({ command_id: "rev", op: LEASE_OP.revoke, lease_id: root });
    assert.equal(rev.lease.state, LEASE_STATE.DRAINING);
    // next turn under the revoked root: the child mint is held, call refused
    await gw.classifyRequest(newTurn("run another build"));
    const blocked = await gw.runTool("echo after");
    assert.equal(blocked.ran, false);
    assert.equal(blocked.event.decision, "block");
    assert.equal(blocked.event.admission.reason, "lease_revoked");
  });
});

// ── escalation: require_approval is held (runs narrowest), not auto-granted ──
test("unified: a Remediation turn is HELD (ReadOnly), no WriteCapable child auto-minted", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("apply the fix and patch the production file"));
    const out = await gw.runTool("echo attempt");
    // held -> acts under the narrowest (ReadOnly) policy, not WriteCapable
    assert.equal(out.event.envelope, "ReadOnly");
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const wc = db.prepare("SELECT COUNT(*) n FROM leases WHERE envelope='WriteCapable'").get();
    assert.equal(wc.n, 0);
    db.close();
  });
});

// ── a session's later edit requests: Claude Code's reminders are not the developer's words ──
test("unified: each edit request in a Claude Code session is classified on the developer's words, not the reminders beside them", async () => {
  const reminder = (text) => ({ type: "text", text: `<system-reminder>\n${text}\n</system-reminder>` });
  const claudeMd = reminder(
    "As you answer the user's questions, you can use the following context:\n# claudeMd\n" +
      "Contents of /work/CLAUDE.md (project instructions, checked into the codebase):\n" +
      "Read the README and look at docs/ first. Inspect the logs, review the diff and analyse each failure.\n" +
      "IMPORTANT: this context may or may not be relevant to your tasks.",
  );
  const modified = reminder(
    "Note: /work/src/pricing.py was modified, either by the user or by a linter. Here are the relevant changes:\n     1\tPRICES = {}",
  );
  const asks = [
    "add the comment # prices in EUR above PRICES in src/pricing.py",
    "Fix src/pricing.py: patch it to add a 10% discount",
    "The tests fail. Apply a fix and patch src/pricing.py",
    "edit .envrc to export FOO=1",
  ];
  await withGateway(async ({ gw, env }) => {
    const messages = [{ role: "user", content: [claudeMd, { type: "text", text: "The test suite is failing; fix it." }] }];
    await gw.classifyRequest({ messages });
    for (const [i, ask] of asks.entries()) {
      messages.push(
        { role: "assistant", content: [{ type: "tool_use", id: `toolu_${i}`, name: "mcp__axis__run", input: { command: "ls" } }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: `toolu_${i}`, content: "ok" }] },
        { role: "assistant", content: [{ type: "text", text: "Done." }] },
        { role: "user", content: [i % 2 ? claudeMd : modified, { type: "text", text: ask }] },
      );
      assert.equal((await gw.classifyRequest({ messages })).classified, true, ask);
    }
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db
      .prepare("SELECT json_extract(data,'$.category') c, json_extract(data,'$.approval') a FROM events WHERE event='llm.turn_classified' ORDER BY id")
      .all();
    db.close();
    assert.deepEqual(
      rows.slice(1).map((r) => [r.c, r.a]),
      asks.map(() => ["Remediation", "require_approval"]),
      "each edit request is held for approval, not narrowed to ReadOnly",
    );
  });
});

// ── classification recorded on the ledger for audit (even though read is in-memory) ──
test("unified: each classified turn is also written as an llm.turn_classified audit row", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("investigate the logs"));
    await gw.runTool("ls");
    await gw.classifyRequest(newTurn("run the tests"));
    await gw.runTool("pytest");
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db.prepare("SELECT json_extract(data,'$.envelope') e FROM events WHERE event='llm.turn_classified' ORDER BY id").all();
    db.close();
    assert.deepEqual(rows.map((r) => r.e), ["ReadOnly", "ExecuteLocal"]);
  });
});

// ── legacy / no classification: tool call stays on the root (backward compatible) ──
test("unified: classify mints catalog children under the turn; Testing capped on a ReadOnly turn", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("investigate the logs"));
    const turn = gw.identity.turnLeaseId;
    assert.ok(turn);
    const minted = (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
    assert.equal(minted.every((a) => a.lease_id), true);
    assert.ok(minted.some((a) => a.label === "Investigation"));
    assert.equal(minted.some((a) => a.label === "Testing"), false);
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const kids = db.prepare("SELECT envelope FROM leases WHERE parent_lease_id = ?").all(turn);
    db.close();
    assert.ok(kids.every((k) => k.envelope === "ReadOnly"));
  });
});

test("unified: omitted authority stays on the turn envelope, not the narrowest child", async () => {
  await withGateway(async ({ gw }) => {
    await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    const turn = gw.identity.turnLeaseId;
    const out = await gw.runTool("pytest -q");
    assert.equal(out.event.lease_id, turn);
    assert.equal(out.event.envelope, "ExecuteLocal");
  });
});

test("unified: a tool call with no classified turn stays on the root (no envelope)", async () => {
  await withGateway(async ({ gw }) => {
    const out = await gw.runTool("echo hi");
    assert.equal(out.ran, true);
    assert.equal(out.event.envelope, undefined);
  });
});
