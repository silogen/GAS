// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The governed delegate tool through the unified gateway, over a subagent's
// life: delegation in turn, its limits and deadline, and what stops it (a
// timeout, a revoked turn, a cancelled call, the session closing). The rest
// is in delegate.test.js.

import { test } from "node:test";
import assert from "node:assert/strict";
import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { retireLeaseCone } from "./tool_plane/broker.js";
import { withdrawRow } from "../broker/row_withdrawal.js";
import { defaultCatalogPath, loadCatalogFile } from "../shared/catalog.js";
import { answerOf, conversation, until, withDelegation } from "./delegate_testing.js";

test("a subagent that does not answer in time is stopped and its work revoked", async () => {
  await withDelegation(
    async ({ gw, post, rows, lease }) => {
      await post(conversation("run the tests"));
      await gw.runTool("pytest -q");
      const out = await gw.delegate("run the tests WAIT");
      assert.equal(out.outcome, "timed_out");
      assert.equal(lease(out.lease).state, "DRAINING");
      assert.equal(rows("axis.subagent.end")[0].subagent.outcome, "timed_out");
    },
    { env: { GAS_DELEGATE_TIMEOUT_MS: "1500" } },
  );
});

test("revoking the turn stops the subagent it delegated to", async () => {
  await withDelegation(async ({ gw, post, rows }) => {
    await post(conversation("run the tests"));
    await gw.runTool("pytest -q");
    const turn = gw.identity.turnLeaseId;
    const pending = gw.delegate("run the tests WAIT");
    const deadline = Date.now() + 10_000;
    while (!rows("axis.subagent.start").length && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
    retireLeaseCone(gw.sink, turn);
    const out = await pending;
    assert.equal(out.outcome, "revoked");
    assert.equal(rows("axis.subagent.end")[0].subagent.outcome, "revoked");
  });
});

const withdrawTesting = (gw) =>
  withdrawRow(gw.sink, { label: "Testing", reason: "credential leak suspected", approver: "ops" }, { loaded: loadCatalogFile(defaultCatalogPath()) }).withdrawal;

test("withdrawing the catalog row stops the subagent running under it, and says so", async () => {
  await withDelegation(async ({ gw, post, rows, lease }) => {
    await post(conversation("run the tests"));
    await gw.runTool("pytest -q");
    const pending = gw.delegate("run the tests WAIT");
    await until(() => rows("axis.subagent.start").length);
    const { withdrawal_id } = withdrawTesting(gw);
    assert.equal(lease(rows("axis.subagent.start")[0].subagent.lease_id).state, "ACTIVE");
    const out = await pending;
    assert.equal(out.outcome, "revoked");
    assert.match(out.text, new RegExp(`an operator withdrew the catalog row Testing for every session \\(withdrawal ${withdrawal_id}\\)`));
  });
});

test("after a withdrawal every later turn that asks for the row is told so on each call, not only that its lease was revoked", async () => {
  await withDelegation(async ({ gw, post }) => {
    await post(conversation("run the tests"));
    assert.equal((await gw.runTool("pytest -q")).ran, true);
    const { withdrawal_id } = withdrawTesting(gw);
    const named = new RegExp(`\\(?Testing.*withdrawal ${withdrawal_id}`);
    const first = await gw.runTool("pytest -q");
    assert.deepEqual([first.ran, first.event.block_reason], [false, "row_withdrawn"]);
    assert.match(first.mcpText, named);
    for (const [i, text] of ["run the tests again", "now run the tests once more"].entries()) {
      await post({ messages: [{ role: "user", content: "run the tests" }, { role: "assistant", content: "ok" }, ...Array.from({ length: i }, () => [{ role: "user", content: "run the tests again" }, { role: "assistant", content: "ok" }]).flat(), { role: "user", content: text }] });
      for (let call = 0; call < 2; call += 1) {
        const out = await gw.runTool("pytest -q");
        assert.equal(out.ran, false);
        assert.match(out.mcpText, named, out.mcpText);
        assert.match(out.mcpText, /do not retry; tell the user/i, out.mcpText);
      }
      assert.deepEqual([gw.identity.held.state, gw.identity.held.withdrawal.withdrawal_id], ["row_withdrawn", withdrawal_id]);
    }
  });
});

test("the model reaches delegate through /mcp only when GAS_DELEGATE=on", async () => {
  const tools = async (port) => {
    const client = new Client({ name: "t", version: "0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
        requestInit: { headers: { Authorization: "Bearer parent-token" } },
      }),
    );
    try {
      return { client, names: (await client.listTools()).tools.map((t) => t.name).sort() };
    } catch (e) {
      await client.close();
      throw e;
    }
  };
  await withDelegation(async ({ port, post }) => {
    await post(conversation("run the tests"));
    const { client, names } = await tools(port);
    try {
      assert.deepEqual(names, ["adopt", "delegate", "edit", "glob", "grep", "read", "release", "restore", "run", "session_info", "web_fetch", "write"]);
      const res = await client.callTool({ name: "delegate", arguments: { task: "run the tests RUN<<pytest -q>>" } });
      assert.equal(res.isError, undefined);
      assert.match(res.content[0].text, /^Sub-agent parent\.sub-\w+ answered/);
    } finally {
      await client.close();
    }
  });
  await withDelegation(
    async ({ port }) => {
      const { client, names } = await tools(port);
      await client.close();
      assert.deepEqual(names, ["adopt", "edit", "glob", "grep", "read", "release", "restore", "run", "session_info", "web_fetch", "write"]);
    },
    { env: { GAS_DELEGATE: "off" } },
  );
});

test("a subagent delegates in turn: each level's lease hangs off the turn above it, and the last level does not delegate", async () => {
  await withDelegation(async ({ gw, post, rows, lease }) => {
    await post(conversation("run the tests"));
    await gw.runTool("pytest -q");
    const turn = gw.identity.turnLeaseId;

    const out = await gw.delegate(
      "run the tests RUN<<pytest -x>> DELEGATE[[run the tests RUN<<pytest -k one>> DELEGATE[[run the tests RUN<<pytest -k two>>]]]]",
    );
    assert.equal(out.outcome, "answered", out.text);
    const one = JSON.parse(out.answer);
    assert.match(one.delegated[0].text, /^Sub-agent parent\.sub-\w+\.sub-\w+ answered \(level 2, /);
    const two = answerOf(one.delegated[0].text);
    assert.deepEqual([two.depth, two.tools.includes("delegate")], [2, true]);
    assert.match(two.delegated[0].text, /answered \(level 3, /);
    const three = answerOf(two.delegated[0].text);
    assert.deepEqual(three.tools, ["edit", "glob", "grep", "read", "run", "session_info", "web_fetch", "write"], "level 3 of GAS_DELEGATE_DEPTH=3 does not delegate");
    assert.match(three.runs[0].text, /ran pytest -k two/);

    const starts = Object.fromEntries(rows("axis.subagent.start").map((e) => [e.subagent.depth, e.subagent]));
    assert.deepEqual(Object.keys(starts), ["1", "2", "3"]);
    assert.equal(starts[1].parent_lease_id, turn);
    assert.equal(lease(starts[2].parent_lease_id).parent_lease_id, starts[1].lease_id, "level 2 is under level 1's own turn");
    assert.equal(lease(starts[3].parent_lease_id).parent_lease_id, starts[2].lease_id);
    for (const s of Object.values(starts)) {
      assert.equal(s.root_session, "parent");
      assert.equal(lease(s.lease_id).subagent_depth, s.depth);
      assert.equal(lease(s.lease_id).state, "DRAINING");
    }
    assert.ok(starts[2].deadline_ms < starts[1].deadline_ms && starts[3].deadline_ms < starts[2].deadline_ms, "deadlines nest");
    assert.deepEqual(rows("axis.subagent.end").map((e) => e.subagent.outcome), ["answered", "answered", "answered"]);
  });
});

test("with GAS_DELEGATE_DEPTH=1 a subagent is not offered delegate", async () => {
  await withDelegation(
    async ({ gw, post }) => {
      await post(conversation("run the tests"));
      await gw.runTool("pytest -q");
      const out = await gw.delegate("run the tests DELEGATE[[run the tests]]");
      assert.equal(out.outcome, "answered", out.text);
      const one = JSON.parse(out.answer);
      assert.deepEqual(one.tools, ["edit", "glob", "grep", "read", "run", "session_info", "web_fetch", "write"]);
      assert.deepEqual(one.delegated, [{ text: "delegate is not offered", isError: true }]);
    },
    { env: { GAS_DELEGATE_DEPTH: "1" } },
  );
});

test("a turn's subagents past GAS_DELEGATE_MAX_CHILDREN are refused while the others run", async () => {
  await withDelegation(
    async ({ gw, post, rows }) => {
      await post(conversation("run the tests"));
      await gw.runTool("pytest -q");
      const first = gw.delegate("run the tests WAIT");
      await until(() => rows("axis.subagent.start").length === 1);
      const second = await gw.delegate("run the tests RUN<<pytest -q>>");
      assert.deepEqual([second.outcome, second.reason], ["refused", "subagent_fanout"]);
      assert.match(second.text, /this turn already has 1 sub-agent\(s\) running\. Wait for one to answer\./);
      assert.equal(rows("axis.subagent.refused")[0].subagent.limits.children, 1);
      retireLeaseCone(gw.sink, rows("axis.subagent.start")[0].subagent.lease_id);
      assert.equal((await first).outcome, "revoked");
      assert.equal((await gw.delegate("run the tests RUN<<pytest -q>>")).outcome, "answered", "its place is free again");
    },
    { env: { GAS_DELEGATE_MAX_CHILDREN: "1" } },
  );
});

test("a subagent's own subagent gets what is left of its deadline, so the subagent can still answer", async () => {
  await withDelegation(
    async ({ gw, post, rows }) => {
      await post(conversation("run the tests"));
      await gw.runTool("pytest -q");
      const out = await gw.delegate("run the tests DELEGATE[[run the tests WAIT]]");
      assert.equal(out.outcome, "answered", out.text);
      assert.match(JSON.parse(out.answer).delegated[0].text, /did not answer within \d+ s \(level 2, /);
      const starts = Object.fromEntries(rows("axis.subagent.start").map((e) => [e.subagent.depth, e.subagent]));
      assert.ok(starts[2].timeout_ms <= 0.9 * starts[1].timeout_ms - 1000);
      const ends = Object.fromEntries(rows("axis.subagent.end").map((e) => [e.subagent.depth, e.subagent.outcome]));
      assert.deepEqual(ends, { 1: "answered", 2: "timed_out" });
    },
    { env: { GAS_DELEGATE_TIMEOUT_MS: "10000" } },
  );
});

test("a cancelled delegate call stops its subagent and revokes its work", async () => {
  await withDelegation(async ({ gw, post, rows, lease }) => {
    await post(conversation("run the tests"));
    await gw.runTool("pytest -q");
    const call = new AbortController();
    const pending = gw.delegate("run the tests WAIT", { signal: call.signal });
    await until(() => rows("axis.subagent.start").length === 1);
    call.abort();
    const out = await pending;
    assert.equal(out.outcome, "cancelled");
    assert.equal(lease(out.lease).state, "DRAINING");
  });
});

test("closing the session stops its subagents at every level, waits for them and revokes their work", async () => {
  await withDelegation(async ({ gw, env, post, rows, shut }) => {
    await post(conversation("run the tests"));
    await gw.runTool("pytest -q");
    const pending = gw.delegate("run the tests DELEGATE[[run the tests WAIT]]");
    await until(() => rows("axis.subagent.start").length === 2);
    await shut();
    const out = await pending;
    assert.equal(out.outcome, "stopped");
    const ends = Object.fromEntries(rows("axis.subagent.end").map((e) => [e.subagent.depth, e.subagent.outcome]));
    assert.equal(ends[1], "stopped");
    assert.ok(["stopped", "cancelled"].includes(ends[2]), ends[2]);
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const states = rows("axis.subagent.start").map((e) => db.prepare("SELECT state FROM leases WHERE lease_id = ?").get(e.subagent.lease_id).state);
    db.close();
    assert.deepEqual(states, ["DRAINING", "DRAINING"]);
  });
});
