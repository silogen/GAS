// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The parts of delegate that need no gateway (gateway/subagent.js): when a
// gateway offers delegate, how long a nested subagent may run, and what a
// result says about the files a subagent changed.

import { test } from "node:test";
import assert from "node:assert/strict";

import { MIN_SUBAGENT_MS, delegationConfig, describeChanges, harnessEnv, subagentGatewayEnv, subagentTimeout } from "./subagent.js";

test("a gateway offers delegate while its level is under GAS_DELEGATE_DEPTH", () => {
  assert.equal(delegationConfig({ GAS_DELEGATE: "on" }).offered, true);
  assert.equal(delegationConfig({ GAS_DELEGATE: "on", GAS_SUBAGENT_DEPTH: "2" }).offered, true);
  assert.equal(delegationConfig({ GAS_DELEGATE: "on", GAS_SUBAGENT_DEPTH: "3" }).offered, false);
  assert.equal(delegationConfig({ GAS_DELEGATE: "on", GAS_SUBAGENT_DEPTH: "1", GAS_DELEGATE_DEPTH: "1" }).offered, false);
  assert.equal(delegationConfig({}).offered, false);
  assert.throws(() => delegationConfig({ GAS_DELEGATE: "yes" }), /off\|on/);
});

test("a subagent's own subagent runs within nine tenths of what is left of its deadline, less a second", () => {
  const now = 1_000_000;
  assert.equal(subagentTimeout({ timeoutMs: 600_000, deadline: null }, now), 600_000);
  assert.equal(subagentTimeout({ timeoutMs: 600_000, deadline: now + 100_000 }, now), 89_000);
  assert.equal(subagentTimeout({ timeoutMs: 30_000, deadline: now + 100_000 }, now), 30_000);
  assert.equal(subagentTimeout({ timeoutMs: 600_000, deadline: now + 3000 }, now), null, `under ${MIN_SUBAGENT_MS} ms`);
});

test("a subagent's gateway presents its lease at its level and deadline, without the parent's own identity", () => {
  const env = subagentGatewayEnv(
    { GAS_DELEGATE: "on", AXIS_SESSION: "parent", AXIS_PARENT_SESSION: "grandparent", GATEWAY_MCP_TOKEN: "parent-token", AXIS_NEW_WORK: "1", PATH: "/bin" },
    {
      session: "parent.sub-1",
      parentSession: "parent",
      lease: "L",
      parentLease: "T",
      envelope: "ReadOnly",
      token: "t",
      depth: 2,
      deadline: 123,
      rootSession: "parent",
    },
  );
  assert.deepEqual(
    [env.AXIS_SESSION, env.AXIS_LEASE_ID, env.AXIS_PARENT_LEASE_ID, env.GATEWAY_MCP_TOKEN, env.GAS_SUBAGENT_DEPTH, env.GAS_DELEGATE_DEADLINE],
    ["parent.sub-1", "L", "T", "t", "2", "123"],
  );
  assert.equal(env.AXIS_PARENT_SESSION, "parent", "it names the delegating session, never the parent's own parent");
  assert.deepEqual([env.GAS_DELEGATE, env.GAS_SUBAGENT_ROOT_SESSION, env.AXIS_NEW_WORK, env.PATH], ["on", "parent", undefined, "/bin"]);
});

test("a subagent's gateway never starts its harness on the parent's terminal", () => {
  const env = subagentGatewayEnv(
    { HARNESS_TTY: "1", HARNESS_TTY_ROWS: "50", HARNESS_TTY_COLS: "200", HARNESS_TERM: "screen", PATH: "/bin" },
    { session: "s.sub-1", parentSession: "s", lease: "L", parentLease: "T", envelope: "ReadOnly", token: "t", depth: 1, deadline: 1, rootSession: "s" },
  );
  assert.deepEqual([env.HARNESS_TTY, env.HARNESS_TTY_ROWS, env.HARNESS_TTY_COLS, env.HARNESS_TERM], [undefined, undefined, undefined, undefined]);
  assert.equal(env.PATH, "/bin");
});

test("a subagent's gateway carries the span that started it as TRACEPARENT, never the parent's own", () => {
  const args = { session: "p.sub-1", parentSession: "p", lease: "L", parentLease: "T", envelope: "ReadOnly", token: "t", depth: 1, deadline: 1, rootSession: "p" };
  const mine = `00-${"a".repeat(32)}-${"b".repeat(16)}-01`;
  assert.equal(subagentGatewayEnv({ TRACEPARENT: "00-the-parents-own" }, { ...args, traceparent: mine }).TRACEPARENT, mine);
  assert.equal(subagentGatewayEnv({ TRACEPARENT: "00-the-parents-own" }, args).TRACEPARENT, undefined);
});

test("a subagent's gateway has no session door: the door is the parent session's", () => {
  const args = { session: "p.sub-1", parentSession: "p", lease: "L", parentLease: "T", envelope: "ReadOnly", token: "t", depth: 1, deadline: 1, rootSession: "p" };
  const env = subagentGatewayEnv({ GATEWAY_SESSION_DOOR: "/run/gas-session/door.sock", GATEWAY_SESSION_DOOR_GID: "1500", AXIS_USER: "test" }, args);
  assert.equal(env.GATEWAY_SESSION_DOOR, undefined, "it would wait at the door for a start, and unlink the parent's socket on close");
  assert.equal(env.GATEWAY_SESSION_DOOR_GID, undefined);
  assert.equal(env.AXIS_USER, "test");
});

test("a subagent's gateway leaves the ledger's checkpoints to the parent's", () => {
  const args = { session: "p.sub-1", parentSession: "p", lease: "L", parentLease: "T", envelope: "ReadOnly", token: "t", depth: 1, deadline: 1, rootSession: "p" };
  const env = subagentGatewayEnv({ LEDGER_SIGNER: "software", AUDIT_DB: "/l/audit.db" }, args);
  assert.equal(env.LEDGER_CHECKPOINTS, "off", "a second checkpointer on the parent's ledger would fork the witnessed chain");
  assert.equal(env.AUDIT_DB, "/l/audit.db", "the same ledger");
});

test("a subagent's gateway does not stage: its files come back to the delegating turn, whose staging alone releases", () => {
  const args = { session: "p.sub-1", parentSession: "p", lease: "L", parentLease: "T", envelope: "ReadOnly", token: "t", depth: 1, deadline: 1, rootSession: "p" };
  assert.equal(subagentGatewayEnv({}, args).GAS_TURN_STAGING, "off");
  assert.equal(subagentGatewayEnv({ GAS_TURN_STAGING: "on" }, args).GAS_TURN_STAGING, "off", "a release of its own would land the work without the turn");
});

test("a subagent's harness is told which of the file tools and install_packages its gateway serves, not the parent's settings", () => {
  const args = { baseUrl: "http://127.0.0.1:1", mcpUrl: "http://127.0.0.1:1/mcp", token: "t", task: "x", session: "p.sub-1", lease: "L" };
  const parent = { GAS_FILE_TOOLS: "on", GAS_REGISTRY_HOP: "on", PATH: "/bin" };
  const off = harnessEnv(parent, args);
  assert.deepEqual([off.GAS_FILE_TOOLS, off.GAS_REGISTRY_HOP], ["off", "off"], "a gateway that serves neither: the parent's on does not carry");
  const on = harnessEnv({ PATH: "/bin" }, { ...args, fileTools: true, installPackages: true });
  assert.deepEqual([on.GAS_FILE_TOOLS, on.GAS_REGISTRY_HOP], ["on", "on"]);
  assert.equal(on.PATH, "/bin");
});

test("a result names what the subagent changed and how to take it, and says when the files did not come", () => {
  const none = { added: [], modified: [], deleted: [] };
  assert.equal(describeChanges(null, null), "It changed no files.");
  assert.equal(describeChanges(none, null), "It changed no files.");

  const changes = { added: ["a b.txt"], modified: [], deleted: ["it's.txt"] };
  const text = describeChanges(changes, { dir: "inbox/subagent-1", files: 1, bytes: 3, included: true }, ["a b.txt"]);
  assert.ok(text.includes("To take them: cp -R inbox/subagent-1/files/. ."), text);
  assert.ok(text.includes("rm -f -- 'it'\\''s.txt'"), text);
  assert.ok(text.includes("This turn has changed a b.txt too since the sub-agent started"), text);

  const many = { added: Array.from({ length: 25 }, (_, i) => `f${i}`), modified: [], deleted: [] };
  const big = describeChanges(many, { dir: "inbox/subagent-2", files: 25, bytes: 9e9, included: false });
  assert.ok(big.includes(", and 5 more."), big);
  assert.ok(big.includes("too many or too large to hand over (25 file(s), 9000000000 bytes)"), big);
  assert.equal(big.includes("cp -R"), false);
  assert.ok(describeChanges(many, null).endsWith("They could not be handed over."));
});
