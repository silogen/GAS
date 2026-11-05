// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { agentsDir, resolveAgentId, safeAgentId } from "./agent_id.js";

async function withDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), "agent-id-"));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("one agent id per user and harness, minted once and kept beside the ledger", async () => {
  await withDir(async (dir) => {
    const auditDb = join(dir, "audit.db");
    const first = resolveAgentId({ env: {}, auditDb, user: "alice", harness: "claude-code" });
    assert.match(first, /^agt-[0-9a-f-]{36}$/);
    assert.equal(resolveAgentId({ env: {}, auditDb, user: "alice", harness: "claude-code" }), first, "stable across sessions");
    assert.notEqual(resolveAgentId({ env: {}, auditDb, user: "bob", harness: "claude-code" }), first);
    assert.notEqual(resolveAgentId({ env: {}, auditDb, user: "alice", harness: "codex" }), first);
    assert.equal(agentsDir(auditDb, {}), join(dir, "audit.agents"));
    assert.ok(existsSync(join(dir, "audit.agents", "alice", "claude-code.json")));
  });
});

test("with no ledger path and no agents directory, no id is minted in the working directory", () => {
  assert.equal(resolveAgentId({ env: {}, auditDb: undefined, user: "alice", harness: "claude-code" }), null);
  const pinned = "agt-0f8fad5b-d9cb-469f-a165-70867728950e";
  assert.equal(resolveAgentId({ env: { GAS_AGENT_ID: pinned }, auditDb: undefined, user: "alice", harness: "claude-code" }), pinned);
});

test("GAS_AGENT_ID pins the id; one that is not an agent id is ignored", async () => {
  await withDir(async (dir) => {
    const auditDb = join(dir, "audit.db");
    const pinned = "agt-0f8fad5b-d9cb-469f-a165-70867728950e";
    assert.equal(resolveAgentId({ env: { GAS_AGENT_ID: pinned }, auditDb, user: "alice", harness: "claude-code" }), pinned);
    assert.equal(safeAgentId("agt-../../etc"), null);
    const minted = resolveAgentId({ env: { GAS_AGENT_ID: "agt-../../etc" }, auditDb, user: "alice", harness: "claude-code" });
    assert.notEqual(minted, null);
    assert.notEqual(minted, pinned);
  });
});

test("a user or harness name cannot leave the agents directory", async () => {
  await withDir(async (dir) => {
    const auditDb = join(dir, "audit.db");
    resolveAgentId({ env: {}, auditDb, user: "../../evil", harness: "../x" });
    assert.equal(existsSync(join(dir, "..", "evil")), false);
    assert.ok(existsSync(join(dir, "audit.agents", ".._.._evil", ".._x.json")));
    resolveAgentId({ env: {}, auditDb, user: "..", harness: "claude-code" });
    assert.ok(existsSync(join(dir, "audit.agents", "_", "claude-code.json")));
    assert.equal(existsSync(join(dir, "claude-code.json")), false);
  });
});
