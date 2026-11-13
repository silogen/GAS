// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  bindHarnessConversation,
  conversationsDir,
  harnessConfigDir,
  planHarnessConversation,
  readBinding,
  transcriptExists,
} from "./work_conversation.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "./lease_authority.js";

const ID_A = "0f8fad5b-d9cb-469f-a165-70867728950e";
const ID_B = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
const CLI = fileURLToPath(new URL("../scripts/work_conversation.mjs", import.meta.url));

async function withDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), "work-conversation-"));
  try {
    await fn(dir, join(dir, "audit.db"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** What Claude Code leaves behind for a conversation it ran in `cwd`. */
function leaveTranscript(auditDb, id, cwdKey = "-work-flask") {
  const projects = join(harnessConfigDir(conversationsDir(auditDb, {}), id), "projects", cwdKey);
  mkdirSync(projects, { recursive: true });
  writeFileSync(join(projects, `${id}.jsonl`), "{}\n");
}

test("the store sits beside the ledger, outside the state root", () => {
  assert.equal(conversationsDir("/data/audit.db", {}), join(resolve("/data"), "audit.conversations"));
  assert.equal(conversationsDir("/data/audit.db", { GAS_CONVERSATIONS_DIR: "/elsewhere" }), resolve("/elsewhere"));
  assert.equal(harnessConfigDir("/c", ID_A), join("/c", "claude", ID_A));
  assert.equal(harnessConfigDir("/c", "../../etc"), null);
});

test("the gateway binds the launcher's conversation to its work-root; nothing else binds", async () => {
  await withDir(async (_dir, auditDb) => {
    const env = { GAS_HARNESS_CONVERSATION_ID: ID_A };
    assert.deepEqual(bindHarnessConversation({ env, auditDb, rootLeaseId: "ROOT-1" }), {
      harness: "claude-code",
      conversation_id: ID_A,
      resumed: false,
    });
    assert.equal(bindHarnessConversation({ env, auditDb, rootLeaseId: "ROOT-1" }).resumed, true);
    assert.deepEqual(readBinding(conversationsDir(auditDb, env), "ROOT-1"), { harness: "claude-code", conversation_id: ID_A });
    assert.equal(bindHarnessConversation({ env: {}, auditDb, rootLeaseId: "ROOT-1" }), null);
    assert.equal(bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: "not-a-uuid" }, auditDb, rootLeaseId: "R" }), null);
    assert.equal(bindHarnessConversation({ env, auditDb, rootLeaseId: "../escape" }), null);
  });
});

test("a new work, or no explicit resume, starts a fresh conversation in a config directory of its own", async () => {
  await withDir(async (_dir, auditDb) => {
    bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: ID_A }, auditDb, rootLeaseId: "ROOT-1" });
    leaveTranscript(auditDb, ID_A);
    const newId = () => ID_B;
    for (const [env, reason] of [
      [{}, "no_resume"],
      [{ AXIS_NEW_WORK: "1" }, "new_work"],
      [{ AXIS_NEW_WORK: "1", AXIS_LEASE_ID: "ROOT-1" }, "new_work"],
    ]) {
      const plan = planHarnessConversation({ env, auditDb, newId });
      assert.equal(plan.mode, "fresh");
      assert.equal(plan.reason, reason);
      assert.equal(plan.conversationId, ID_B);
      assert.equal(plan.flag, "--session-id");
      assert.equal(plan.configDir, harnessConfigDir(conversationsDir(auditDb, {}), ID_B));
    }
  });
});

test("AXIS_LEASE_ID resumes that work's conversation, and only while its transcript and root remain", async () => {
  await withDir(async (_dir, auditDb) => {
    bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: ID_A }, auditDb, rootLeaseId: "ROOT-1" });
    const newId = () => ID_B;
    const env = { AXIS_LEASE_ID: "ROOT-1" };
    assert.equal(planHarnessConversation({ env, auditDb, newId }).reason, "transcript_missing");
    leaveTranscript(auditDb, ID_A);
    const plan = planHarnessConversation({ env, auditDb, newId });
    assert.deepEqual(
      [plan.mode, plan.conversationId, plan.flag, plan.root],
      ["resume", ID_A, "--resume", "ROOT-1"],
    );
    assert.equal(transcriptExists(plan.configDir, ID_A), true);
    // Another work has no conversation of its own yet: it does not get this one.
    assert.equal(planHarnessConversation({ env: { AXIS_LEASE_ID: "ROOT-2" }, auditDb, newId }).conversationId, ID_B);
    // The ledger maps a child to its root, and says when the root is no longer ACTIVE.
    const child = planHarnessConversation({
      env: { AXIS_LEASE_ID: "CHILD-1" },
      auditDb,
      newId,
      lookupRoot: () => ({ root: "ROOT-1", active: true }),
    });
    assert.equal(child.conversationId, ID_A);
    const revoked = planHarnessConversation({ env, auditDb, newId, lookupRoot: () => ({ root: "ROOT-1", active: false }) });
    assert.deepEqual([revoked.mode, revoked.reason], ["fresh", "work_not_active"]);
  });
});

test("the CLI plans from the ledger and hands the id to the axis server's env", async () => {
  await withDir(async (dir, auditDb) => {
    const sink = new SqliteEventSink({ dbPath: auditDb });
    sink.applyLeaseCommand({ command_id: "mint:ROOT-1", op: LEASE_OP.mint, lease_id: "ROOT-1", parent_lease_id: null });
    sink.applyLeaseCommand({ command_id: "mint:ROOT-2", op: LEASE_OP.mint, lease_id: "ROOT-2", parent_lease_id: null });
    sink.applyLeaseCommand({ command_id: "revoke:ROOT-2", op: LEASE_OP.revoke, lease_id: "ROOT-2" });
    sink.close();
    for (const root of ["ROOT-1", "ROOT-2"]) {
      bindHarnessConversation({ env: { GAS_HARNESS_CONVERSATION_ID: ID_A }, auditDb, rootLeaseId: root });
    }
    leaveTranscript(auditDb, ID_A);
    const mcp = join(dir, "mcp.json");
    writeFileSync(mcp, JSON.stringify({ mcpServers: { axis: { command: "node", env: { AUDIT_DB: auditDb, AXIS_LEASE_ID: "ROOT-1" } } } }));
    const plan = (args, env = {}) => {
      const r = spawnSync(process.execPath, [CLI, "plan", ...args], {
        env: { PATH: process.env.PATH, ...env },
        encoding: "utf8",
      });
      assert.equal(r.status, 0, r.stderr);
      return Object.fromEntries(
        r.stdout
          .trim()
          .split("\n")
          .map((line) => line.replace(/^export /, "").match(/^(\w+)='(.*)'$/).slice(1)),
      );
    };
    const resumed = plan(["--mcp-config", mcp]);
    assert.equal(resumed.GAS_CONVERSATION_MODE, "resume");
    assert.equal(resumed.GAS_HARNESS_CONVERSATION_ID, ID_A);
    assert.equal(resumed.GAS_CONVERSATION_FLAG, "--resume");
    const handed = JSON.parse(readFileSync(resumed.GAS_MCP_CONFIG, "utf8"));
    assert.equal(handed.mcpServers.axis.env.GAS_HARNESS_CONVERSATION_ID, ID_A);
    assert.equal(handed.mcpServers.axis.env.AXIS_LEASE_ID, "ROOT-1");

    const revoked = plan([], { AUDIT_DB: auditDb, AXIS_LEASE_ID: "ROOT-2" });
    assert.equal(revoked.GAS_CONVERSATION_MODE, "fresh");
    assert.equal(revoked.GAS_CONVERSATION_REASON, "work_not_active");
    assert.notEqual(revoked.GAS_HARNESS_CONVERSATION_ID, ID_A);
    const fresh = plan([], { AUDIT_DB: auditDb, AXIS_NEW_WORK: "1" });
    assert.equal(fresh.GAS_CONVERSATION_FLAG, "--session-id");
    assert.deepEqual(
      JSON.parse(readFileSync(join(fresh.CLAUDE_CONFIG_DIR, ".claude.json"), "utf8")),
      { hasCompletedOnboarding: true, theme: "dark" },
      "a new conversation's config directory starts with the first-run dialogs answered",
    );
  });
});
