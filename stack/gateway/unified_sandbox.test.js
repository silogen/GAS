// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway with SANDBOX_SOCKET: one session sandbox, each turn's
// lease in its own directory under its own envelope policy. The helper is
// faked (createSandbox) so this verifies the wiring; the real microVM is
// covered by the Halo e2e.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { policyPathForEnvelope } from "../shared/envelope_policy.js";
import { LEASE_OP } from "../shared/lease_authority.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

function fakeHelper() {
  const calls = [];
  const create = async (opts) => {
    calls.push({ op: "create", ...opts });
    return {
      handle: { sandbox_id: "sbx-1" },
      bindInfo: () => ({ sandbox_id: "sbx-1", backend: "firecracker", assurance: "high", boot_ms: 1, enforcing: true }),
      importPath: async (path) => calls.push({ op: "import", path }),
      exec: async ({ cwd, policy }) => {
        calls.push({ op: "exec", cwd, policy });
        return { code: 0, stdout: "ok", stderr: "", stdoutRaw: "ok", stderrRaw: "", timedOut: false };
      },
      syncBack: async ({ path, keep }) => {
        calls.push({ op: "sync_back", path, keep });
        return { files: 0, bytes: 0, skipped: [] };
      },
      close: async () => calls.push({ op: "destroy" }),
    };
  };
  return { create, calls };
}

async function withGateway(fn) {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_AUTHORITY: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-sbx",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    SANDBOX_SOCKET: join(dir, "helper.sock"),
  };
  const helper = fakeHelper();
  const gw = createUnifiedGateway({ env, createSandbox: helper.create });
  try {
    await fn({ gw, env, helper });
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("unified + sandbox: two turns share one sandbox, each lease in its dir under its policy", async () => {
  await withGateway(async ({ gw, env, helper }) => {
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    const a = await gw.runTool("ls -la");
    await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    const b = await gw.runTool("pytest -q");
    assert.notEqual(a.event.lease_id, b.event.lease_id);

    const creates = helper.calls.filter((c) => c.op === "create");
    assert.equal(creates.length, 1);
    assert.equal(creates[0].emptyWorkspace, true);
    assert.equal(creates[0].workspaceSource, env.AXIS_STATE_ROOT);
    const execs = helper.calls.filter((c) => c.op === "exec");
    assert.deepEqual(execs.map((c) => c.cwd), [a.event.lease_id, b.event.lease_id]);
    assert.equal(execs[0].policy, await readFile(policyPathForEnvelope("ReadOnly", env), "utf8"));
    assert.equal(execs[1].policy, await readFile(policyPathForEnvelope("ExecuteLocal", env), "utf8"));
    assert.deepEqual(a.event.sandbox, { id: "sbx-1", backend: "firecracker", assurance: "high", reported_by: "sandbox" });

    // Turn 1's lease is synced back and released before turn 2's runs, which
    // starts from its files; turn 2's at session end.
    const syncA = helper.calls.findIndex((c) => c.op === "sync_back" && c.path === a.event.lease_id);
    const execB = helper.calls.findIndex((c) => c.op === "exec" && c.cwd === b.event.lease_id);
    assert.ok(syncA >= 0 && syncA < execB);
    await gw.close();
    const synced = helper.calls.filter((c) => c.op === "sync_back").map((c) => c.path);
    assert.deepEqual(synced, [a.event.lease_id, b.event.lease_id]);
    assert.equal(helper.calls.at(-1).op, "destroy");
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db
      .prepare("SELECT json_extract(data,'$.lease_id') l, json_extract(data,'$.reason') r, json_extract(data,'$.synced') s FROM events WHERE event='axis.sandbox_release' ORDER BY id")
      .all();
    db.close();
    assert.deepEqual(rows, [
      { l: a.event.lease_id, r: "turn_end", s: 1 },
      { l: b.event.lease_id, r: "session_end", s: 1 },
    ]);
  });
});

test("unified + sandbox: a revoked lease is synced back on its refused call, the sandbox stays", async () => {
  await withGateway(async ({ gw, helper }) => {
    await gw.classifyRequest(newTurn("run the build"));
    const ok = await gw.runTool("echo before");
    assert.equal(ok.ran, true);
    const child = ok.event.lease_id;
    gw.sink.applyLeaseCommand({ command_id: "rev", op: LEASE_OP.revoke, lease_id: child });
    const blocked = await gw.runTool("echo after");
    assert.equal(blocked.ran, false);
    assert.deepEqual(
      helper.calls.filter((c) => c.op !== "import").map((c) => [c.op, c.path ?? c.cwd ?? null]),
      [["create", null], ["exec", child], ["sync_back", child]],
    );
  });
});
