// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// End-to-end wiring: with SANDBOX_SOCKET set, the unified gateway runs every
// tool call inside ONE per-session sandbox, shipping the acting lease's AXIS
// policy CONTENT per call. The broker/catalog/LAYA selection is unchanged — we
// assert the sandbox receives the SAME policy the gateway selected per lease,
// and that two leases share one sandbox (one boot per session).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createUnifiedGateway } from "./unified_server.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

/** A fake per-session sandbox that records every exec (command + policy). */
function fakeHelper() {
  const execs = [];
  let creates = 0;
  const create = async ({ sessionId }) => {
    creates += 1;
    return {
      handle: { sandbox_id: `sbx-${sessionId}` },
      async exec(spec) {
        execs.push(spec);
        return {
          code: 0,
          stdout: "ok",
          stderr: "",
          stdoutRaw: "",
          stderrRaw: "",
          timedOut: false,
          durationMs: 1,
        };
      },
      bindInfo: () => ({ sandbox_id: `sbx-${sessionId}`, backend: "firecracker", assurance: "high", enforcing: true }),
      async close() {},
    };
  };
  return { execs, create, creates: () => creates };
}

test("unified gateway routes tool calls through ONE session sandbox with per-lease policy", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-"));
  const helper = fakeHelper();
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-sbx",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    SANDBOX_SOCKET: "/tmp/fake.sock", // gate on; create is injected below
  };
  // NOTE: no `exec` injected — the real runExec → session-sandbox path is taken.
  const gw = createUnifiedGateway({ env, sandboxCreate: helper.create });
  try {
    // Turn 1: Investigation → ReadOnly lease.
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    const a = await gw.runTool("ls -la");
    assert.equal(a.event.envelope, "ReadOnly");

    // Turn 2: Testing → ExecuteLocal lease.
    await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    const b = await gw.runTool("pytest -q");
    assert.equal(b.event.envelope, "ExecuteLocal");

    // ONE sandbox booted for the whole session, two leases ran inside it.
    assert.equal(helper.creates(), 1, "exactly one session sandbox booted");
    assert.equal(helper.execs.length, 2);

    // Each call carried the acting lease's AXIS policy CONTENT (the file the
    // broker selected) — ReadOnly for turn 1, ExecuteLocal for turn 2.
    assert.match(helper.execs[0].policyContent, /coding-agent-readonly/);
    assert.match(helper.execs[0].policyContent, /workspace_read_only/);
    assert.match(helper.execs[1].policyContent, /coding-agent-execlocal/);
    // Distinct policies per lease; the command made it in (ulimit prefix allowed).
    assert.notEqual(helper.execs[0].policyContent, helper.execs[1].policyContent);
    assert.match(helper.execs[0].command, /ls -la/);
    assert.match(helper.execs[1].command, /pytest -q/);

    // The toolcall ran in the sandbox (exit 0 from the fake), under the lease's envelope.
    assert.equal(a.event.decision, "allow");
    assert.equal(b.event.decision, "allow");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("fail-closed: an envelope-less call ships the ReadOnly floor, never a null (baked) policy", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-fc-"));
  const helper = fakeHelper();
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-sbx-fc",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "off",
    SANDBOX_SOCKET: "/tmp/fake.sock",
  };
  const gw = createUnifiedGateway({ env, sandboxCreate: helper.create });
  try {
    // No classifyRequest → the turn has no envelope → the root lease is acting
    // (envelope null), so the selected policy path is the host default, which is
    // unreadable here. The sandbox MUST still get the ReadOnly floor, not null
    // (null → the runner's workspace-writable baked policy = fail-open).
    await gw.runTool("ls");
    assert.equal(helper.execs.length, 1);
    assert.notEqual(helper.execs[0].policyContent, null, "never ship a null policy to the sandbox");
    assert.match(helper.execs[0].policyContent, /coding-agent-readonly/, "fail-closed to the ReadOnly floor");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
