// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway records what the harness said about each run call, so
// the optional Claude Code hook's record joins the canonical one on
// harness.tool_use_id, as it does with the standalone tool plane.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createUnifiedGateway } from "./unified_server.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

test("unified gateway: axis.toolcall carries the harness's tool_use_id, nulls when it sent none", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-harness-"));
  const gw = createUnifiedGateway({
    env: {
      AUDIT_DB: join(dir, "audit.db"),
      GAS_POLICY_AUTHORITY: "none",
      AXIS_WORKSPACE: dir,
      AXIS_STATE_ROOT: join(dir, "state"),
      AXIS_SESSION: "gw-harness",
      AXIS_USER: "alice",
    },
    exec: okExec,
  });
  try {
    const joined = await gw.runTool("ls", undefined, {
      client: { name: "claude-code", version: "2.1.121" },
      toolUseId: "toolu_unified0001",
    });
    assert.deepEqual(joined.event.harness, {
      client: "claude-code",
      client_version: "2.1.121",
      tool_use_id: "toolu_unified0001",
    });
    const bare = await gw.runTool("ls");
    assert.deepEqual(bare.event.harness, { client: null, client_version: null, tool_use_id: null });
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
