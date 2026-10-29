// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A turn's rows link by key on the unified gateway, from the prompt to the
// next call: the request names the tool calls its response asked for
// (llm.request.result.tool_use_ids), the call carries that id
// (axis.toolcall.harness.tool_use_id), its result is recorded under it
// (llm.ingress.ingress.tool_use_id) with the request it came in
// (llm.ingress.request_seq = llm.request.request.seq).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { startFakeAnthropic } from "../shared/testing/fake_anthropic.js";
import { lineageReport } from "../shared/lineage_report.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});
const TOOLS = [{ name: "mcp__axis__run", description: "run", input_schema: { type: "object" } }];
const CLAUDE = { name: "claude-code", version: "2.1.121" };

async function withGateway(fn, { commands = [] } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "unified-lineage-"));
  const api = await startFakeAnthropic({ commands });
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "lineage-1",
    AXIS_USER: "alice",
    GAS_POLICY_AUTHORITY: "none",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: api.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "off",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const port = gw.httpServer.address().port;
  const post = async (messages, { stream = false } = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", max_tokens: 16, tools: TOOLS, stream, messages }),
    });
    await res.text();
    return res.status;
  };
  const rows = (event) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const out = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
    db.close();
    return out;
  };
  try {
    await fn({ gw, api, post, rows, env });
  } finally {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
    await api.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("one turn links by key from the prompt to the next call", async () => {
  await withGateway(async ({ gw, api, post, rows, env }) => {
    const history = [{ role: "user", content: "run the tests" }];
    assert.equal(await post(history), 200);
    for (const [i, command] of ["echo one", "echo two"].entries()) {
      const id = api.toolUseIds[i];
      await gw.runTool(command, undefined, { client: CLAUDE, toolUseId: id });
      history.push(
        { role: "assistant", content: [{ type: "tool_use", id, name: "mcp__axis__run", input: { command } }] },
        { role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] },
      );
      assert.equal(await post(history, { stream: i === 1 }), 200);
    }
    const [first, second] = api.toolUseIds;

    const requests = rows("llm.request");
    assert.deepEqual(requests.map((r) => [r.request.seq, r.result.tool_use_ids]), [[0, [first]], [1, [second]], [2, []]]);
    assert.deepEqual(rows("axis.toolcall").map((c) => c.harness.tool_use_id), [first, second]);
    const results = rows("llm.ingress");
    assert.deepEqual(results.map((r) => [r.ingress.tool_use_id, r.request_seq]), [[first, 1], [second, 2]]);
    assert.equal(new Set([...requests, ...results].map((r) => r.trace_id)).size, 1, "one turn, one trace");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      const report = lineageReport(db);
      assert.deepEqual(report.chain, { asked: 2, ran: 2, results: 2, fed: 2, broken: [] });
    } finally {
      db.close();
    }
  }, { commands: ["echo one", "echo two"] });
});