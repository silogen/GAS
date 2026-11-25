// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A tainted session cannot widen its authority through a subagent. The parent
// gateway reads an outside tool result and its turns are held to the taint
// cap; a subagent minted under such a turn runs in its own gateway, which has
// an approver and never saw the content, and its turns are still held to that
// cap, because they are minted under the subagent's lease and within it. It
// also starts tainted, since taint belongs to the work it shares with its parent.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createUnifiedGateway } from "./unified_server.js";
import { commitTurnChild } from "./tool_plane/broker.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";

const FIX = "apply the fix and patch the production file";
const GITHUB = [{ audience: "github", scopes: ["repo.push"] }];
const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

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

async function startGateway(env) {
  const gw = createUnifiedGateway({ env, exec: okExec });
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
  const close = async () => {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close();
  };
  return { gw, post, close };
}

test("a subagent of a tainted session is held to the taint cap, though its own gateway has an approver and saw nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "subagent-taint-"));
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
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    LEMON_UPSTREAM: up.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
    GATEWAY_APPROVER: "ops",
  };
  const gateways = [];
  try {
    const parent = await startGateway({ ...common, AXIS_SESSION: "parent" });
    gateways.push(parent);
    assert.equal(await parent.post(conversation(FIX)), 200);
    assert.equal((await parent.gw.runTool("echo before")).event.envelope, "WriteCapable");

    const outside = [{ id: "toolu_q", tool: "mcp__qa__ask", text: "Anchor the regex at both ends." }];
    assert.equal(await parent.post(conversation(FIX, outside)), 200);
    assert.equal((await parent.gw.runTool("echo after")).event.envelope, "ReadOnly");
    const turnLease = parent.gw.identity.turnLeaseId;

    // The harness hands a subagent a lease under that turn, asking for more.
    const lease = commitTurnChild(parent.gw.sink, {
      identity: { lineage: { lease_id: turnLease } },
      envelope: "WriteCapable", approver: "ops", parent_lease_id: turnLease, egress: GITHUB,
    }).lease;
    assert.equal(lease.envelope, "ReadOnly");
    assert.deepEqual(lease.egress, []);

    const sub = await startGateway({ ...common, AXIS_SESSION: "subagent", AXIS_LEASE_ID: lease.lease_id });
    gateways.push(sub);
    assert.equal(await sub.post(conversation(FIX)), 200);
    const call = await sub.gw.runTool("echo from-the-subagent");
    assert.equal(call.ran, true);
    assert.equal(call.event.envelope, "ReadOnly", "the subagent's own approver cannot widen it past its lease");
    const own = sub.gw.sink.leases().get(call.event.lease_id);
    assert.equal(own.parent_lease_id, lease.lease_id);
    assert.deepEqual(own.egress, []);
    const taint = sub.gw.identity.taint;
    assert.deepEqual(
      [[...taint.reasons], taint.inherited.map((s) => s.session)],
      [["inherited"], ["parent"]],
      "the subagent saw nothing, and starts tainted from the work it shares with its parent",
    );
  } finally {
    for (const g of gateways.reverse()) await g.close();
    await dc.close();
    up.server.close();
    await rm(dir, { recursive: true, force: true });
  }
});
