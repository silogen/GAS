// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Unified gateway: prove the in-process seam. The inference path classifies a
// turn into memory; the tool path reads memory (no ledger round-trip) and mints
// the turn child under the right envelope policy. A second turn gets its own
// lease + policy. Also a smoke test that the one HTTP server routes both planes.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { selectPolicyForLease, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";

const okExec = async () => ({
  code: 0, stdout: "ok", stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1,
});

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

async function writeReplay(dir, name, scores) {
  const p = join(dir, name);
  await writeFile(p, JSON.stringify({ replay: true, threshold: 0.7, questions: scores }));
  return p;
}

async function withGateway(fn) {
  const dir = await mkdtemp(join(tmpdir(), "unified-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "gw",
    AXIS_USER: "alice",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await fn({ gw, env, dir });
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("inference classify sets memory and mints the turn child; tool call reuses it (no ledger read)", async () => {
  await withGateway(async ({ gw, env, dir }) => {
    const invest = await writeReplay(dir, "inv.json",
      { Investigation: { noul: 0.98 }, Testing: { noul: 0.1 }, Remediation: { noul: 0.1 }, Research: { noul: 0.1 } });
    const testing = await writeReplay(dir, "test.json",
      { Investigation: { noul: 0.1 }, Testing: { noul: 0.95 }, Remediation: { noul: 0.1 }, Research: { noul: 0.1 } });

    // Turn 1 — Investigation → ReadOnly
    env.AXIS_JEV_REPLAY = invest;
    const c1 = await gw.classifyRequest(newTurn("look at the logs"));
    assert.equal(c1.classified, true);
    assert.equal(c1.envelope, "ReadOnly");
    const mintedAtClassify = gw.identity.lineage.lease_id;
    assert.notEqual(mintedAtClassify, gw.identity.lineage.campaign_id);
    const r1 = await gw.runTool("grep bug src");
    assert.equal(r1.event.lease_id, mintedAtClassify);
    assert.equal(r1.ran, true);
    assert.equal(r1.event.envelope, "ReadOnly");
    const leaseA = r1.event.lease_id;
    assert.equal(r1.event.policy_digest, verifyEnvelopePolicyDigest("ReadOnly", env).actual);

    // Turn 2 — Testing → ExecuteLocal, a DIFFERENT lease + policy
    env.AXIS_JEV_REPLAY = testing;
    const c2 = await gw.classifyRequest(newTurn("run the tests"));
    assert.equal(c2.envelope, "ExecuteLocal");
    const r2 = await gw.runTool("pytest -q");
    assert.equal(r2.event.envelope, "ExecuteLocal");
    assert.notEqual(r2.event.lease_id, leaseA);
    // The shipped catalog grants Testing the rocm capability: ExecuteLocal composed with it.
    assert.equal(r2.event.policy_digest, selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["rocm"] }, env).policyDigest);

    // Audit DB: one root, two children (the classification is also recorded).
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const roots = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL").all();
    assert.equal(roots.length, 1);
    const kids = db.prepare("SELECT envelope FROM leases WHERE parent_lease_id = ?").all(roots[0].lease_id);
    assert.deepEqual(kids.map((k) => k.envelope).sort(), ["ExecuteLocal", "ReadOnly"]);
    const cls = db.prepare("SELECT COUNT(*) n FROM events WHERE event='llm.turn_classified'").get();
    assert.equal(cls.n, 2);
    db.close();
  });
});

test("a ReadOnly turn's Testing row is a sibling at its own envelope, beside the turn lease", async () => {
  await withGateway(async ({ gw, env, dir }) => {
    const both = await writeReplay(dir, "both.json", {
      Investigation: { noul: 0.98 },
      Testing: { noul: 0.91 },
      Remediation: { noul: 0.1 },
      Research: { noul: 0.1 },
    });
    env.AXIS_JEV_REPLAY = both;
    const c = await gw.classifyRequest(newTurn("investigate and reproduce"));
    assert.equal(c.envelope, "ReadOnly");
    const byLabel = Object.fromEntries(
      (gw.identity.catalogAdmit?.authorities || []).map((a) => [a.label, a]),
    );
    const turnLease = gw.identity.turnLeaseId;
    assert.equal(byLabel.Investigation?.mint, true);
    assert.equal(byLabel.Investigation?.turn_row, true);
    assert.equal(byLabel.Investigation?.lease_id, turnLease);
    assert.equal(byLabel.Testing?.mint, true);
    const testing = gw.sink.leases().get(byLabel.Testing.lease_id);
    assert.equal(testing.envelope, "ExecuteLocal");
    assert.equal(testing.parent_lease_id, gw.sink.leases().get(turnLease).parent_lease_id);
    assert.equal(gw.sink.leases().get(turnLease).envelope, "ReadOnly");
  });
});

test("a turn that runs ReadOnly though no catalog row made it so says why after a failed call; a ReadOnly row's turn does not", async () => {
  await withGateway(async ({ gw, env, dir }) => {
    const failing = async () => ({ code: 1, stdout: "", stderr: "cat: missing.txt: No such file or directory", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
    const note = async () => (await gw.runTool("cat missing.txt", failing)).mcpText.split("\n").at(-1);
    const low = { Investigation: { noul: 0.1 }, Testing: { noul: 0.1 }, Remediation: { noul: 0.1 }, Research: { noul: 0.1 } };

    await gw.classifyRequest(newTurn("look at the logs"));
    assert.match(
      await note(),
      /^\[envelope ReadOnly: read-only workspace, no network; turn \d+: no turn classifier is set \(GAS_SELECTOR, AXIS_JEV_REPLAY or JEV_LIVE\), so this turn is ReadOnly\]$/,
      "no classifier to ask",
    );

    env.AXIS_JEV_REPLAY = join(dir, "missing.json");
    await gw.classifyRequest(newTurn("look at the logs"));
    assert.match(await note(), /^\[envelope ReadOnly: read-only workspace, no network; turn \d+: classification failed, so this turn is ReadOnly\]$/, "a replay it cannot read");

    env.AXIS_JEV_REPLAY = await writeReplay(dir, "none.json", low);
    await gw.classifyRequest(newTurn("what time is it"));
    assert.match(await note(), /^\[envelope ReadOnly: read-only workspace, no network; turn \d+: no catalog row matched what was asked, so this turn is ReadOnly\]$/);
    assert.equal(gw.identity.classification.why, "no_row");

    env.AXIS_JEV_REPLAY = await writeReplay(dir, "inv.json", { ...low, Investigation: { noul: 0.98 } });
    await gw.classifyRequest(newTurn("look at the logs"));
    assert.equal(await note(), "[envelope ReadOnly: read-only workspace, no network]");
    assert.equal(gw.identity.classification, null);
  });
});

test("tool call with no prior classification stays on the root (legacy fallback)", async () => {
  await withGateway(async ({ gw }) => {
    const r = await gw.runTool("echo hi");
    assert.equal(r.ran, true);
    // No turn classified → acting lease is the root → no envelope stamped.
    assert.equal(r.event.envelope, undefined);
  });
});

test("one HTTP server routes both planes (inference passthrough + /mcp)", async () => {
  await withGateway(async ({ gw }) => {
    await new Promise((res) => gw.httpServer.listen(0, res));
    const port = gw.httpServer.address().port;
    const withTimeout = (p) => Promise.race([
      p,
      new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 8000)),
    ]);
    // Inference path: routing reached the inference plane and returned SOME status
    // (502 when the upstream is unreachable; whatever the upstream gives otherwise).
    // Environment-independent — just assert the server routed and responded.
    const inf = await withTimeout(
      fetch(`http://127.0.0.1:${port}/v1/models`, { signal: AbortSignal.timeout(6000) }),
    ).catch((e) => ({ status: 0, err: e }));
    assert.ok(typeof inf.status === "number" && inf.status > 0, `inference routed (status ${inf.status})`);
    // /mcp accepts a JSON-RPC POST and returns a response (transport mounted).
    const mcp = await withTimeout(fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {
        protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "t", version: "0" } } }),
    }));
    assert.ok(mcp.status >= 200 && mcp.status < 500, `/mcp status ${mcp.status}`);
    await new Promise((res) => gw.httpServer.close(res));
  });
});
