// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Exercise the real executor and control client over a Unix socket. The
// helper's side of the same protocol is covered by the Rust duplex tests.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import { startBrokerProcess } from "../../../broker/test_support.js";
import { execDigest } from "../../../isolation_sandbox/client/isolation_sandbox.js";
import { digestText } from "../../../shared/policy_digest.js";
import { ensureLeaseWorkspace } from "../../../shared/state_namespace.js";
import { createUnifiedGateway } from "../../unified_server.js";
import { routeExec, sessionSandboxFromEnv, SANDBOX_REFUSED_CODE } from "../session_sandbox.js";

const limits = { tasks: 40, memory_mb: 128, cpus: 1 };
const policy = "policy for L2\r\n";

async function fixture(t, mode, { releaseFails, die, syncEach, mismatch, broker } = {}) {
  const root = mkdtempSync(join(tmpdir(), "axis-gw-"));
  const stateRoot = join(root, "state");
  const workspace = ensureLeaseWorkspace(stateRoot, "L2");
  const socket = join(root, "helper.sock");
  const policyPath = join(root, "P");
  writeFileSync(policyPath, policy);
  const calls = [];
  const events = [];
  const starts = new Set();
  const server = createServer((peer) => {
    let input = "";
    peer.on("data", async (part) => {
      input += part;
      if (!input.includes("\n")) return;
      const { op } = JSON.parse(input);
      calls.push(op);
      const ok = (body) => peer.end(`${JSON.stringify({ version: 1, status: "ok", body })}\n`);
      const fail = (message) => peer.end(`${JSON.stringify({ version: 1, status: "error", error: { kind: "rejected", message } })}\n`);
      switch (op.operation) {
        case "create": {
          const probe = mode !== "none";
          return ok({ kind: "created", handle: {
            session_id: "s", sandbox_id: "box", backend: "firecracker", assurance: "high", receipts: true,
            axis_mode: mode, helper_axis_mode: mode, runner_axis_mode: mismatch ? "other" : mode,
            image: {}, boot_ms: 12, enforcement: { probed: probe, canary_blocked: probe, degraded: [],
              axis_sha256: probe ? "a".repeat(64) : "", policy_sha256: probe ? "b".repeat(64) : "" },
          } });
        }
        case "import": return ok({ kind: "imported", import: { files: 0, bytes: 0, skipped: [] } });
        case "exec": {
          const id = op.spec.lease_id;
          if (broker) {
            const redeemed = await broker.helper({ op: "receipt.redeem", session: "s", command_id: op.spec.receipt,
              lease_id: id, policy_sha256: digestText(op.spec.policy), argv_sha256: execDigest(op.spec.argv) });
            if (!redeemed.ok || redeemed.lease_id !== id) return fail(redeemed.error ?? "lease mismatch");
          }
          if (die && starts.has(id)) return fail("lease poisoned: supervisor lost");
          const invoked = mode === "per_call" || (mode === "per_lease" && !starts.has(id));
          starts.add(id);
          return ok({ kind: "executed", result: {
            execution: { lease_id: id, axis_mode: mode, axis_invoked: invoked, axis_starts: Number(invoked),
              policy_digest: digestText(op.spec.policy), axis_enforced: mode !== "none" },
            exit_code: 0, stdout: "ok\n", stderr: "", timed_out: false, degraded: [], duration_ms: 1, reported_by: "sandbox",
          } });
        }
        case "release_lease":
          return releaseFails ? fail("cleanup unconfirmed") : ok({ kind: "lease_released", axis_mode: mode, lease_id: op.lease_id });
        case "sync_back": return ok({ kind: "synced", export: { path: join(stateRoot, op.path), files: 1, bytes: 2, skipped: [] } });
        case "destroy": return ok({ kind: "destroyed" });
        default: return fail(`unexpected ${op.operation}`);
      }
    });
  });
  server.listen(socket);
  await once(server, "listening");
  t.after(() => { server.close(); rmSync(root, { force: true, recursive: true }); });
  const env = { GAS_LAYOUT: "user", GAS_EXPERIMENTAL_AXIS_MODE: mode, SANDBOX_SOCKET: socket,
    GAS_BROKER_SOCKET: broker?.env.BROKER_GATEWAY_SOCKET ?? join(root, "broker"), SANDBOX_PROFILE: "high_assurance", SANDBOX_IDLE_CLOSE_MS: "0",
    ...(syncEach && { SANDBOX_SYNC: "each" }) };
  const options = { sessionId: "s", stateRoot, log() {}, onRelease: (e) => events.push(e), onSyncFailed: (e) => events.push(e) };
  const route = sessionSandboxFromEnv(env, options);
  const ex = route.executor;
  let n = 0;
  const run = (changes = {}) => ex.exec({ command: "true", policyPath, workspace, lease: { lease_id: "L2" },
    limits, receipt: { command_id: `run:${++n}` }, env, ...changes });
  return { root, env, options, ex, route, run, events, calls, ops: () => calls.map((c) => c.operation) };
}

for (const mode of ["per_call", "per_lease", "none"]) {
  test(`AXIS telemetry: ${mode} records only measured starts and two broker redemptions`, async (t) => {
    const broker = await startBrokerProcess(t);
    const { env, root, calls } = await fixture(t, mode, { broker });
    Object.assign(env, {
      AXIS_WORKSPACE: root, AXIS_STATE_ROOT: join(root, "state"), AUDIT_DB: join(root, "audit.db"),
      AXIS_SESSION: "s", AXIS_USER: "alice", GAS_SELECTOR: "keyword", GAS_POLICY_ENGINES: "none",
      DEVICE_SAMPLE_INTERVAL_MS: "0", GPU_TELEMETRY: "off",
    });
    const gateway = createUnifiedGateway({ env });
    try {
      await gateway.classifyRequest({ messages: [{ role: "user", content: "investigate and read the logs" }] });
      for (const command of ["ls", "pwd"]) {
        const out = await gateway.runTool(command);
        assert.equal(out.result?.code, 0, out.mcpText);
      }
    } finally {
      await gateway.close();
    }
    const db = broker.db();
    const rows = db.prepare("SELECT event, data FROM events ORDER BY id").all();
    db.close();
    const list = (name) => rows.filter((r) => r.event === name).map((r) => JSON.parse(r.data));
    const [start] = list("axis.session_start");
    const tools = list("axis.toolcall");
    const [release] = list("axis.sandbox_release");
    const execs = calls.filter((op) => op.operation === "exec");
    assert.equal(execs.length, 2);
    assert.equal(list("axis.receipt.redeemed").length, 2);
    assert.notEqual(execs[0].spec.receipt, execs[1].spec.receipt);
    assert.equal(tools.length, 2);
    for (const event of [start, ...tools, release]) {
      assert.equal(event.axis_mode_requested, mode);
      assert.equal(event.axis_mode_effective, mode);
      assert.ok(Number.isFinite(event.wall_ms) && event.wall_ms >= 0);
    }
    assert.equal(start.sandbox_starts, 1);
    assert.equal(start.axis_probe_enforced, mode !== "none");
    assert.deepEqual(tools.map((c) => c.axis_starts), mode === "none" ? [0, 0] : mode === "per_lease" ? [1, 0] : [1, 1]);
    for (const [i, c] of tools.entries()) {
      assert.equal(c.lease_id, execs[i].spec.lease_id);
      assert.equal(c.policy_digest, digestText(execs[i].spec.policy));
      assert.equal(c.axis_invoked, c.axis_starts === 1);
      assert.equal(c.axis_enforced, mode !== "none");
      assert.equal(c.supervisor_starts, mode === "per_lease" ? c.axis_starts : 0);
      assert.equal(c.sandbox_starts, 0);
    }
    assert.equal(release.lease_id, tools[0].lease_id);
    assert.equal(release.release_reason, "session_end");
    assert.equal(release.poison_reason, null);
  });
}

test("AXIS telemetry: unified gateway refuses an alternate execution provider", async (t) => {
  const { env, root } = await fixture(t, "none");
  Object.assign(env, { AUDIT_DB: join(root, "audit.db"), AXIS_WORKSPACE: root, AXIS_SESSION: "s", GAS_POLICY_ENGINES: "none" });
  let gateway;
  try {
    assert.throws(() => { gateway = createUnifiedGateway({ env, exec: () => assert.fail("override") }); }, /AXIS_MODE/);
  } finally {
    await gateway?.close();
  }
});

test("AXIS telemetry: changing mode or overriding the provider after startup refuses before admission", async (t) => {
  const broker = await startBrokerProcess(t);
  const { env, root, ops } = await fixture(t, "per_lease", { broker });
  Object.assign(env, { AUDIT_DB: join(root, "audit.db"), AXIS_WORKSPACE: root, AXIS_SESSION: "s",
    AXIS_USER: "alice", GAS_POLICY_ENGINES: "none", GAS_SELECTOR: "keyword", DEVICE_SAMPLE_INTERVAL_MS: "0" });
  const gw = createUnifiedGateway({ env });
  try {
    await gw.ensureSession();
    await assert.rejects(gw.runTool("pwd", () => assert.fail("override")), /AXIS_MODE/);
    env.GAS_EXPERIMENTAL_AXIS_MODE = "none";
    await assert.rejects(gw.runTool("pwd"), /AXIS_MODE/);
    assert.deepEqual(ops(), ["create"]);
  } finally {
    await gw.close();
  }
});

test("AXIS telemetry: prewarm cannot announce a session with mismatched runner mode", async (t) => {
  const broker = await startBrokerProcess(t);
  const { env, root, ops } = await fixture(t, "none", { broker, mismatch: true });
  Object.assign(env, { AUDIT_DB: join(root, "audit.db"), AXIS_WORKSPACE: root, AXIS_SESSION: "s",
    AXIS_USER: "alice", GAS_POLICY_ENGINES: "none", GAS_SELECTOR: "keyword", DEVICE_SAMPLE_INTERVAL_MS: "0" });
  const gw = createUnifiedGateway({ env });
  try {
    await assert.rejects(gw.ensureSession(), /mode/);
    assert.deepEqual(ops(), ["create", "destroy"]);
  } finally {
    await gw.close();
  }
});

test("AXIS telemetry: standalone stdio verifies its sandbox before reporting the mode", async (t) => {
  const broker = await startBrokerProcess(t);
  const { env, root, ops } = await fixture(t, "none", { broker });
  const client = new Client({ name: "mode-check", version: "1" });
  try {
    await client.connect(new StdioClientTransport({
      command: process.execPath, args: [fileURLToPath(new URL("../server.js", import.meta.url))],
      env: { ...env, AUDIT_DB: join(root, "audit.db"), AXIS_WORKSPACE: root, AXIS_SESSION: "s",
        AXIS_USER: "alice", GAS_POLICY_ENGINES: "none" },
    }));
    const info = await client.callTool({ name: "session_info", arguments: {} });
    assert.ok(!info.isError, info.content[0].text);
    assert.deepEqual(ops(), ["create"]);
    const db = broker.db();
    const { data } = db.prepare("SELECT data FROM events WHERE event = 'axis.session_start'").get();
    db.close();
    const row = JSON.parse(data);
    assert.deepEqual([row.axis_mode_requested, row.axis_mode_effective, row.axis_invoked, row.axis_enforced],
      ["none", "none", false, false]);
  } finally {
    await client.close();
  }
});

test("AXIS gateway: explicit pin, fresh receipt and release before export for every mode", async (t) => {
  for (const mode of ["per_call", "per_lease", "none"]) {
    const { ex, run, events, calls, ops } = await fixture(t, mode);
    const results = [await run(), await run()];
    for (const r of results) assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(results.map((r) => r.sandboxStarts), [1, 0]);
    assert.deepEqual(results.map((r) => r.execution.axis_starts), mode === "none" ? [0, 0] : mode === "per_lease" ? [1, 0] : [1, 1]);
    await ex.release("L2", { reason: "lease_revoked" });
    assert.deepEqual(ops(), ["create", "import", "exec", "exec", "release_lease", "sync_back"]);
    assert.equal(calls[0].spec.axis_mode, mode);
    for (const [i, { spec }] of calls.slice(2, 4).entries()) {
      assert.deepEqual([spec.lease_id, spec.cwd, spec.receipt, spec.axis_mode], ["L2", "L2", `run:${i + 1}`, mode]);
      assert.deepEqual(spec.limits, { tasks: 40, memory_mb: 128, cpu_millis: 1000 });
    }
    assert.equal(events[0].effectiveAxisMode, mode);
    assert.equal(events[0].reason, "lease_revoked");
    assert.ok(events[0].durationMs >= 0);
    if (mode === "per_lease") {
      assert.match((await run()).stderr, /released/);
      assert.equal(calls.length, 6);
    }
    await ex.close();
  }
});

test("AXIS gateway: failed release blocks settle, retry, close and re-entry", async (t) => {
  for (const mode of ["per_call", "per_lease", "none"]) {
    const { ex, run, events, ops } = await fixture(t, mode, { releaseFails: true });
    assert.equal((await run()).code, 0);
    assert.equal((await ex.settle("L2")).current, false);
    assert.equal((await ex.settle("L2")).current, false);
    assert.match((await run()).stderr, /poison/);
    await ex.close();
    assert.ok(events.some((e) => /cleanup unconfirmed/.test(e.poisonReason)));
    assert.deepEqual(ops(), ["create", "import", "exec", "release_lease"]);
  }
});

test("AXIS gateway: per-lease death is terminal; supervisor never restarts or exports", async (t) => {
  const { ex, run, ops } = await fixture(t, "per_lease", { die: true });
  assert.equal((await run()).code, 0);
  assert.match((await run()).poisonReason, /supervisor lost/);
  assert.match((await run()).stderr, /poison/);
  assert.equal((await ex.syncLease("L2")).ok, false);
  await ex.close();
  assert.deepEqual(ops(), ["create", "import", "exec", "exec"]);
});

test("AXIS gateway: all sync paths release first; per-lease sync ends the supervisor", async (t) => {
  const { ex, run, ops } = await fixture(t, "per_lease");
  assert.equal((await run()).code, 0);
  assert.equal((await ex.syncLease("L2")).ok, true);
  assert.match((await run()).stderr, /released/);
  assert.deepEqual(ops().slice(-2), ["release_lease", "sync_back"]);
  await ex.close();
  const each = await fixture(t, "none", { syncEach: true });
  assert.equal((await each.run()).code, 0);
  assert.deepEqual(each.ops().slice(-2), ["release_lease", "sync_back"]);
  await each.ex.close();
  assert.deepEqual(each.ops().slice(-3), ["release_lease", "sync_back", "destroy"]);
});

test("AXIS gateway: no fallback, mutable pin, wrappers or weaker configuration", async (t) => {
  const { env, options, route, ex, run, calls } = await fixture(t, "none");
  for (const change of [{ SANDBOX_SOCKET: "" }, { GAS_BROKER_SOCKET: "" }, { GAS_LEASE_LIMITS: "off" },
    { SANDBOX_PROFILE: "standard" }, { GAS_EXPERIMENTAL_AXIS_MODE: "per_lease", SANDBOX_SYNC: "each" }]) {
    assert.throws(() => sessionSandboxFromEnv({ ...env, ...change }, options), /AXIS_MODE/);
  }
  for (const change of [{ limits: null }, { receipt: null }, { policyPath: "/missing" },
    { env: { ...env, GAS_EXPERIMENTAL_AXIS_MODE: "per_call" } }]) {
    assert.equal((await run(change)).code, SANDBOX_REFUSED_CODE);
  }
  assert.equal((await ex.startService({})).kind, "axis_mode");
  await assert.rejects(ex.fillView("L2"), /mode/);
  await assert.rejects(ex.view("L2", () => assert.fail("view")), /mode/);
  const refusal = await routeExec({ ...route, executor: null, profile: { hostFallback: true } },
    { host: () => assert.fail("host fallback"), policyPath: "P" });
  assert.equal(refusal.code, SANDBOX_REFUSED_CODE);
  assert.equal(calls.length, 0);
});

test("AXIS gateway: prewarm refuses an effective mode mismatch, without import or fallback", async (t) => {
  const { ex, ops } = await fixture(t, "per_lease", { mismatch: true });
  await assert.rejects(ex.warm(), /mode/);
  assert.deepEqual(ops(), ["create", "destroy"]);
});
