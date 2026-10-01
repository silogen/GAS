// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { LeaseSandboxPool, SANDBOX_REFUSED_CODE, sandboxProfile } from "../src/lease_sandbox.js";
import { classifyToolCall } from "../src/disposition.js";
import { SandboxError } from "../../isolation_sandbox/client/isolation_sandbox.js";

function workspace() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lease-ws-"));
  fs.mkdirSync(path.join(dir, "inbox"));
  return dir;
}

function fakeFactory({ failCreate, failExec, failSync, execDelayMs = 0, backend = "fake", assurance, enforcing = true } = {}) {
  const calls = [];
  let n = 0;
  let running = 0;
  calls.maxRunning = 0;
  const create = async (opts) => {
    calls.push(["create", opts.lease.lease_id, opts.workspaceSource]);
    if (failCreate) throw new SandboxError(failCreate, "no microVM");
    const id = `sbx-${++n}`;
    return {
      handle: { sandbox_id: id },
      bindInfo: () => ({ sandbox_id: id, backend, assurance, boot_ms: 1, enforcing }),
      importPath: async (p) => calls.push(["import", id, p]),
      exec: async ({ command }) => {
        calls.push(["exec", id, command]);
        calls.maxRunning = Math.max(calls.maxRunning, ++running);
        try {
          if (execDelayMs) await new Promise((r) => setTimeout(r, execDelayMs));
          if (failExec instanceof Error) throw failExec;
          if (failExec) throw new SandboxError(failExec, "gone");
          return { code: 0, stdout: "ok", stderr: "", stdoutRaw: "ok", stderrRaw: "", timedOut: false };
        } finally {
          running--;
        }
      },
      syncBack: async ({ keep }) => {
        calls.push(["sync_back", id, keep.join(",")]);
        if (failSync) throw new SandboxError(failSync, "sync failed");
      },
      close: async () => calls.push(["destroy", id]),
    };
  };
  return { create, calls };
}

const lease = { lease_id: "L2", campaign_id: "L1", lease_epoch: 3 };

test("one sandbox per lease, reused across calls", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const [a, b] = await Promise.all([
    pool.exec({ command: "true", workspace: ws, lease, env: {} }),
    pool.exec({ command: "true", workspace: ws, lease, env: {} }),
  ]);
  await pool.exec({ command: "true", workspace: ws, lease: { lease_id: "L3" }, env: {} });
  assert.equal(a.sandboxId, "sbx-1");
  assert.equal(b.sandboxId, "sbx-1");
  assert.deepEqual(
    calls.filter((c) => c[0] === "create"),
    [["create", "L2", ws], ["create", "L3", ws]],
  );
  await pool.closeAll();
  assert.deepEqual(
    calls.filter((c) => c[0] === "sync_back" || c[0] === "destroy").map((c) => c.join(" ")).sort(),
    ["destroy sbx-1", "destroy sbx-2", "sync_back sbx-1 inbox", "sync_back sbx-2 inbox"],
  );
  assert.equal(pool.leases.size, 0);
});

test("inbox is imported only when the host copy changed", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(calls.filter((c) => c[0] === "import").length, 0);
  fs.writeFileSync(path.join(ws, "inbox", "env-1.json"), "{}");
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.deepEqual(calls.filter((c) => c[0] === "import"), [["import", "sbx-1", "inbox"]]);
});

test("SANDBOX_SYNC=each syncs back after every call", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create, syncEach: true });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(calls.filter((c) => c[0] === "sync_back").length, 2);
});

test("ulimit caps are applied inside the sandbox too", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  await pool.exec({ command: "make", workspace: ws, lease, env: { AXIS_ULIMIT_NPROC: "64" } });
  assert.deepEqual(calls.find((c) => c[0] === "exec"), ["exec", "sbx-1", "ulimit -u 64; make"]);
});

test("a sandbox that cannot start fails closed as sandbox_error and is retried", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory({ failCreate: "not_enforcing" });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const result = await pool.exec({ command: "rm -rf /", workspace: ws, lease, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.match(result.stderr, /not_enforcing/);
  const d = classifyToolCall({ admitted: true, result, stderrRaw: result.stderrRaw, stdoutRaw: result.stdoutRaw });
  assert.equal(d.outcome, "sandbox_error");
  assert.equal(pool.leases.size, 0);
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(calls.filter((c) => c[0] === "create").length, 2);
  assert.equal(calls.filter((c) => c[0] === "exec").length, 0);
});

test("a sandbox the helper lost is released (sync-back tried, event recorded), not reused", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory({ failExec: "not_found" });
  const released = [];
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create, onRelease: (r) => released.push(r) });
  const result = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.equal(pool.leases.size, 0);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(calls.slice(-2).map((c) => c[0]), ["sync_back", "destroy"]);
  assert.deepEqual(released.map((r) => r.reason), ["sandbox_lost"]);
});

test("calls of one lease run one at a time", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory({ execDelayMs: 20 });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const results = await Promise.all(
    [1, 2, 3].map(() => pool.exec({ command: "true", workspace: ws, lease, env: {} })),
  );
  assert.deepEqual(results.map((r) => r.code), [0, 0, 0]);
  assert.equal(calls.maxRunning, 1);
});

test("an unexpected error fails the call closed instead of throwing", async () => {
  const ws = workspace();
  const { create } = fakeFactory({ failExec: new TypeError("bad handle") });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const result = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.match(result.stderr, /refused \(internal\): bad handle/);
  assert.equal(pool.leases.size, 1);
});

test("a helper that does not answer in time is recorded as a timeout", async () => {
  const ws = workspace();
  const { create } = fakeFactory({ failExec: "timeout" });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const result = await pool.exec({ command: "sleep 999", workspace: ws, lease, env: {} });
  assert.equal(result.timedOut, true);
  const d = classifyToolCall({ admitted: true, result, stderrRaw: result.stderrRaw, stdoutRaw: result.stdoutRaw });
  assert.equal(d.outcome, "timeout");
});

test("SANDBOX_SYNC=each: a failed sync-back keeps the command's result", async () => {
  const ws = workspace();
  const { create } = fakeFactory({ failSync: "unavailable" });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create, syncEach: true });
  const result = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(result.code, 0);
  assert.equal(result.sandboxId, "sbx-1");
});

test("once the session is closing no sandbox is created", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  await pool.closeAll();
  const result = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.match(result.stderr, /refused \(closing\)/);
  assert.equal(await pool.warm({ lease, workspace: ws }), null);
  assert.equal(calls.length, 0);
});

test("a failed request on a live sandbox keeps it", async () => {
  const ws = workspace();
  const { create } = fakeFactory({ failExec: "invalid_request" });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(pool.leases.size, 1);
});

test("no lease workspace refuses without creating anything", async () => {
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const result = await pool.exec({ command: "true", workspace: undefined, lease, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.equal(calls.length, 0);
});

test("warm boots once; the first call reuses it; a failed warm is retried", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const info = await pool.warm({ lease, workspace: ws });
  assert.equal(info.sandbox_id, "sbx-1");
  const r = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(r.sandboxId, "sbx-1");
  assert.equal(calls.filter((c) => c[0] === "create").length, 1);

  const failing = new LeaseSandboxPool({
    socketPath: "/x",
    sessionId: "s",
    create: fakeFactory({ failCreate: "unavailable" }).create,
  });
  assert.equal(await failing.warm({ lease, workspace: ws }), null);
  assert.equal(failing.leases.size, 0);
});

test("release syncs back then destroys; unknown lease is a no-op", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory();
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  await pool.release("L2", { reason: "lease_revoked" });
  assert.deepEqual(calls.slice(-2).map((c) => c[0]), ["sync_back", "destroy"]);
  assert.equal(await pool.release("L2"), null);
});

test("release reports the sandbox and what sync-back refused", async () => {
  const ws = workspace();
  const { create } = fakeFactory();
  const synced = { files: 1, bytes: 4, skipped: [".envrc (refused)", "leak (Symlink)"] };
  const released = [];
  const pool = new LeaseSandboxPool({
    socketPath: "/x",
    sessionId: "s",
    create: async (opts) => ({ ...(await create(opts)), syncBack: async () => synced }),
    onRelease: (r) => released.push(r),
  });
  await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(await pool.release("L2", { reason: "session_end" }), synced);
  assert.deepEqual(released, [
    { leaseId: "L2", sandboxId: "sbx-1", backend: "fake", assurance: null, reason: "session_end", synced },
  ]);
});

test("calls report which backend ran them", async () => {
  const ws = workspace();
  const { create } = fakeFactory({ backend: "container", assurance: "low" });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create });
  const r = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(r.sandboxBackend, "container");
  assert.equal(r.sandboxAssurance, "low");
});

test("high assurance refuses and destroys a sandbox weaker than a microVM", async () => {
  const ws = workspace();
  const { create, calls } = fakeFactory({ backend: "container", assurance: "low" });
  const pool = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create, requireAssurance: "high" });
  const result = await pool.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.match(result.stderr, /refused \(assurance\):.*backend container \(assurance low\) is not high/);
  assert.deepEqual(calls.map((c) => c[0]), ["create", "destroy"]);
  assert.equal(pool.leases.size, 0);
  assert.equal(await pool.warm({ lease, workspace: ws }), null);

  const microvm = fakeFactory({ backend: "firecracker", assurance: "high" });
  const strict = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create: microvm.create, requireAssurance: "high" });
  assert.equal((await strict.exec({ command: "true", workspace: ws, lease, env: {} })).code, 0);

  const unenforced = fakeFactory({ backend: "firecracker", assurance: "high", enforcing: false });
  const refusing = new LeaseSandboxPool({ socketPath: "/x", sessionId: "s", create: unenforced.create, requireAssurance: "high" });
  const r = await refusing.exec({ command: "true", workspace: ws, lease, env: {} });
  assert.match(r.stderr, /refused \(assurance\):.*does not report AXIS enforcing/);
  assert.deepEqual(unenforced.calls.map((c) => c[0]), ["create", "destroy"]);
});

test("SANDBOX_PROFILE: unset is standard; anything else fails closed to high assurance", () => {
  assert.deepEqual(sandboxProfile({}), { name: "standard", requireAssurance: null, hostFallback: true });
  assert.equal(sandboxProfile({ SANDBOX_PROFILE: "standard" }).hostFallback, true);
  for (const value of ["high_assurance", "high-assurance", "HIGH"]) {
    const p = sandboxProfile({ SANDBOX_PROFILE: value });
    assert.equal(p.name, "high_assurance");
    assert.equal(p.requireAssurance, "high");
    assert.equal(p.hostFallback, false);
  }
});
