// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The per-SESSION sandbox manager boots ONE sandbox per session and runs every
// lease's calls inside it, carrying the acting lease's AXIS policy per exec.
// Proven here with a fake helper (no real microVM): one boot across many leases,
// per-lease policy forwarded, policy switches with the lease, fail-closed.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  SessionSandboxManager,
  refusedResult,
  SANDBOX_REFUSED_CODE,
  sandboxProfile,
} from "../session_sandbox.js";
import { SandboxError } from "../../../isolation_sandbox/client/isolation_sandbox.js";

/** A fake SessionSandbox: records exec calls, returns a canned result. */
function fakeSandbox(id = "sbx-1", { backend = "firecracker", assurance = "high" } = {}) {
  const execs = [];
  let closed = false;
  return {
    execs,
    isClosed: () => closed,
    handle: { sandbox_id: id },
    async exec(spec) {
      execs.push(spec);
      return {
        code: 0,
        stdout: `ran: ${spec.command}`,
        stderr: "",
        stdoutRaw: "",
        stderrRaw: "",
        timedOut: false,
        durationMs: 1,
      };
    },
    bindInfo() {
      return { sandbox_id: id, backend, assurance, enforcing: true };
    },
    async close() {
      closed = true;
      return null;
    },
  };
}

test("one session sandbox is booted once and reused across many leases", async () => {
  let creates = 0;
  const sb = fakeSandbox("sbx-session");
  const mgr = new SessionSandboxManager({
    socketPath: "/tmp/x.sock",
    sessionId: "s1",
    create: async () => {
      creates += 1;
      return sb;
    },
  });

  // Three calls, three different leases (different policies) — one boot.
  const r1 = await mgr.exec({ command: "ls", policyContent: "P_READONLY" });
  const r2 = await mgr.exec({ command: "pytest", policyContent: "P_EXECLOCAL" });
  const r3 = await mgr.exec({ command: "grep x", policyContent: "P_READONLY" });

  assert.equal(creates, 1, "sandbox booted exactly once for the session");
  assert.equal(sb.execs.length, 3);
  // The acting lease's policy content is forwarded per call, and switches with it.
  assert.equal(sb.execs[0].policyContent, "P_READONLY");
  assert.equal(sb.execs[1].policyContent, "P_EXECLOCAL");
  assert.equal(sb.execs[2].policyContent, "P_READONLY");
  // Same sandbox id on every result (one session boundary).
  assert.equal(r1.sandboxId, "sbx-session");
  assert.equal(r2.sandboxId, "sbx-session");
  assert.equal(r3.sandboxId, "sbx-session");
  assert.equal(r2.sandboxBackend, "firecracker");
  assert.equal(r2.sandboxAssurance, "high");
});

test("calls are serialized (one runner at a time)", async () => {
  let active = 0;
  let maxActive = 0;
  const mgr = new SessionSandboxManager({
    socketPath: "/tmp/x.sock",
    sessionId: "s1",
    create: async () => ({
      handle: { sandbox_id: "sbx" },
      async exec() {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 5));
        active -= 1;
        return { code: 0, stdout: "", stderr: "", timedOut: false, durationMs: 1 };
      },
      bindInfo: () => ({ sandbox_id: "sbx", backend: "oci", assurance: "low", enforcing: true }),
      async close() {},
    }),
  });
  await Promise.all([
    mgr.exec({ command: "a" }),
    mgr.exec({ command: "b" }),
    mgr.exec({ command: "c" }),
  ]);
  assert.equal(maxActive, 1, "never two execs in flight at once");
});

test("a lease policy with no content leaves the sandbox on its baked default", async () => {
  const sb = fakeSandbox();
  const mgr = new SessionSandboxManager({
    socketPath: "/tmp/x.sock",
    sessionId: "s1",
    create: async () => sb,
  });
  await mgr.exec({ command: "ls", policyContent: null });
  assert.equal(sb.execs[0].policyContent, null);
});

test("fail-closed: a sandbox that will not boot refuses the call (not host fallback)", async () => {
  const mgr = new SessionSandboxManager({
    socketPath: "/tmp/x.sock",
    sessionId: "s1",
    create: async () => {
      throw new SandboxError("unavailable", "helper down");
    },
  });
  const r = await mgr.exec({ command: "ls", policyContent: "P" });
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.match(r.stderr, /session sandbox refused \(unavailable\)/);
});

test("high_assurance refuses a backend weaker than a microVM", async () => {
  const mgr = new SessionSandboxManager({
    socketPath: "/tmp/x.sock",
    sessionId: "s1",
    requireAssurance: "high",
    create: async () => fakeSandbox("sbx", { backend: "oci", assurance: "low" }),
  });
  const r = await mgr.exec({ command: "ls", policyContent: "P" });
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.match(r.stderr, /assurance low\) is not high/);
});

test("close() destroys the one session sandbox", async () => {
  const sb = fakeSandbox();
  const mgr = new SessionSandboxManager({
    socketPath: "/tmp/x.sock",
    sessionId: "s1",
    create: async () => sb,
  });
  await mgr.exec({ command: "ls" });
  await mgr.close();
  assert.equal(sb.isClosed(), true);
  // After close the session is ending: further calls refuse.
  const r = await mgr.exec({ command: "ls" });
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.match(r.stderr, /closing/);
});

test("sandboxProfile: standard vs high_assurance", () => {
  assert.equal(sandboxProfile({}).requireAssurance, null);
  assert.equal(sandboxProfile({ SANDBOX_PROFILE: "standard" }).requireAssurance, null);
  assert.equal(sandboxProfile({ SANDBOX_PROFILE: "high_assurance" }).requireAssurance, "high");
});

test("refusedResult shape is a clean sandbox_error", () => {
  const r = refusedResult("timeout", "slow");
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.equal(r.timedOut, true);
  assert.match(r.stderr, /session sandbox refused \(timeout\): slow/);
});
