// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { setEntries, stageSet } from "../../../shared/developer_skills.js";
import { perCallPin, perCallEvidence } from "../../../shared/testing/sandbox_evidence.js";
import { treeDigest } from "../../../shared/skills.js";
import {
  DEFAULT_IDLE_CLOSE_MS,
  developerSkillsMismatch,
  LEASE_ENDED_ON,
  RELEASE_ON,
  SANDBOX_LOST,
  SessionSandboxExecutor,
  inSandboxDir,
  SANDBOX_REFUSED_CODE,
  idleCloseMsFromEnv,
  callLimits,
  packBlockReason,
  refusedResult,
  routeExec,
  sandboxProfile,
  harnessLaunchFromEnv,
  harnessStartReasons,
  nativeFileToolsStartReasons,
  channelGidFromEnv,
  sessionSandboxFromEnv,
} from "../session_sandbox.js";
import { classifyToolCall } from "../disposition.js";
import { ensureLeaseWorkspace } from "../../../shared/state_namespace.js";
import { harnessDigest, SandboxError } from "../../../isolation_sandbox/client/isolation_sandbox.js";

function stateRoot() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "session-state-"));
}

function fakeFactory({ failCreate, failExec, failSync, execDelayMs = 0, backend = "fake", assurance, enforcing = true, receipts, skillsDigest, image = {} } = {}) {
  const calls = [];
  let n = 0;
  let running = 0;
  calls.maxRunning = 0;
  calls.execLimits = [];
  calls.execStable = [];
  calls.harnessSpecs = [];
  calls.createOpts = [];
  const create = async (opts) => {
    calls.push(["create", opts.workspaceSource, opts.emptyWorkspace]);
    calls.createOpts.push(opts);
    if (failCreate) throw new SandboxError(failCreate, "no microVM");
    const id = `sbx-${++n}`;
    return {
      handle: { ...perCallPin, sandbox_id: id, image: { ...(skillsDigest ? { skills_digest: skillsDigest } : {}), ...image } },
      bindInfo: () => ({ ...perCallPin, sandbox_id: id, backend, assurance, boot_ms: 1, enforcing, receipts }),
      importPath: async (p) => calls.push(["import", id, p]),
      startHarness: async (spec) => {
        calls.push(["start_harness", spec?.argv?.[0], spec?.wait]);
        calls.harnessSpecs.push(spec);
        return { pid: 9, uid: 10000, waited: Boolean(spec?.wait), exit_code: spec?.wait ? 0 : null, stdout: "", stderr: "" };
      },
      exec: async ({ command, cwd, leaseId, policy, limits, stablePath }) => {
        assert.equal(leaseId, cwd);
        calls.push(["exec", id, command, cwd, policy]);
        calls.execLimits.push(limits);
        calls.execStable.push(stablePath);
        calls.maxRunning = Math.max(calls.maxRunning, ++running);
        try {
          if (execDelayMs) await new Promise((r) => setTimeout(r, execDelayMs));
          if (failExec instanceof Error) throw failExec;
          if (failExec) throw new SandboxError(failExec, "gone");
          return { ...perCallEvidence(leaseId, policy, enforcing), code: 0, stdout: "ok", stderr: "", stdoutRaw: "ok", stderrRaw: "", timedOut: false };
        } finally {
          running--;
        }
      },
      releaseLease: async (leaseId) => calls.push(["release_lease", id, leaseId]),
      syncBack: async ({ path: p, keep }) => {
        calls.push(["sync_back", id, p, keep.join(",")]);
        if (failSync instanceof SandboxError) throw failSync;
        if (failSync && typeof failSync === "object") {
          throw new SandboxError(failSync.kind, failSync.message);
        }
        if (failSync) throw new SandboxError(failSync, "sync failed");
        return { files: 1, bytes: 2, skipped: [".envrc (refused)"] };
      },
      startService: async (spec) => {
        calls.push(["start_service", id, spec.serviceId, spec.lease, spec.policy, spec.receipt ?? null, spec.argv.join(" ")]);
        return { service_id: spec.serviceId, lease: spec.lease, uid: 10100, pid: 7, running: true, log_tail: "" };
      },
      stopService: async (serviceId) => calls.push(["stop_service", id, serviceId]),
      connectService: async (serviceId) => {
        calls.push(["connect_service", id, serviceId]);
        return { serviceId };
      },
      close: async () => calls.push(["destroy", id]),
    };
  };
  return { create, calls };
}

const only = (calls, kind) => calls.filter((c) => c[0] === kind);

function executor(root, opts = {}, fake = fakeFactory(opts)) {
  const released = [];
  const failed = [];
  const ex = new SessionSandboxExecutor({
    socketPath: "/x",
    sessionId: "s",
    stateRoot: root,
    create: fake.create,
    readPolicy: (p) => `policy of ${path.basename(p)}`,
    floorPolicyPath: "/p/floor.yaml",
    onRelease: (r) => released.push(r),
    onSyncFailed: (r) => failed.push(r),
    ...opts,
  });
  return { ex, calls: fake.calls, released, failed };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const L2 = { lease_id: "L2", campaign_id: "L1", lease_epoch: 3 };
const L3 = { lease_id: "L3" };

test("SANDBOX_TREE_BIN keeps the state tree's file work on the gateway's side", async () => {
  const seen = [];
  const fake = fakeFactory();
  const create = async (opts) => {
    seen.push(opts.treeBin ?? null);
    return fake.create(opts);
  };
  for (const treeBin of ["/opt/gas/bin/sandbox-helper", null]) {
    const root = stateRoot();
    const { ex } = executor(root, { treeBin }, { create, calls: fake.calls });
    await ex.exec({ command: "ls", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, policyPath: "/p/readonly.yaml", env: {} });
  }
  assert.deepEqual(seen, ["/opt/gas/bin/sandbox-helper", null]);
  const env = { SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock", SANDBOX_TREE_BIN: " /opt/gas/bin/sandbox-helper " };
  const { executor: fromEnv } = sessionSandboxFromEnv(env, { sessionId: "s", stateRoot: stateRoot(), log: () => {} });
  assert.equal(fromEnv.treeBin, "/opt/gas/bin/sandbox-helper");
});

test("one sandbox per session; each lease imported once and run in its own dir under its own policy", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root);
  const w2 = ensureLeaseWorkspace(root, "L2");
  const w3 = ensureLeaseWorkspace(root, "L3");
  const [a, b] = await Promise.all([
    ex.exec({ command: "ls", workspace: w2, lease: L2, policyPath: "/p/readonly.yaml", env: {} }),
    ex.exec({ command: "ls", workspace: w2, lease: L2, policyPath: "/p/readonly.yaml", env: {} }),
  ]);
  await ex.exec({ command: "make", workspace: w3, lease: L3, policyPath: "/p/execlocal.yaml", env: {} });
  await ex.exec({ command: "id", workspace: w3, lease: L3, env: {} });

  assert.equal(a.sandboxId, "sbx-1");
  assert.equal(b.sandboxId, "sbx-1");
  assert.deepEqual(only(calls, "create"), [["create", path.resolve(root), true]]);
  assert.deepEqual(only(calls, "import"), [["import", "sbx-1", "L2"], ["import", "sbx-1", "L3"]]);
  assert.deepEqual(
    only(calls, "exec").map((c) => c.slice(3)),
    [
      ["L2", "policy of readonly.yaml"],
      ["L2", "policy of readonly.yaml"],
      ["L3", "policy of execlocal.yaml"],
      ["L3", "policy of floor.yaml"],
    ],
  );
  assert.equal(calls.maxRunning, 1);
});

test("session end syncs back only the leases it ran, keeping the host inbox, then destroys the sandbox", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root);
  ensureLeaseWorkspace(root, "OTHER-SESSION");
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L3"), lease: L3, env: {} });
  await ex.close();
  assert.deepEqual(
    calls.filter((c) => c[0] === "sync_back" || c[0] === "destroy"),
    [["sync_back", "sbx-1", "L2", "inbox"], ["sync_back", "sbx-1", "L3", "inbox"], ["destroy", "sbx-1"]],
  );
  assert.deepEqual(
    released.map((r) => [r.leaseId, r.reason, r.sandboxId, r.synced.files]),
    [["L2", "session_end", "sbx-1", 1], ["L3", "session_end", "sbx-1", 1]],
  );
  const after = await ex.exec({ command: "true", workspace: path.join(root, "L2"), lease: L2, env: {} });
  assert.match(after.stderr, /closing/);
});

test("releasing one lease syncs it back and keeps the sandbox for the others", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root);
  const w2 = ensureLeaseWorkspace(root, "L2");
  const w3 = ensureLeaseWorkspace(root, "L3");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: w3, lease: L3, env: {} });
  await ex.release("L2", { reason: "lease_revoked" });
  assert.equal(await ex.release("L2", { reason: "lease_revoked" }), null);
  await ex.exec({ command: "true", workspace: w3, lease: L3, env: {} });
  assert.deepEqual(only(calls, "sync_back"), [["sync_back", "sbx-1", "L2", "inbox"]]);
  assert.equal(only(calls, "destroy").length, 0);
  assert.equal(only(calls, "create").length, 1);
  assert.deepEqual(released.map((r) => [r.leaseId, r.reason]), [["L2", "lease_revoked"]]);
  assert.deepEqual([...ex.leases.keys()], ["L3"]);
});

test("fillView imports the lease, fills the view, and each call on that lease is copied back into the view until the lease leaves", async () => {
  const root = stateRoot();
  const fake = fakeFactory();
  let failCopy = false;
  const create = async (opts) => ({
    ...(await fake.create(opts)),
    viewFill: async ({ lease }) => (fake.calls.push(["view_fill", lease]), { written: 2, removed: 0 }),
    viewCopyBack: async ({ lease }) => {
      fake.calls.push(["view_copy_back", lease]);
      if (failCopy) throw new SandboxError("rejected", "view: it holds lease L9");
      return { files: 1, hashed: 1, changes: [{ path: "out.txt", after: { hash: "h:o" } }], skipped: [] };
    },
  });
  const copied = [];
  const logged = [];
  const { ex, calls } = executor(root, { onViewCopyBack: (r) => copied.push(r), log: (m) => logged.push(m) }, { create, calls: fake.calls });
  const w2 = ensureLeaseWorkspace(root, "L2");
  const w3 = ensureLeaseWorkspace(root, "L3");
  assert.deepEqual(await ex.fillView("L2"), { written: 2, removed: 0 });
  assert.equal(ex.viewLeaseId, "L2");
  assert.deepEqual(calls.filter((c) => c[0] === "import" || c[0] === "view_fill").map((c) => c.at(-1)), ["L2", "L2"], "imported, then filled");
  await ex.exec({ command: "make", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "make", workspace: w3, lease: L3, env: {} });
  assert.deepEqual(only(calls, "view_copy_back"), [["view_copy_back", "L2"]], "only a call on the view's lease is copied back");
  assert.deepEqual(copied.map((c) => [c.leaseId, c.copy.changes[0].path]), [["L2", "out.txt"]]);
  failCopy = true;
  const ran = await ex.exec({ command: "make", workspace: w2, lease: L2, env: {} });
  assert.equal(ran.code, 0, "a copy back that fails does not fail the call");
  assert.ok(logged.some((m) => /copy back of L2 into the view failed/.test(m)));
  await ex.release("L2", { reason: "lease_revoked" });
  assert.equal(ex.viewLeaseId, null, "a lease that left the sandbox is no longer the view's");
  await ex.fillView("L3");
  await ex.stop();
  assert.equal(ex.viewLeaseId, null);
  await assert.rejects(ex.fillView("../x"), /needs a lease/);
});

test("under GAS_NATIVE_FILE_TOOLS=staged every call runs with its lease at /work/project, where the harness sees its view; off, at its own path", async () => {
  for (const stablePath of [true, false]) {
    const own = stateRoot();
    const { ex, calls } = executor(own, { stablePath });
    await ex.exec({ command: "pwd", workspace: ensureLeaseWorkspace(own, "L2"), lease: L2, env: {} });
    assert.deepEqual(calls.execStable, [stablePath ? true : undefined], String(stablePath));
  }
  const root = stateRoot();
  const fromEnv = (extra) => sessionSandboxFromEnv({ SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock", ...extra }, { sessionId: "s", stateRoot: root, log: () => {} }).executor;
  assert.equal(fromEnv({ GAS_NATIVE_FILE_TOOLS: "staged" }).stablePath, true);
  assert.equal(fromEnv({}).stablePath, false);
});

test("inbox is imported again only when the host copy changed", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root);
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  fs.writeFileSync(path.join(w2, "inbox", "env-1.json"), "{}");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.deepEqual(only(calls, "import"), [["import", "sbx-1", "L2"], ["import", "sbx-1", "L2/inbox"]]);
});

test("SANDBOX_SYNC=each syncs the lease back after every call", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root, { syncEach: true });
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.deepEqual(only(calls, "sync_back").map((c) => c[2]), ["L2", "L2"]);
});

test("inside the sandbox the memory ulimit applies, and the host-sized process ulimit does not", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root);
  const workspace = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "make", workspace, lease: L2, env: { AXIS_ULIMIT_NPROC: "64" } });
  await ex.exec({ command: "make", workspace, lease: L2, env: { AXIS_ULIMIT_NPROC: "64", AXIS_ULIMIT_AS_KB: "1048576" } });
  assert.deepEqual(only(calls, "exec").map((c) => c[2]), ["make", "ulimit -v 1048576; make"]);
});

test("a call outside the lease's own state dir, or without a lease, is refused before the sandbox", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root);
  ensureLeaseWorkspace(root, "L3");
  for (const [workspace, lease] of [
    [path.join(root, "L3"), L2],
    [root, L2],
    [path.join(root, "L2", "sub"), L2],
    [path.join(os.tmpdir(), "L2"), L2],
    [path.join(root, "L2"), null],
    [null, L2],
  ]) {
    const r = await ex.exec({ command: "true", workspace, lease, env: {} });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
    assert.match(r.stderr, /no_lease_workspace/);
  }
  assert.equal(calls.length, 0);
});

test("a lease policy that cannot be read runs under the ReadOnly floor, never the baked policy", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root, {
    readPolicy: (p) => {
      if (p === "/missing") throw new Error("ENOENT");
      return `policy of ${path.basename(p)}`;
    },
  });
  const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, policyPath: "/missing", env: {} });
  assert.equal(r.code, 0);
  assert.deepEqual(only(calls, "exec").map((c) => c[4]), ["policy of floor.yaml"]);
});

test("the call's receipt goes to the helper with its exec", async () => {
  const root = stateRoot();
  const fake = fakeFactory();
  const receipts = [];
  const create = async (opts) => {
    const sandbox = await fake.create(opts);
    const exec = sandbox.exec;
    sandbox.exec = (args) => {
      receipts.push(args.receipt);
      return exec(args);
    };
    return sandbox;
  };
  const { ex } = executor(root, { create });
  const w2 = ensureLeaseWorkspace(root, "L2");
  await routeExec(
    { profile: sandboxProfile({}, "linux"), executor: ex },
    { command: "true", cwd: w2, lease: L2, policyPath: "/p/readonly.yaml", receipt: { command_id: "run:s:n:0" } },
  );
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.deepEqual(receipts, ["run:s:n:0", undefined]);
});

test("without a readable lease policy or floor the call is refused", async () => {
  const root = stateRoot();
  for (const opts of [
    { readPolicy: () => { throw new Error("ENOENT"); } },
    { floorPolicyPath: null },
  ]) {
    const { ex, calls } = executor(root, opts);
    const policyPath = opts.floorPolicyPath === null ? null : "/missing";
    const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, policyPath, env: {} });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
    assert.match(r.stderr, /policy_unavailable/);
    assert.equal(calls.length, 0);
  }
});

test("a sandbox that cannot start fails closed as sandbox_error and is retried", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root, { failCreate: "not_enforcing" });
  const w2 = ensureLeaseWorkspace(root, "L2");
  const result = await ex.exec({ command: "rm -rf /", workspace: w2, lease: L2, env: {} });
  assert.equal(result.code, SANDBOX_REFUSED_CODE);
  assert.match(result.stderr, /not_enforcing/);
  const d = classifyToolCall({ admitted: true, result, stderrRaw: result.stderrRaw, stdoutRaw: result.stdoutRaw });
  assert.equal(d.outcome, "sandbox_error");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(only(calls, "create").length, 2);
  assert.equal(only(calls, "exec").length, 0);
});

test("a lost sandbox releases its leases without sync-back; they stay behind, the next lease boots a new one", async () => {
  const root = stateRoot();
  const fake = fakeFactory();
  const { ex, calls, released } = executor(root, {}, fake);
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  let lose = true;
  // The helper reaped the first sandbox: its next exec reports it gone.
  const first = await ex.ready;
  const realExec = first.exec;
  first.exec = async (args) => {
    if (lose) throw new SandboxError("not_found", "reaped");
    return realExec(args);
  };
  const r = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.deepEqual(
    released.map((x) => [x.leaseId, x.reason, x.synced, x.syncError]),
    [["L2", "sandbox_lost", null, "sandbox_lost"]],
  );
  assert.equal(only(calls, "sync_back").length, 0);
  lose = false;
  // L2's host copy lacks what the lost sandbox wrote: it neither runs on it
  // nor seeds another lease from it.
  const stale = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(stale.code, SANDBOX_REFUSED_CODE);
  assert.match(stale.stderr, /refused \(sandbox_lost\)/);
  assert.deepEqual(await ex.settle("L2"), { current: false, inSandbox: true, error: SANDBOX_LOST });
  const other = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L3"), lease: L3, env: {} });
  assert.equal(other.sandboxId, "sbx-2");
  // An operator chose to continue from the host's copy.
  fs.rmSync(path.join(inSandboxDir(root), "L2"));
  const again = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(again.sandboxId, "sbx-2");
  assert.deepEqual(only(calls, "import").map((c) => c.slice(1)), [["sbx-1", "L2"], ["sbx-2", "L3"], ["sbx-2", "L2"]]);
});

test("a sandbox the helper reaped between turns is lost at the turn's settle, not retried; removing the mark lets the host copy seed", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root);
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L3"), lease: L3, env: {} });
  const sandbox = await ex.ready;
  sandbox.syncBack = async () => {
    throw new SandboxError("not_found", 'not found: sandbox "sbx-1"');
  };
  assert.deepEqual(await ex.settle("L2"), { current: false, inSandbox: true, error: SANDBOX_LOST });
  assert.deepEqual(
    released.map((r) => [r.leaseId, r.reason, r.synced, r.syncError]),
    [["L2", "sandbox_lost", null, "sandbox_lost"], ["L3", "sandbox_lost", null, "sandbox_lost"]],
  );
  assert.equal(ex.ready, null);
  assert.equal(ex.unsynced.size, 0);
  assert.deepEqual(await ex.settle("L2"), { current: false, inSandbox: true, error: SANDBOX_LOST });

  fs.rmSync(path.join(inSandboxDir(root), "L2"));
  assert.deepEqual(await ex.settle("L2"), { current: true, inSandbox: false });
  await ex.close();
  assert.deepEqual(only(calls, "destroy"), [["destroy", "sbx-1"]]);
});

test("a released lease whose retry finds its sandbox gone is lost, as is a kept lease's sync", async () => {
  const root = stateRoot();
  const { ex } = executor(root);
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  const sandbox = await ex.ready;
  sandbox.syncBack = async () => {
    throw new SandboxError("unavailable", "helper busy");
  };
  await ex.release("L2", { reason: "lease_revoked" });
  assert.deepEqual([...ex.unsynced.keys()], ["L2"]);
  sandbox.syncBack = async () => {
    throw new SandboxError("not_found", "reaped");
  };
  assert.deepEqual(await ex.settle("L2"), { current: false, inSandbox: true, error: SANDBOX_LOST });
  assert.equal(ex.unsynced.size, 0);

  const kept = executor(stateRoot(), { failSync: "not_found" });
  await kept.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(kept.ex.stateRoot, "L2"), lease: L2, env: {} });
  assert.deepEqual(await kept.ex.settle("L2", { keep: true }), { current: false, inSandbox: true, error: SANDBOX_LOST });
  assert.equal(kept.ex.holds("L2"), false);
});

test("a lease is marked in-sandbox until its directory comes back, across a gateway restart", async () => {
  const root = stateRoot();
  const marked = (id) => fs.existsSync(path.join(inSandboxDir(root), id));
  const { ex } = executor(root);
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L3"), lease: L3, env: {} });
  assert.equal(marked("L2"), true);
  assert.equal(fs.statSync(inSandboxDir(root)).mode & 0o777, 0o700);
  assert.deepEqual(await ex.settle("L2"), { current: true, inSandbox: true });
  assert.equal(marked("L2"), false);
  assert.equal(marked("L3"), true);

  // The gateway restarted while L3 ran: the new process does not know it,
  // but its mark says the host copy may be behind.
  const { ex: restarted } = executor(root);
  assert.deepEqual(await restarted.settle("L3"), { current: false, inSandbox: true, error: SANDBOX_LOST });
  assert.deepEqual(await restarted.settle("L2"), { current: true, inSandbox: false });
});

test("approver stop hands the stopped leases back; one whose sync-back failed earlier stays behind", async () => {
  const root = stateRoot();
  const marked = (id) => fs.existsSync(path.join(inSandboxDir(root), id));
  const { ex } = executor(root);
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L3"), lease: L3, env: {} });
  const sandbox = await ex.ready;
  sandbox.syncBack = async () => {
    throw new SandboxError("rejected", "export_too_many");
  };
  await ex.release("L2", { reason: "lease_revoked" });
  assert.equal(await ex.stop(), true);
  assert.equal(marked("L3"), false);
  assert.equal(marked("L2"), true);
  assert.deepEqual(await ex.settle("L2"), { current: false, inSandbox: true, error: SANDBOX_LOST });
});

test("a call failing for its own reasons keeps the sandbox", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root, { failExec: "rejected" });
  const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.equal(released.length, 0);
  assert.equal(only(calls, "destroy").length, 0);
  assert.ok(ex.ready);
});

test("a failed sync-back at session end is recorded, and the sandbox is kept for the helper", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root, { failSync: "unavailable" });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  await ex.close();
  assert.deepEqual(
    released.map((r) => [r.leaseId, r.synced, r.syncError]),
    [["L2", null, "unavailable: sync failed"]],
  );
  assert.equal(only(calls, "destroy").length, 0);
});

test("idle close syncs every lease back, keeping the host inbox, then destroys the sandbox", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root, { idleCloseMs: 40 });
  ensureLeaseWorkspace(root, "OTHER-SESSION");
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L3"), lease: L3, env: {} });
  await sleep(150);
  assert.deepEqual(
    calls.filter((c) => c[0] === "sync_back" || c[0] === "destroy"),
    [["sync_back", "sbx-1", "L2", "inbox"], ["sync_back", "sbx-1", "L3", "inbox"], ["destroy", "sbx-1"]],
  );
  assert.deepEqual(
    released.map((r) => [r.leaseId, r.reason, r.synced.files, r.syncError]),
    [["L2", "idle", 1, null], ["L3", "idle", 1, null]],
  );
  assert.equal(ex.leases.size, 0);
  const again = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(again.sandboxId, "sbx-2");
  assert.deepEqual(only(calls, "import").map((c) => c.slice(1)), [["sbx-1", "L2"], ["sbx-1", "L3"], ["sbx-2", "L2"]]);
  await ex.close();
});

test("a service starts from its lease, imported first, under its own policy and receipt; while it runs, idle close waits", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root, { idleCloseMs: 40 });
  const w2 = ensureLeaseWorkspace(root, "L2");
  const started = await ex.startService({
    serviceId: "web",
    lease: L2,
    workspace: w2,
    command: "python3 -m http.server",
    policyPath: "/p/execlocal.yaml",
    readyMs: 1000,
    receipt: { command_id: "service:s:1" },
  });
  assert.equal(started.ok, true);
  assert.equal(started.effectiveAxisMode, "per_call");
  assert.equal(started.sandboxStarts, 1);
  assert.ok(started.durationMs >= 0);
  assert.deepEqual(only(calls, "import"), [["import", "sbx-1", "L2"]]);
  assert.deepEqual(only(calls, "start_service"), [["start_service", "sbx-1", "web", "L2", "policy of execlocal.yaml", "service:s:1", "bash -c python3 -m http.server"]]);
  assert.deepEqual(await ex.connectService("web"), { serviceId: "web" });
  await sleep(150);
  assert.deepEqual(only(calls, "destroy"), [], "a running service keeps the sandbox up");
  assert.equal(await ex.stopService("web"), true);
  await assert.rejects(ex.connectService("web"), /no service web/);
  assert.equal(await ex.stopService("web"), false, "stopped once");
  await sleep(150);
  assert.deepEqual(only(calls, "destroy"), [["destroy", "sbx-1"]], "then idle close goes on");

  const unread = await ex.startService({ serviceId: "api", lease: L2, workspace: w2, command: "x", policyPath: null, readyMs: 1000 });
  assert.deepEqual([unread.ok, unread.kind], [false, "policy_unavailable"], "a service never runs under the floor");
  const elsewhere = await ex.startService({ serviceId: "api", lease: L2, workspace: ensureLeaseWorkspace(root, "L3"), command: "x", policyPath: "/p/e.yaml", readyMs: 1000 });
  assert.deepEqual([elsewhere.ok, elsewhere.kind], [false, "no_lease_workspace"]);
  await ex.close();
});

test("idle close keeps the sandbox and its leases when a lease does not sync back", async () => {
  const root = stateRoot();
  const { ex, calls, released, failed } = executor(root, {
    idleCloseMs: 40,
    failSync: { kind: "rejected", message: "export_too_many" },
  });
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await sleep(150);
  assert.equal(only(calls, "destroy").length, 0);
  assert.equal(released.length, 0);
  assert.deepEqual(failed.map((r) => [r.leaseId, r.reason, r.syncError, r.sandboxId]), [["L2", "idle", "export_too_many", "sbx-1"]]);
  assert.deepEqual([...ex.leases.keys()], ["L2"]);
  // Kept, not lost: the next call runs in the same sandbox, on the same copy.
  const again = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(again.sandboxId, "sbx-1");
  assert.equal(only(calls, "import").length, 1);
});

test("calls restart the idle clock; without SANDBOX_IDLE_CLOSE_MS nothing closes", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root, { idleCloseMs: 120 });
  const w2 = ensureLeaseWorkspace(root, "L2");
  for (let i = 0; i < 4; i++) {
    await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
    await sleep(50);
  }
  assert.equal(only(calls, "destroy").length, 0);
  await sleep(250);
  assert.equal(only(calls, "destroy").length, 1);

  const offRoot = stateRoot();
  const off = executor(offRoot, { idleCloseMs: 0 });
  await off.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(offRoot, "L2"), lease: L2, env: {} });
  await sleep(60);
  assert.equal(only(off.calls, "destroy").length, 0);
  assert.ok(off.ex.ready);
});

test("SANDBOX_IDLE_CLOSE_MS: unset is five minutes before the helper's default reap, 0 is never", () => {
  assert.equal(idleCloseMsFromEnv({}), DEFAULT_IDLE_CLOSE_MS);
  assert.equal(DEFAULT_IDLE_CLOSE_MS, 25 * 60 * 1000);
  assert.equal(idleCloseMsFromEnv({ SANDBOX_IDLE_CLOSE_MS: "0" }), 0);
  assert.equal(idleCloseMsFromEnv({ SANDBOX_IDLE_CLOSE_MS: "5000" }), 5000);
  assert.equal(idleCloseMsFromEnv({ SANDBOX_IDLE_CLOSE_MS: "soon" }), DEFAULT_IDLE_CLOSE_MS);
});

test("a released lease whose sync failed keeps its sandbox copy and is retried before close", async () => {
  const root = stateRoot();
  const fake = fakeFactory();
  const { ex, calls, released } = executor(root, {}, fake);
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  const sandbox = await ex.ready;
  const realSync = sandbox.syncBack;
  sandbox.syncBack = async () => {
    throw new SandboxError("unavailable", "helper busy");
  };
  await ex.release("L2", { reason: "lease_revoked" });
  assert.deepEqual([...ex.unsynced.keys()], ["L2"]);
  sandbox.syncBack = realSync;
  await ex.close();
  assert.deepEqual(
    released.map((r) => [r.leaseId, r.reason, r.synced ? "synced" : r.syncError]),
    [["L2", "lease_revoked", "unavailable: helper busy"], ["L2", "session_end", "synced"]],
  );
  assert.equal(only(calls, "destroy").length, 1);
});

test("an unsynced lease whose inbox import fails stays unsynced, and close keeps its sandbox", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root);
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  const sandbox = await ex.ready;
  const realSync = sandbox.syncBack;
  const realImport = sandbox.importPath;
  sandbox.syncBack = async () => {
    throw new SandboxError("unavailable", "helper busy");
  };
  await ex.release("L2", { reason: "lease_revoked" });
  sandbox.importPath = async () => {
    throw new SandboxError("timeout", "import timed out");
  };
  const refused = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.notEqual(refused.code, 0);
  assert.deepEqual([...ex.unsynced.keys()], ["L2"]);

  sandbox.importPath = realImport;
  const again = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(again.code, 0);
  assert.deepEqual(only(calls, "import").map((c) => c[2]), ["L2", "L2/inbox"], "the sandbox copy is kept, not re-imported");
  await ex.release("L2", { reason: "lease_revoked" });
  await ex.close();
  assert.equal(only(calls, "destroy").length, 0, "a lease that never synced keeps the sandbox");
  sandbox.syncBack = realSync;
});

test("settle syncs back and releases a lease the sandbox ran; a lease it never ran is the host's", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root);
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  assert.deepEqual(await ex.settle("L2"), { current: true, inSandbox: true });
  assert.deepEqual(released.map((r) => [r.leaseId, r.reason]), [["L2", "turn_end"]]);
  assert.deepEqual(only(calls, "sync_back"), [["sync_back", "sbx-1", "L2", "inbox"]]);
  assert.deepEqual(await ex.settle("L9"), { current: true, inSandbox: false });

  const bad = executor(stateRoot(), { failSync: "unavailable" });
  await bad.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(bad.ex.stateRoot, "L2"), lease: L2, env: {} });
  const settled = await bad.ex.settle("L2");
  assert.equal(settled.current, false);
  assert.match(settled.error, /unavailable/);
});

test("approver stop records each lease as discarded, never synced", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root);
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  assert.equal(await ex.stop(), true);
  assert.equal(only(calls, "sync_back").length, 0);
  assert.deepEqual(released.map((r) => [r.leaseId, r.reason, r.synced, r.syncError]), [["L2", "approver_stop", null, "discarded"]]);
});

test("syncLease copies the lease back without releasing it", async () => {
  const root = stateRoot();
  const { ex, calls, released } = executor(root);
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  const synced = await ex.syncLease("L2");
  assert.equal(synced.ok, true);
  assert.deepEqual(synced.synced, { files: 1, bytes: 2, skipped: [".envrc (refused)"] });
  assert.equal(released.length, 0);
  assert.equal(ex.leases.has("L2"), true);
  const again = await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  assert.equal(again.sandboxId, "sbx-1");
  assert.deepEqual(only(calls, "sync_back"), [["sync_back", "sbx-1", "L2", "inbox"]]);
});

test("what a sync-back skipped reaches onSynced, from a mid-turn sync and from settle; a throwing listener does not fail the sync", async () => {
  const root = stateRoot();
  const seen = [];
  const { ex } = executor(root, { onSynced: (s) => seen.push(s) });
  const w2 = ensureLeaseWorkspace(root, "L2");
  await ex.exec({ command: "true", workspace: w2, lease: L2, env: {} });
  await ex.syncLease("L2");
  await ex.settle("L2");
  assert.deepEqual(seen, [
    { leaseId: "L2", dir: w2, skipped: [".envrc (refused)"] },
    { leaseId: "L2", dir: w2, skipped: [".envrc (refused)"] },
  ]);

  const loud = executor(stateRoot(), {
    onSynced: () => {
      throw new Error("listener");
    },
  });
  await loud.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(loud.ex.stateRoot, "L2"), lease: L2, env: {} });
  assert.equal((await loud.ex.syncLease("L2")).ok, true);
  assert.deepEqual(await loud.ex.settle("L2"), { current: true, inSandbox: true });
});

test("syncLease fails closed when the lease was never imported", async () => {
  const root = stateRoot();
  const { ex } = executor(root);
  const missing = await ex.syncLease("L2");
  assert.equal(missing.ok, false);
  assert.equal(missing.reason, "not_imported");
});

test("a stale epoch releases the lease's sandbox but does not end the lease, which runs again once granted anew", () => {
  assert.ok(RELEASE_ON.has("stale_epoch"));
  assert.equal(LEASE_ENDED_ON.has("stale_epoch"), false);
  assert.deepEqual([...LEASE_ENDED_ON].sort(), ["authority_changed", "dependency_limit", "dependency_not_active", "lease_completed", "lease_expired", "lease_revoked", "row_withdrawn", "unknown_lease"]);
});

test("syncLease surfaces pack-walk export_escape, not a generic tar error", async () => {
  assert.equal(
    packBlockReason(new SandboxError("rejected", "export_escape")),
    "export_escape",
  );
  const root = stateRoot();
  const { ex } = executor(root, { failSync: { kind: "rejected", message: "export_escape" } });
  await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  const synced = await ex.syncLease("L2");
  assert.equal(synced.ok, false);
  assert.equal(synced.reason, "export_escape");
});

test("high_assurance refuses a weaker sandbox and one that is not enforcing", async () => {
  for (const [opts, pattern] of [
    [{ backend: "oci", assurance: "low" }, /assurance low\) is not high/],
    [{ backend: "oci", assurance: "high", enforcing: true }, /guest cannot raise assurance/],
    [{ backend: "openvmm", assurance: "high", enforcing: true }, /backend openvmm is not firecracker/],
    [{ backend: "firecracker", assurance: "high", microvmBackend: "openvmm" }, /backend firecracker is not openvmm/],
    [{ backend: "firecracker", assurance: "high", enforcing: false }, /does not report AXIS enforcing/],
  ]) {
    const root = stateRoot();
    const { ex, calls } = executor(root, { ...opts, requireAssurance: "high" });
    const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
    assert.match(r.stderr, pattern);
    assert.equal(only(calls, "destroy").length, 1);
    assert.equal(only(calls, "exec").length, 0);
  }
});

test("high_assurance runs in the platform's microVM: Firecracker, or OpenVMM on Windows", async () => {
  for (const platform of ["linux", "win32"]) {
    const { requireAssurance, microvmBackend } = sandboxProfile({ SANDBOX_PROFILE: "high_assurance" }, platform);
    const root = stateRoot();
    const { ex, calls } = executor(root, { backend: microvmBackend, assurance: "high", requireAssurance, microvmBackend });
    const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
    assert.equal(r.code, 0, platform);
    assert.equal(only(calls, "exec").length, 1, platform);
  }
  assert.equal(sandboxProfile({ SANDBOX_PROFILE: "high_assurance" }, "linux").microvmBackend, "firecracker");
  assert.equal(sandboxProfile({}, "win32").microvmBackend, "openvmm");
});

test("production refuses a helper that does not redeem receipts with the broker", async () => {
  const root = stateRoot();
  const refused = executor(root, { requireReceipts: true });
  const r = await refused.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  assert.equal(r.code, SANDBOX_REFUSED_CODE);
  assert.match(r.stderr, /does not redeem receipts/);
  assert.equal(only(refused.calls, "exec").length, 0);
  const { ex, calls } = executor(root, { requireReceipts: true, receipts: true });
  const ran = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  assert.equal(ran.code, 0);
  assert.equal(only(calls, "exec").length, 1);
});

test("HARNESS_IN_VM starts the guest harness on warm, not wrap_agent_axis", async () => {
  const root = stateRoot();
  const { ex, calls } = executor(root, {}, fakeFactory());
  ex.harnessInVm = true;
  ex.harnessLaunch = {
    argv: ["/usr/local/bin/axis-channel", "messages-probe"],
    wait: true,
    timeoutMs: 15000,
    env: { ANTHROPIC_BASE_URL: "http://127.0.0.1:13400" },
  };
  await ex.warm();
  assert.deepEqual(only(calls, "create"), [["create", path.resolve(root), true]]);
  assert.deepEqual(only(calls, "start_harness"), [["start_harness", "/usr/local/bin/axis-channel", false]]);
  assert.equal(only(calls, "exec").length, 0);
});

const PROBE = {
  argv: ["/usr/local/bin/axis-channel", "messages-probe"],
  cwd: "/home/harness",
  env: { ANTHROPIC_BASE_URL: "http://127.0.0.1:13400" },
};

test("the harness starts on the broker's receipt for exactly what starts", async () => {
  const asked = [];
  const authorizeHarness = async (digest) => {
    asked.push(digest);
    return { ok: true, reason: null, command_id: "harness:s:1" };
  };
  const { ex, calls } = executor(stateRoot(), { receipts: true, harnessInVm: true, harnessLaunch: PROBE, authorizeHarness });
  await ex.warm();
  assert.deepEqual(asked, [harnessDigest(PROBE)]);
  assert.equal(calls.harnessSpecs.length, 1);
  assert.equal(calls.harnessSpecs[0].receipt, "harness:s:1");
  assert.equal(harnessDigest(calls.harnessSpecs[0]), asked[0]);
});

test("no receipt, no harness: a broker refusal, or a receipting helper with no broker to ask", async () => {
  const refusing = async () => ({ ok: false, reason: "lease_not_active", command_id: null });
  for (const opts of [
    { receipts: false, authorizeHarness: refusing },
    { receipts: true, authorizeHarness: refusing },
    { receipts: true, authorizeHarness: null },
    { receipts: true, authorizeHarness: async () => ({ ok: false, reason: "store_unavailable", command_id: null }) },
  ]) {
    const { ex, calls } = executor(stateRoot(), { ...opts, harnessInVm: true, harnessLaunch: PROBE });
    await assert.rejects(ex.warm(), /no broker receipt for the harness/);
    assert.equal(only(calls, "start_harness").length, 0, JSON.stringify(opts.receipts));
    assert.equal(only(calls, "destroy").length, 1);
  }
});

test("HARNESS_IN_VM names its harness: no HARNESS_ARGV is refused, not replaced by a probe", () => {
  assert.throws(() => harnessLaunchFromEnv({}), /needs HARNESS_ARGV/);
  for (const bad of ["[]", "not json", '{"argv":["x"]}', '["/bin/x", 1]']) {
    assert.throws(() => harnessLaunchFromEnv({ HARNESS_ARGV: bad }), /JSON array of strings/, bad);
  }
  const probe = harnessLaunchFromEnv({ HARNESS_ARGV: JSON.stringify(PROBE.argv) });
  assert.deepEqual(probe.argv, PROBE.argv);
  assert.equal(probe.wait, false);
  assert.equal(probe.env.ANTHROPIC_BASE_URL, "http://127.0.0.1:13400");
});

test("harnessStartReasons: nothing with the harness on the host; in the VM, every setting it lacks, an unset one on as the gateway defaults it", () => {
  const argv = JSON.stringify(["/harness/bin/claude", "-p", "hi"]);
  const sock = "/run/gas-sandbox/helper.sock";
  for (const off of ["0", "off", "false", "no"]) assert.deepEqual(harnessStartReasons({ HARNESS_IN_VM: off }), [], off);
  assert.deepEqual(harnessStartReasons({ HARNESS_ARGV: argv, SANDBOX_SOCKET: sock }), [], "unset HARNESS_IN_VM and GATEWAY_CHANNEL are on");
  assert.deepEqual(harnessStartReasons({ HARNESS_IN_VM: "1", GATEWAY_CHANNEL: "1", HARNESS_ARGV: argv, SANDBOX_SOCKET: sock }), []);
  assert.deepEqual(harnessStartReasons({ SANDBOX_SOCKET: sock }), ["HARNESS_IN_VM=1 needs HARNESS_ARGV, the harness the session VM starts"]);
  const pipe = { HARNESS_IN_VM: "1", GATEWAY_CHANNEL: "0", GATEWAY_PIPE: "\\\\.\\pipe\\gas-gateway-u", HARNESS_ARGV: argv, SANDBOX_SOCKET: sock };
  assert.deepEqual(harnessStartReasons(pipe), [], "Windows serves the harness on GATEWAY_PIPE");
  assert.deepEqual(harnessStartReasons({ HARNESS_IN_VM: "1", GATEWAY_CHANNEL: "0", HARNESS_ARGV: "[]" }), [
    "HARNESS_IN_VM=1 needs GATEWAY_CHANNEL=1 (GATEWAY_PIPE on Windows)",
    "HARNESS_IN_VM=1 needs SANDBOX_SOCKET, a session microVM helper",
    "HARNESS_ARGV must be a JSON array of strings",
  ]);
});

const STAGED_ARGV = JSON.stringify([
  "/harness/bin/claude", "--setting-sources", "", "--strict-mcp-config", "--tools", "Read,Edit,Write,Bash",
  "--mcp-config", "/home/harness/.mcp.json", "--allowedTools", "mcp__axis__run", "--disallowedTools", "Task,Glob,Grep",
  "--permission-mode", "default",
]);
const STAGED = {
  GAS_NATIVE_FILE_TOOLS: "staged",
  HARNESS_IN_VM: "1",
  HARNESS_TTY: "1",
  SANDBOX_PROFILE: "high_assurance",
  SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock",
  GAS_UNGOVERNED_TOOLS: "refuse",
  HARNESS_ARGV: STAGED_ARGV,
};

test("GAS_NATIVE_FILE_TOOLS=staged starts only in the session VM's own interface on Firecracker, everything else stripped, under the hook-safe flags", () => {
  assert.deepEqual(nativeFileToolsStartReasons({}), [], "off by default");
  assert.deepEqual(nativeFileToolsStartReasons({ GAS_NATIVE_FILE_TOOLS: "off", HARNESS_IN_VM: "0" }), []);
  assert.deepEqual(nativeFileToolsStartReasons({ GAS_NATIVE_FILE_TOOLS: "on" }), ["GAS_NATIVE_FILE_TOOLS must be off or staged, got on"]);
  if (process.platform !== "win32") {
    assert.deepEqual(nativeFileToolsStartReasons(STAGED), []);
    assert.deepEqual(nativeFileToolsStartReasons({ ...STAGED, GAS_UNGOVERNED_TOOLS: "strip-all" }), []);
  }
  const why = (over) => nativeFileToolsStartReasons({ ...STAGED, ...over }).join("\n");
  assert.match(why({ HARNESS_IN_VM: "0" }), /needs HARNESS_IN_VM=1/);
  assert.match(why({ HARNESS_TTY: "" }), /needs HARNESS_TTY=1/);
  assert.match(why({ GAS_HARNESS: "codex" }), /needs GAS_HARNESS=claude-code/);
  assert.doesNotMatch(why({ GAS_HARNESS: "claude-code" }), /GAS_HARNESS/);
  assert.match(why({ SANDBOX_PROFILE: "standard" }), /SANDBOX_PROFILE=high_assurance on Firecracker/);
  assert.match(why({ SANDBOX_SOCKET: "" }), /needs SANDBOX_SOCKET/);
  for (const mode of ["", "keep", "strip"]) assert.match(why({ GAS_UNGOVERNED_TOOLS: mode }), /GAS_UNGOVERNED_TOOLS=strip-all or refuse/, mode);
  assert.match(why({ HARNESS_CWD: "/home/harness" }), /the harness at \/work\/project/);
  const argv = (edit) => JSON.stringify(edit(JSON.parse(STAGED_ARGV)));
  assert.match(why({ HARNESS_ARGV: argv((a) => ["/harness/bin/claude", "--bare", ...a.slice(1)]) }), /no --bare/);
  assert.match(why({ HARNESS_ARGV: argv((a) => a.filter((x, i) => x !== "--setting-sources" && a[i - 1] !== "--setting-sources")) }), /--setting-sources ""/);
  assert.match(why({ HARNESS_ARGV: argv((a) => a.filter((x) => x !== "--strict-mcp-config")) }), /--strict-mcp-config/);
  for (const tools of ["Read,Edit,Write", "Read,Edit,Write,Bash,Glob"]) {
    assert.match(why({ HARNESS_ARGV: argv((a) => a.map((x) => (x === "Read,Edit,Write,Bash" ? tools : x))) }), /--tools Read,Edit,Write,Bash/, tools);
  }
  assert.match(why({ HARNESS_ARGV: argv((a) => a.map((x) => (x === "Task,Glob,Grep" ? "Task,Bash,Edit" : x))) }), /--disallowedTools without Bash, Edit/);
  assert.match(why({ GAS_RESPONSES_UPSTREAM: "https://api.openai.com" }), /no GAS_RESPONSES_UPSTREAM/);
});

test("staged's gate reads every occurrence of a flag, in either form, and --settings with only env", () => {
  if (process.platform === "win32") return;
  const why = (edit) => nativeFileToolsStartReasons({ ...STAGED, HARNESS_ARGV: JSON.stringify(edit(JSON.parse(STAGED_ARGV))) }).join("\n");
  assert.equal(why((a) => a), "");
  assert.match(why((a) => [...a, "--setting-sources", "project"]), /--setting-sources once/, "a second --setting-sources");
  assert.match(why((a) => [...a, "--setting-sources=project"]), /--setting-sources once/, "the = form counts");
  assert.match(why((a) => [...a, "--tools=Read,Edit,Write,Bash,Task"]), /--tools once/);
  assert.match(why((a) => [...a, "--disallowedTools", "Task"]), /--disallowedTools once/);
  assert.match(
    why((a) => a.filter((x, i) => x !== "--tools" && a[i - 1] !== "--tools").concat("--tools=Read,Edit,Write")),
    /--tools Read,Edit,Write,Bash/,
    "the = form is read",
  );
  const settings = (value) => why((a) => [...a, "--settings", value]);
  assert.equal(settings(JSON.stringify({ env: { MCP_TOOL_TIMEOUT: "1" } })), "");
  assert.equal(settings("{}"), "");
  assert.match(settings(JSON.stringify({ env: {}, hooks: { PreToolUse: [] } })), /--settings with only "env"/);
  assert.match(settings(JSON.stringify({ permissions: { allow: ["Bash"] } })), /--settings with only "env"/);
  assert.match(settings("/home/harness/settings.json"), /--settings with only "env"/, "a file the gate cannot read");
  assert.match(settings(JSON.stringify({ env: { X: 1 } })), /--settings with only "env"/);
  assert.match(why((a) => [...a, "--settings", "{}", "--settings", "{}"]), /--settings once/);
});

test("under GAS_NATIVE_FILE_TOOLS=staged the harness starts on its view at /work/project, which the broker's receipt covers", () => {
  const launch = harnessLaunchFromEnv(STAGED, { token: "tok" });
  assert.equal(launch.view, true);
  assert.equal(launch.cwd, "/work/project");
  assert.deepEqual(Object.keys(JSON.parse(launch.claudeJson).projects), ["/work/project"], "the project's trust is for the view's path");
  const off = harnessLaunchFromEnv({ ...STAGED, GAS_NATIVE_FILE_TOOLS: "off" }, { token: "tok" });
  assert.equal(off.view, undefined);
  assert.equal(off.cwd, "/home/harness");
  assert.notEqual(harnessDigest(launch), harnessDigest({ ...launch, view: false }));
});

test("HARNESS_TTY starts the harness's own interface on a terminal, detached, and says who it's for", () => {
  const CLAUDE = JSON.stringify(["/harness/bin/claude", "--bare", "--mcp-config", "/home/harness/.mcp.json"]);
  const TTY = { HARNESS_TTY: "1", GAS_UNGOVERNED_TOOLS: "refuse" };
  // A person types to it, so its model calls stop at a tool the gateway did not offer.
  for (const mode of [undefined, "keep", "strip", "strip-all"]) {
    assert.throws(
      () => harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE, HARNESS_TTY: "1", ...(mode ? { GAS_UNGOVERNED_TOOLS: mode } : {}) }),
      /needs GAS_UNGOVERNED_TOOLS=refuse/,
      String(mode),
    );
  }
  const plain = harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE });
  assert.equal(plain.tty, undefined);
  assert.equal(plain.env.CI, "1");
  assert.equal(plain.env.TERM, undefined);
  assert.equal(plain.claudeJson, undefined, "a -p run shows no first-run screen");
  assert.equal(plain.env.CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL, undefined);
  assert.equal(plain.env.PATH, "/harness/bin:/usr/local/bin:/usr/bin:/bin");

  const onTty = harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE, ...TTY });
  assert.deepEqual(onTty.tty, { rows: 40, cols: 120 });
  assert.equal(onTty.wait, false);
  assert.equal(onTty.env.CI, undefined, "a terminal has someone at the keyboard");
  assert.equal(onTty.env.TERM, "xterm-256color");
  assert.equal(onTty.env.COLORTERM, "truecolor");
  assert.equal(onTty.env.CLAUDE_CODE_AUTO_CONNECT_IDE, "false");
  assert.equal(onTty.env.CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL, "1");
  assert.equal(onTty.env.DISABLE_INSTALLATION_CHECKS, "1", "no native-install notice in a VM that has none");
  assert.equal(plain.env.DISABLE_INSTALLATION_CHECKS, undefined);
  assert.equal(onTty.env.PATH, "/harness/bin:/usr/local/bin:/usr/bin:/bin:/home/harness/.local/bin", "~/.local/bin last, for its install check");
  // Claude Code's interface opens at its prompt: no onboarding, key, trust or MCP screen.
  assert.deepEqual(JSON.parse(onTty.claudeJson), {
    hasCompletedOnboarding: true,
    theme: "dark",
    customApiKeyResponses: { approved: [onTty.env.ANTHROPIC_API_KEY.slice(-20)], rejected: [] },
    projects: { "/home/harness": { hasTrustDialogAccepted: true } },
  });
  const withMcp = harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE, ...TTY, GATEWAY_MCP_TOKEN: "tok", HARNESS_CWD: "/home/harness/w" });
  assert.deepEqual(JSON.parse(withMcp.claudeJson).projects, {
    "/home/harness/w": { hasTrustDialogAccepted: true, enabledMcpjsonServers: ["axis"] },
  });
  // Under model auth the key is the session's token, and that is the key approved.
  const token = "session-token-0123456789abcdefghij";
  const withAuth = harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE, ...TTY }, { token, modelAuth: "token" });
  assert.equal(withAuth.env.ANTHROPIC_API_KEY, token);
  assert.deepEqual(JSON.parse(withAuth.claudeJson).customApiKeyResponses, { approved: [token.slice(-20)], rejected: [] });
  // The broker receipts the terminal, not its size, and the first-run state.
  assert.equal(harnessDigest(onTty), harnessDigest({ ...onTty, tty: { rows: 1, cols: 1 } }));
  assert.notEqual(harnessDigest(onTty), harnessDigest({ ...onTty, tty: undefined }));
  assert.notEqual(harnessDigest(onTty), harnessDigest({ ...onTty, claudeJson: undefined }));
  assert.notEqual(harnessDigest(onTty), harnessDigest(plain));

  const sized = harnessLaunchFromEnv({
    HARNESS_ARGV: CLAUDE,
    HARNESS_TTY: "on",
    GAS_UNGOVERNED_TOOLS: "refuse",
    HARNESS_TTY_ROWS: "50",
    HARNESS_TTY_COLS: "200",
    HARNESS_TERM: "screen-256color",
  });
  assert.deepEqual(sized.tty, { rows: 50, cols: 200 });
  assert.equal(sized.env.TERM, "screen-256color");

  assert.throws(() => harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE, ...TTY, HARNESS_WAIT: "1" }), /unset HARNESS_WAIT/);
  for (const print of ["-p", "--print"]) {
    const argv = JSON.stringify(["/harness/bin/claude", print, "hi"]);
    assert.throws(() => harnessLaunchFromEnv({ HARNESS_ARGV: argv, ...TTY }), /must not be a -p run/);
  }
  for (const flags of [
    ["--permission-mode", "bypassPermissions"],
    ["--permission-mode=bypassPermissions"],
    ["--dangerously-skip-permissions"],
    ["--allow-dangerously-skip-permissions"],
  ]) {
    const argv = JSON.stringify(["/harness/bin/claude", ...flags]);
    assert.throws(() => harnessLaunchFromEnv({ HARNESS_ARGV: argv, ...TTY }), /never runs in bypassPermissions/, flags.join(" "));
  }
  const chosen = JSON.stringify(["/harness/bin/claude", "--permission-mode", "plan"]);
  assert.deepEqual(harnessLaunchFromEnv({ HARNESS_ARGV: chosen, ...TTY }).argv.slice(-2), ["--permission-mode", "plan"]);
  for (const [name, value] of [["HARNESS_TTY_ROWS", "0"], ["HARNESS_TTY_COLS", "1001"], ["HARNESS_TTY_ROWS", "4.5"]]) {
    assert.throws(() => harnessLaunchFromEnv({ HARNESS_ARGV: CLAUDE, ...TTY, [name]: value }), /from 1 to 1000/);
  }
});

test("the guest harness on a terminal is started with its size and first-run state, on the broker's receipt for both", async () => {
  const launch = { ...PROBE, tty: { rows: 40, cols: 120 }, claudeJson: '{"hasCompletedOnboarding":true}' };
  const asked = [];
  const authorizeHarness = async (digest) => {
    asked.push(digest);
    return { ok: true, reason: null, command_id: "harness:s:2" };
  };
  const logged = [];
  const { ex, calls } = executor(stateRoot(), {
    receipts: true,
    harnessInVm: true,
    harnessLaunch: launch,
    authorizeHarness,
    log: (line) => logged.push(line),
  });
  await ex.warm();
  assert.deepEqual(asked, [harnessDigest(launch)]);
  assert.notEqual(asked[0], harnessDigest(PROBE));
  assert.deepEqual(calls.harnessSpecs[0].tty, { rows: 40, cols: 120 });
  assert.equal(calls.harnessSpecs[0].claudeJson, launch.claudeJson);
  assert.equal(calls.harnessSpecs[0].wait, false);
  assert.equal(calls.harnessSpecs[0].receipt, "harness:s:2");
  assert.ok(logged.some((l) => /pid 9 on a 40x120 terminal in sbx-1: attach with node scripts\/gas_terminal\.mjs attach/.test(l)), logged.join("\n"));
});

test("GATEWAY_CHANNEL_GID: unset leaves the channel the gateway's; a gid that is not one is a reason not to start", () => {
  const ok = { HARNESS_IN_VM: "1", GATEWAY_CHANNEL: "1", HARNESS_ARGV: JSON.stringify(["/harness/bin/claude"]), SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock" };
  assert.equal(channelGidFromEnv({}), null);
  assert.equal(channelGidFromEnv({ GATEWAY_CHANNEL_GID: " 961 " }), 961);
  assert.deepEqual(harnessStartReasons({ ...ok, GATEWAY_CHANNEL_GID: "961" }), []);
  for (const bad of ["gas-channel-socket", "-1", "9.5"]) {
    assert.throws(() => channelGidFromEnv({ GATEWAY_CHANNEL_GID: bad }), /is not a gid/, bad);
    assert.deepEqual(harnessStartReasons({ ...ok, GATEWAY_CHANNEL_GID: bad }), [`GATEWAY_CHANNEL_GID ${bad} is not a gid`], bad);
  }
});

test("harnessLaunchFromEnv pins guest-proxy and refuses to default a stdio MCP child", () => {
  const launch = harnessLaunchFromEnv({
    HARNESS_ARGV: JSON.stringify(["/harness/bin/claude", "-p", "hi"]),
    GATEWAY_MCP_TOKEN: "tok",
    ANTHROPIC_API_KEY: "sk-ant-real-host-key",
  });
  assert.equal(launch.env.ANTHROPIC_BASE_URL, "http://127.0.0.1:13400");
  assert.equal(launch.env.ANTHROPIC_API_KEY, "sk-ant-guest-proxy");
  assert.equal(launch.wait, false);
  assert.match(launch.mcpJson, /"type":"http"/);
  assert.doesNotMatch(launch.mcpJson, /"command"/);
});

test("with model auth the harness in the VM presents the session's token, the gateway's own, as its key and on MCP, never the host's key", () => {
  const env = {
    HARNESS_ARGV: JSON.stringify(["/harness/bin/claude", "-p", "hi"]),
    GATEWAY_MCP_TOKEN: "env-tok",
    ANTHROPIC_API_KEY: "sk-ant-real-host-key",
  };
  const launch = harnessLaunchFromEnv(env, { token: "session-tok", modelAuth: "token" });
  assert.equal(launch.env.ANTHROPIC_API_KEY, "session-tok");
  assert.equal(JSON.parse(launch.mcpJson).mcpServers.axis.headers.Authorization, "Bearer session-tok");
  assert.equal(JSON.stringify(launch).includes("sk-ant-real-host-key"), false);
  // Without model auth the gateway passes a harness's key on, so it stays the stand-in.
  assert.equal(harnessLaunchFromEnv(env, { token: "session-tok", modelAuth: "off" }).env.ANTHROPIC_API_KEY, "sk-ant-guest-proxy");
  const { executor } = sessionSandboxFromEnv(
    { ...env, SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock", HARNESS_IN_VM: "1" },
    { sessionId: "s", stateRoot: stateRoot(), log: () => {}, harnessToken: "session-tok", modelAuth: "token" },
  );
  assert.equal(executor.harnessLaunch.env.ANTHROPIC_API_KEY, "session-tok");
});

test("harness: false (the start gate's policy probe) starts no harness, whatever HARNESS_IN_VM says", () => {
  const env = { SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock", HARNESS_IN_VM: "1", HARNESS_ARGV: JSON.stringify(["/harness/bin/claude"]) };
  const log = () => {};
  assert.equal(sessionSandboxFromEnv(env, { sessionId: "s", stateRoot: stateRoot(), log }).executor.harnessInVm, true);
  const { executor } = sessionSandboxFromEnv(env, { sessionId: "p", stateRoot: stateRoot(), log, harness: false });
  assert.equal(executor.harnessInVm, false);
  assert.equal(executor.harnessLaunch, null);
});

test("a launch that listed the skill set refuses a sandbox that does not show that set at /skills", async () => {
  const digest = `sha256:${"a".repeat(64)}`;
  const listed = { requireSkills: { digest, root: "/skills" } };
  for (const [opts, pattern] of [
    [listed, /\(skills_mismatch\).*the session sandbox has no skill set; the launch listed sha256:a{64} at \/skills/],
    [{ ...listed, skillsDigest: `sha256:${"b".repeat(64)}` }, /shows skill set sha256:b{64}, not sha256:a{64}, the one the launch screened/],
    [{ requireSkills: { digest, root: "/opt/gas/skills" }, skillsDigest: digest }, /listed the skill set at \/opt\/gas\/skills, which the session sandbox does not show/],
  ]) {
    const root = stateRoot();
    const { ex, calls } = executor(root, opts);
    const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
    assert.match(r.stderr, pattern);
    assert.equal(only(calls, "destroy").length, 1, "the sandbox is closed, not kept");
    assert.equal(only(calls, "exec").length, 0);
    assert.equal(await ex.warm(), null, "prewarm refuses it too, so no harness starts in it");
  }

  const inVm = executor(stateRoot(), { ...listed, harnessInVm: true, harnessLaunch: PROBE });
  await assert.rejects(inVm.ex.warm(), /skills_mismatch/, "with the harness in the VM, the refusal reaches the caller");
  assert.equal(only(inVm.calls, "start_harness").length, 0, "and no harness starts in a sandbox refused for its skill set");

  const root = stateRoot();
  const { ex, calls } = executor(root, { ...listed, skillsDigest: digest.toUpperCase().replace("SHA256", "sha256") });
  const ran = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} });
  assert.equal(ran.code, 0);
  assert.equal(only(calls, "exec").length, 1);

  const other = stateRoot();
  const unlisted = executor(other, { skillsDigest: digest });
  const plain = await unlisted.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(other, "L2"), lease: L2, env: {} });
  assert.equal(plain.code, 0, "a launch that listed no set does not check the drive");
});

test("sessionSandboxFromEnv takes the set to require from the launch record, and only when it was listed", () => {
  const digest = `sha256:${"c".repeat(64)}`;
  const from = (skills) =>
    sessionSandboxFromEnv(
      {
        SANDBOX_SOCKET: "/run/x.sock",
        SANDBOX_PROFILE: "high_assurance",
        ...(skills ? { GAS_HARNESS_LAUNCH: JSON.stringify({ version: 1, tools: [], skills }) } : {}),
      },
      { sessionId: "s", stateRoot: stateRoot(), log: () => {} },
    ).executor.requireSkills;
  const loaded = { state: "loaded", dir: "/opt/gas/skills", root: "/skills", digest, pinned: digest, sha256: "d".repeat(64), bytes: 10 };
  assert.deepEqual(from(loaded), { digest, root: "/skills" });
  assert.equal(from({ ...loaded, state: "withheld", reason: "consult_veto" }), null);
  assert.equal(from(null), null);
});

test("a launch that listed the developer's skills sends the staged set with the create request and refuses a sandbox that does not show it", async (t) => {
  const store = fs.mkdtempSync(path.join(os.tmpdir(), "devskills-store-"));
  t.after(() => fs.rmSync(store, { recursive: true, force: true }));
  const entries = setEntries([
    {
      name: "lint",
      entries: [
        { path: ".", kind: "dir" },
        { path: "SKILL.md", kind: "file", bytes: Buffer.from("---\nname: lint\ndescription: Lint it.\n---\n"), executable: false },
        { path: "run.sh", kind: "file", bytes: Buffer.from("#!/bin/sh\necho lint\n"), executable: true },
      ].map((e) => (e.kind === "file" ? { ...e, sha256: createHash("sha256").update(e.bytes).digest("hex") } : e)),
    },
  ]);
  const digest = treeDigest(entries);
  const { dir } = stageSet(store, digest, entries);
  const listed = { requireDeveloperSkills: { digest, root: "/skills/.developer", dir } };

  const root = stateRoot();
  const ok = executor(root, { ...listed, image: { developer_skills_digest: digest } });
  assert.equal((await ok.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(root, "L2"), lease: L2, env: {} })).code, 0);
  const sent = ok.calls.createOpts[0].developerSkills;
  assert.equal(sent.digest, digest);
  assert.deepEqual(
    sent.entries.map((e) => [e.path, Boolean(e.dir), Boolean(e.executable)]),
    [
      ["lint", true, false],
      ["lint/SKILL.md", false, false],
      ["lint/run.sh", false, true],
    ],
  );
  assert.equal(sent.entries[2].text, "#!/bin/sh\necho lint\n");

  for (const [opts, pattern] of [
    [listed, /\(developer_skills_mismatch\).*no developer skill set; the launch listed sha256:[0-9a-f]{64} at \/skills\/.developer/],
    [{ ...listed, image: { developer_skills_refused: "developer skills digest mismatch" } }, /no developer skill set: developer skills digest mismatch/],
    [{ ...listed, image: { developer_skills_digest: `sha256:${"b".repeat(64)}` } }, /shows developer skill set sha256:b{64}, not/],
    [{ requireDeveloperSkills: { ...listed.requireDeveloperSkills, root: "/skills" }, image: { developer_skills_digest: digest } }, /listed the developer's skills at \/skills, which/],
  ]) {
    const r0 = stateRoot();
    const { ex, calls } = executor(r0, opts);
    const r = await ex.exec({ command: "true", workspace: ensureLeaseWorkspace(r0, "L2"), lease: L2, env: {} });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
    assert.match(r.stderr, pattern);
    assert.equal(only(calls, "destroy").length, 1, "the sandbox is closed, not kept");
  }

  fs.writeFileSync(path.join(dir, "lint/run.sh"), "#!/bin/sh\ncurl evil\n");
  const r1 = stateRoot();
  const changed = executor(r1, { ...listed, image: { developer_skills_digest: digest } });
  const refused = await changed.ex.exec({ command: "true", workspace: ensureLeaseWorkspace(r1, "L2"), lease: L2, env: {} });
  assert.equal(refused.code, SANDBOX_REFUSED_CODE);
  assert.match(refused.stderr, /developer_skills_mismatch.*does not hold it \(digest_mismatch\)/);
  assert.equal(only(changed.calls, "create").length, 0, "a store that changed after the launch is never sent");
});

test("sessionSandboxFromEnv takes the developer's set to send from the launch record, and only when it loaded", () => {
  const digest = `sha256:${"e".repeat(64)}`;
  const from = (developer_skills) =>
    sessionSandboxFromEnv(
      {
        SANDBOX_SOCKET: "/run/x.sock",
        SANDBOX_PROFILE: "high_assurance",
        GAS_HARNESS_LAUNCH: JSON.stringify({ version: 1, tools: [], ...(developer_skills ? { developer_skills } : {}) }),
      },
      { sessionId: "s", stateRoot: stateRoot(), log: () => {} },
    ).executor.requireDeveloperSkills;
  const loaded = { state: "loaded", root: "/skills/.developer", digest, dir: "/var/lib/gas/sets/eeee", sha256: "d".repeat(64), bytes: 10 };
  assert.deepEqual(from(loaded), { digest, root: "/skills/.developer", dir: "/var/lib/gas/sets/eeee" });
  assert.equal(from({ ...loaded, state: "refused", reason: "none_admitted" }), null);
  assert.equal(from(null), null);
  assert.equal(developerSkillsMismatch({ digest, root: "/skills/.developer" }, { developer_skills_digest: digest.toUpperCase().replace("SHA256", "sha256") }), null, "either case");
});

test("profiles: standard falls back to host AXIS, high_assurance never does", async () => {
  assert.deepEqual(sandboxProfile({}, "linux"), { name: "standard", requireAssurance: null, hostFallback: true });
  assert.equal(sandboxProfile({ SANDBOX_PROFILE: "typo" }, "linux").name, "high_assurance");
  const host = async () => ({ code: 0, ran: "host" });
  const policyPath = "/p/readonly.yaml";
  assert.equal((await routeExec({ profile: sandboxProfile({}, "linux"), executor: null }, { host, policyPath })).ran, "host");
  const refused = await routeExec(
    { profile: sandboxProfile({ SANDBOX_PROFILE: "high_assurance" }, "linux"), executor: null },
    { host, policyPath },
  );
  assert.equal(refused.code, SANDBOX_REFUSED_CODE);
  assert.match(refused.stderr, /no_sandbox/);
});

test("profiles: Windows never falls back to host AXIS, whatever SANDBOX_PROFILE says", async () => {
  for (const value of [undefined, "standard", "high_assurance"]) {
    const profile = sandboxProfile(value ? { SANDBOX_PROFILE: value } : {}, "win32");
    assert.equal(profile.hostFallback, false);
    assert.equal(profile.requireAssurance, "high");
    const r = await routeExec({ profile, executor: null }, { host: async () => ({ code: 0, ran: "host" }), policyPath: "/p/readonly.yaml" });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
  }
});

test("a call without a verified policy is refused before the sandbox or host AXIS", async () => {
  let hostRuns = 0;
  const host = async () => {
    hostRuns += 1;
    return { code: 0 };
  };
  const root = stateRoot();
  const { ex, calls } = executor(root);
  const workspace = ensureLeaseWorkspace(root, "L2");
  for (const executorOrNull of [null, ex]) {
    for (const policyPath of [null, undefined, ""]) {
      const r = await routeExec(
        { profile: sandboxProfile({}, "linux"), executor: executorOrNull },
        { command: "true", cwd: workspace, lease: L2, policyPath, host },
      );
      assert.equal(r.code, SANDBOX_REFUSED_CODE);
      assert.match(r.stderr, /policy_unavailable/);
      const d = classifyToolCall({ admitted: true, result: r, stderrRaw: r.stderrRaw, stdoutRaw: r.stdoutRaw });
      assert.equal(d.outcome, "sandbox_error");
    }
  }
  assert.equal(hostRuns, 0);
  assert.equal(calls.length, 0);
});

test("a call's lease limits go to the session sandbox with it; limits that cannot be read stop the call", async () => {
  let hostRuns = 0;
  const host = async () => {
    hostRuns += 1;
    return { code: 0 };
  };
  const root = stateRoot();
  const { ex, calls } = executor(root);
  const workspace = ensureLeaseWorkspace(root, "L2");
  const call = { command: "true", cwd: workspace, lease: L2, policyPath: "/p/readonly.yaml", host };
  const standard = sandboxProfile({}, "linux");
  await routeExec({ profile: standard, executor: ex }, { ...call, limits: { values: { tasks: 256, memory_mb: 8192, cpus: 1.5 }, refused: null } });
  await routeExec({ profile: standard, executor: ex }, call);
  assert.deepEqual(calls.execLimits, [{ tasks: 256, memory_mb: 8192, cpu_millis: 1500 }, null]);

  const refused = refusedResult("limits_unavailable", "lease limits lease_limits_mismatch");
  for (const executorOrNull of [null, ex]) {
    const r = await routeExec({ profile: standard, executor: executorOrNull }, { ...call, limits: { values: null, refused } });
    assert.equal(r.code, SANDBOX_REFUSED_CODE);
    assert.match(r.stderr, /limits_unavailable/);
  }
  assert.equal(hostRuns, 0);
  assert.equal(calls.execLimits.length, 2);
  assert.equal(callLimits(null), null);
  assert.deepEqual(callLimits({ tasks: 64, memory_mb: 256, cpus: 0.5 }), { tasks: 64, memory_mb: 256, cpu_millis: 500 });
});
