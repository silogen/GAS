// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { digestText } from "../../shared/policy_digest.js";
import { createSessionSandbox, controlArchive, controlRequest, describeHelper, execArgv, execDigest, harnessDigest, SandboxError, stripAxisLogs } from "./isolation_sandbox.js";

test("stripAxisLogs drops AXIS tracing and banners, keeps tool output", () => {
  const raw =
    "\x1b[2m2026-09-30T12:11:30Z\x1b[0m \x1b[32m INFO\x1b[0m axis_sandbox::linux::landlock: landlock: ABI version 7\n" +
    "AXIS: sandbox running (pid=634), Ctrl+C to stop\n" +
    "hello\n";
  assert.equal(stripAxisLogs(raw), "hello");
  assert.equal(stripAxisLogs(undefined), "");
});

const HANDLE = {
  sandbox_id: "sbx-1",
  session_id: "s1",
  axis_mode: "per_call",
  helper_axis_mode: "per_call",
  runner_axis_mode: "per_call",
  backend: "firecracker",
  assurance: "high",
  owner_uid: 1000,
  created_at_ms: 1,
  boot_ms: 120,
  image: { kernel_sha256: "k", rootfs_sha256: "r" },
  enforcement: { probed: true, canary_blocked: true, degraded: [], axis_sha256: "a", policy_sha256: "p" },
  lease: { lease_id: "L2", campaign_id: "L1", lease_epoch: 1 },
};

function fakeHelper(respond) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sbx-client-"));
  const socketPath = path.join(dir, "helper.sock");
  const requests = [];
  const server = net.createServer((socket) => {
    let buffered = "";
    socket.on("data", (chunk) => {
      buffered += chunk;
      const newline = buffered.indexOf("\n");
      if (newline === -1) return;
      const request = JSON.parse(buffered.slice(0, newline));
      requests.push(request);
      socket.end(JSON.stringify(respond(request)) + "\n");
    });
  });
  return new Promise((resolve) =>
    server.listen(socketPath, () =>
      resolve({
        socketPath,
        requests,
        close: () => {
          server.close();
          fs.rmSync(dir, { recursive: true, force: true });
        },
      }),
    ),
  );
}

const ok = (body) => ({ status: "ok", version: 1, body });

test("AXIS mode: OpenVMM receipt checks supply an explicit per_call lease", async (t) => {
  const helper = await fakeHelper(({ op }) => {
    if (op.operation === "list") return ok({ kind: "listed", handles: [{ ...HANDLE, backend: "openvmm", receipts: true }] });
    const message = op.spec.receipt ? "receipt refused" : "exec without a broker receipt";
    return { status: "error", version: 1, error: { kind: "rejected", message } };
  });
  t.after(helper.close);
  await promisify(execFile)(process.execPath, [
    fileURLToPath(new URL("../../platforms/windows/isolation_check.mjs", import.meta.url)), "receipts", "--helper", helper.socketPath,
  ]);
  assert.equal(helper.requests.length, 3);
  for (const { op: { spec } } of helper.requests.slice(1)) {
    assert.equal(spec.axis_mode, "per_call");
    assert.equal(spec.lease_id, "isolation-check");
  }
});

function report(mode, leaseId, policy = "baked", starts = Number(mode !== "none")) {
  return {
    lease_id: leaseId, axis_mode: mode, policy_digest: digestText(policy),
    axis_invoked: starts === 1, axis_enforced: mode !== "none", axis_starts: starts,
  };
}

const admitted = {
  leaseId: "L2", cwd: "L2", policy: "hello\r\n", receipt: "run:0", command: "true",
  limits: { tasks: 50, memory_mb: 256, cpu_millis: 1000 },
};

async function experimentalHelper(t, mode, overrides = {}) {
  let count = 0;
  const handle = {
    ...HANDLE, axis_mode: mode, helper_axis_mode: mode, runner_axis_mode: mode, receipts: true,
    ...(mode === "none" && { enforcement: { probed: false, canary_blocked: false, degraded: [], axis_sha256: "", policy_sha256: "" } }),
    ...(mode === "per_lease" && { enforcement: { ...HANDLE.enforcement, axis_sha256: "a".repeat(64), policy_sha256: "b".repeat(64) } }),
    ...overrides.handle,
  };
  const helper = await fakeHelper(({ op }) => {
    if (op.operation === "create") return ok({ kind: "created", handle });
    if (op.operation === "describe") return ok({ kind: "described", helper: { backend: handle.backend, assurance: handle.assurance, image: {}, axis_mode: handle.helper_axis_mode } });
    if (op.operation === "release_lease") return ok({ kind: "lease_released", axis_mode: mode, lease_id: op.lease_id, ...overrides.release });
    if (op.operation !== "exec") return ok({ kind: "destroyed" });
    const starts = Number(mode === "per_call" || (mode === "per_lease" && count++ === 0));
    return ok({ kind: "executed", result: {
      exit_code: 0, stdout: "AXIS: tool output\n", stderr: "", timed_out: false, degraded: [], duration_ms: 2, reported_by: "sandbox",
      execution: { ...report(mode, "L2", admitted.policy, starts), ...overrides.execution },
    } });
  });
  t.after(helper.close);
  const env = { GAS_LAYOUT: "user", GAS_EXPERIMENTAL_AXIS_MODE: mode, SANDBOX_PROFILE: "high_assurance",
    SANDBOX_SOCKET: helper.socketPath, GAS_BROKER_SOCKET: "/broker" };
  return { ...helper, options: { socketPath: helper.socketPath, sessionId: "s1", env, axisMode: mode } };
}

test("AXIS mode: mandatory create, exec and release identity and honest execution evidence", async (t) => {
  for (const mode of ["per_call", "per_lease", "none"]) {
    const { options, requests } = await experimentalHelper(t, mode);
    const box = await createSessionSandbox(options);
    assert.equal(requests[0].op.spec.axis_mode, mode);
    const info = box.bindInfo();
    assert.deepEqual([info.axis_mode, info.helper_axis_mode, info.runner_axis_mode], [mode, mode, mode]);
    assert.equal(info.enforcing, mode !== "none");
    for (const [n, starts] of (mode === "per_call" ? [1, 1] : mode === "per_lease" ? [1, 0] : [0, 0]).entries()) {
      const result = await box.exec({ ...admitted, receipt: `run:${n}` });
      const { spec } = requests[1 + n].op;
      assert.deepEqual([spec.axis_mode, spec.lease_id, spec.receipt], [mode, "L2", `run:${n}`]);
      assert.deepEqual(result.execution, report(mode, "L2", admitted.policy, starts));
      if (mode !== "per_call") assert.equal(result.stdout, "AXIS: tool output");
    }
    await box.releaseLease("L2");
    assert.deepEqual(requests[3].op, { operation: "release_lease", sandbox_id: HANDLE.sandbox_id, lease_id: "L2", axis_mode: mode });
    await box.close();
  }
});

test("AXIS mode: refuse missing, mismatched or extra helper/runner/handle metadata even at default", async (t) => {
  for (const handle of [{ axis_mode: undefined }, { helper_axis_mode: "none" }, { runner_axis_mode: "other" }, { axis_override: "none" }]) {
    const { options } = await experimentalHelper(t, "per_call", { handle });
    await assert.rejects(createSessionSandbox(options), /mode|unknown/);
  }
  for (const handle of [{ receipts: false }, { enforcement: HANDLE.enforcement }, { assurance: "low" }, { backend: "oci" }]) {
    const { options } = await experimentalHelper(t, "none", { handle });
    await assert.rejects(createSessionSandbox(options), /mode/);
  }
});

test("AXIS mode: per-lease startup requires the probed binary and policy digests", async (t) => {
  for (const missing of [{ axis_sha256: "" }, { policy_sha256: undefined }, { policy_sha256: "not-a-digest" }]) {
    const enforcement = { ...HANDLE.enforcement, axis_sha256: "a".repeat(64), policy_sha256: "b".repeat(64), ...missing };
    const { options, requests } = await experimentalHelper(t, "per_lease", { handle: { enforcement } });
    await assert.rejects(createSessionSandbox(options), /mode|probe/);
    assert.deepEqual(requests.map((r) => r.op.operation), ["create", "destroy"]);
  }
});

test("AXIS mode: pin before create and refuse an inconsistent helper description", async (t) => {
  const { options, requests } = await experimentalHelper(t, "none", { handle: { helper_axis_mode: "per_call" } });
  await assert.rejects(createSessionSandbox({ ...options, axisMode: "per_call" }), /mode/);
  await assert.rejects(createSessionSandbox({ ...options, env: { ...options.env, GAS_PROFILE: "production" } }), /AXIS_MODE/);
  assert.equal(requests.length, 0);
  await assert.rejects(describeHelper(options), /mode/);
});

test("AXIS mode: no implicit lease, wrappers or missing controls before IPC", async (t) => {
  const { options, requests } = await experimentalHelper(t, "none");
  const box = await createSessionSandbox(options);
  for (const change of [{ leaseId: undefined }, { leaseId: "L3" }, { receipt: null }, { policy: "" }, { limits: null }, { axisMode: "per_call" }]) {
    await assert.rejects(box.exec({ ...admitted, ...change }), /lease|receipt|policy|limits|mode/i);
  }
  await assert.rejects(box.startHarness({ argv: ["true"], view: true }), /mode/);
  await assert.rejects(box.viewApply({ lease: "L2", policy: "test" }), /mode/);
  await assert.rejects(box.startService({ lease: "L2", argv: ["true"], policy: "test" }), /mode/);
  assert.deepEqual(requests.map((r) => r.op.operation), ["create"]);
});

test("AXIS mode: false or incomplete execution measurements cannot pass the client", async (t) => {
  for (const execution of [
    { lease_id: "L3" }, { axis_mode: undefined }, { policy_digest: digestText("wrong") }, { axis_starts: 1 },
    { axis_invoked: true }, { axis_enforced: true }, { extra: "unsupported" },
  ]) {
    const { options } = await experimentalHelper(t, "none", { execution });
    const box = await createSessionSandbox(options);
    await assert.rejects(box.exec(admitted), /execution|unknown/);
  }
});

test("AXIS mode: unacknowledged release and active leases cannot export", async (t) => {
  const { options, requests } = await experimentalHelper(t, "per_lease", { release: { lease_id: "L3" } });
  const box = await createSessionSandbox(options);
  await box.exec(admitted);
  await assert.rejects(box.syncBack({ path: "L2" }), /release/);
  await assert.rejects(box.releaseLease("L2"), /release/);
  await assert.rejects(box.exportWorkspace(), /release/);
  await assert.rejects(box.exec(admitted), /poison/);
  assert.deepEqual(requests.map((r) => r.op.operation), ["create", "exec", "release_lease"]);
});

test("AXIS boundary: a misspelled create option cannot silently select the default", async (t) => {
  const helper = await fakeHelper(() => ok({ kind: "created", handle: HANDLE }));
  t.after(helper.close);
  await assert.rejects(createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1", axis_mode: "none" }), /unknown/);
  assert.equal(helper.requests.length, 0);
});

test("AXIS boundary: unknown helper and nested handle claims fail closed", async (t) => {
  const helper = await fakeHelper(({ op }) => op.operation === "describe"
    ? ok({ kind: "described", axis_mode: "none", helper: { axis_mode: "per_call", backend: "firecracker", assurance: "high", image: {} } })
    : ok({ kind: "created", handle: { ...HANDLE, image: { ...HANDLE.image, axis_mode: "none" } } }));
  t.after(helper.close);
  await assert.rejects(describeHelper({ socketPath: helper.socketPath }), /unknown/);
  await assert.rejects(createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" }), /unknown/);
});

test("AXIS boundary: missing first start or a second supervisor start poisons the lease", async (t) => {
  for (const repeat of [false, true]) {
    const execution = {};
    const { options } = await experimentalHelper(t, "per_lease", { execution });
    const box = await createSessionSandbox(options);
    if (repeat) await box.exec(admitted);
    Object.assign(execution, { axis_invoked: repeat, axis_starts: Number(repeat) });
    await assert.rejects(box.exec({ ...admitted, receipt: "run:1" }), /supervisor/);
    await assert.rejects(box.releaseLease("L2"), /poison/);
    await assert.rejects(box.syncBack({ path: "L2" }), /release/);
  }
});

test("AXIS boundary: an ambiguous release envelope blocks all exports", async (t) => {
  const helper = await fakeHelper(({ op }) => op.operation === "create"
    ? ok({ kind: "created", handle: HANDLE })
    : { ...ok({ kind: "lease_released", axis_mode: "per_call", lease_id: "L2" }), error: { kind: "rejected", message: "busy" } });
  t.after(helper.close);
  const box = await createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" });
  await assert.rejects(box.releaseLease("L2"), /protocol/);
  await assert.rejects(box.syncBack({ path: "L2" }), /release/);
  await assert.rejects(box.exportWorkspace(), /release/);
  assert.deepEqual(helper.requests.map((r) => r.op.operation), ["create", "release_lease"]);
});

test("AXIS boundary: stale transfer acknowledgements cannot report a successful import or sync", async (t) => {
  const helper = await fakeHelper(({ op }) => op.operation === "create"
    ? ok({ kind: "created", handle: HANDLE })
    : ok({ kind: "lease_released", lease_id: "L2", axis_mode: "per_call" }));
  t.after(helper.close);
  const box = await createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" });
  await assert.rejects(box.importPath("L2"), /protocol/);
  await box.releaseLease("L2");
  await assert.rejects(box.syncBack({ path: "L2" }), /protocol/);
  await assert.rejects(box.exportWorkspace(), /protocol/);
});

test("AXIS boundary: archive sync checks the same protocol envelope before applying bytes", async (t) => {
  for (const change of [{ version: 2 }, { axis_mode: "none" }, { body: { kind: "archive", bytes: 0, extra: true } }]) {
    const helper = await fakeHelper(() => ({ ...ok({ kind: "archive", bytes: 0 }), ...change }));
    t.after(helper.close);
    await assert.rejects(controlArchive(helper.socketPath, { operation: "fetch_archive", path: "L2" }), /protocol/);
  }
});

test("session lifecycle maps to create, exec, destroy", async () => {
  const helper = await fakeHelper(({ op }) => {
    if (op.operation === "create") return ok({ kind: "created", handle: HANDLE });
    if (op.operation === "exec")
      return ok({
        kind: "executed",
        result: {
          exit_code: 0,
          stdout: "hi\n",
          stderr: "",
          timed_out: false,
          degraded: [],
          duration_ms: 3,
          reported_by: "sandbox",
          execution: report("per_call", "L2"),
        },
      });
    return ok({ kind: "destroyed" });
  });
  try {
    const sandbox = await createSessionSandbox({
      socketPath: helper.socketPath,
      sessionId: "s1",
      lease: HANDLE.lease,
    });
    const result = await sandbox.exec({ command: "echo hi", leaseId: "L2", timeoutMs: 1000 });
    assert.deepEqual(
      { code: result.code, stdout: result.stdout, stderr: result.stderr, timedOut: result.timedOut },
      { code: 0, stdout: "hi", stderr: "", timedOut: false },
    );
    assert.equal(typeof result.durationMs, "number");
    assert.equal(sandbox.bindInfo().enforcing, true);
    assert.equal(sandbox.bindInfo().rootfs_sha256, "r");
    assert.equal(sandbox.bindInfo().skills_digest, null, "no skill set, no digest");
    await sandbox.close();
    await sandbox.close();

    const ops = helper.requests.map((r) => r.op.operation);
    assert.deepEqual(ops, ["create", "exec", "destroy"]);
    assert.deepEqual(helper.requests[1].op.spec.argv, ["bash", "-c", "echo hi"]);
    assert.equal(helper.requests[0].op.spec.lease.campaign_id, "L1");
    await assert.rejects(sandbox.exec({ command: "true" }), /closed/);
  } finally {
    helper.close();
  }
});

test("bindInfo names the skill set the sandbox shows, or why it has none", async () => {
  const digest = `sha256:${"a".repeat(64)}`;
  const handle = { ...HANDLE, image: { ...HANDLE.image, skills_digest: digest } };
  const helper = await fakeHelper(() => ok({ kind: "created", handle }));
  try {
    const sandbox = await createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" });
    assert.equal(sandbox.bindInfo().skills_digest, digest);
    assert.equal(sandbox.bindInfo().skills_refused, null);
    assert.equal(sandbox.handle.image.skills_digest, digest);
  } finally {
    helper.close();
  }
  const refused = { ...HANDLE, image: { ...HANDLE.image, skills_refused: "skills digest mismatch" } };
  const helper2 = await fakeHelper(() => ok({ kind: "created", handle: refused }));
  try {
    const sandbox = await createSessionSandbox({ socketPath: helper2.socketPath, sessionId: "s1" });
    assert.deepEqual([sandbox.bindInfo().skills_digest, sandbox.bindInfo().skills_refused], [null, "skills digest mismatch"]);
  } finally {
    helper2.close();
  }
});

test("a developer skill set goes in the create request, and bindInfo names the one the drive holds or why it holds none", async () => {
  const set = { digest: `sha256:${"d".repeat(64)}`, entries: [{ path: "lint", dir: true }, { path: "lint/SKILL.md", executable: false, text: "x" }] };
  const handle = { ...HANDLE, image: { ...HANDLE.image, developer_skills_digest: set.digest } };
  const helper = await fakeHelper(() => ok({ kind: "created", handle }));
  try {
    const sandbox = await createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1", developerSkills: set });
    assert.deepEqual(helper.requests[0].op.spec.developer_skills, set);
    assert.deepEqual([sandbox.bindInfo().developer_skills_digest, sandbox.bindInfo().developer_skills_refused], [set.digest, null]);
  } finally {
    helper.close();
  }
  const refused = { ...HANDLE, image: { ...HANDLE.image, developer_skills_refused: "bad_name: \"../x\"" } };
  const helper2 = await fakeHelper(() => ok({ kind: "created", handle: refused }));
  try {
    const sandbox = await createSessionSandbox({ socketPath: helper2.socketPath, sessionId: "s1" });
    assert.equal("developer_skills" in helper2.requests[0].op.spec, false, "no set, no field");
    assert.deepEqual([sandbox.bindInfo().developer_skills_digest, sandbox.bindInfo().developer_skills_refused], [null, "bad_name: \"../x\""]);
  } finally {
    helper2.close();
  }
});

test("describeHelper asks what every sandbox boots, before any exists", async () => {
  const info = { axis_mode: "per_call", backend: "firecracker", assurance: "high", image: { kernel_sha256: "k", skills_refused: "symlink: a/b" } };
  const helper = await fakeHelper(({ op }) => (op.operation === "describe" ? ok({ kind: "described", helper: info }) : ok({ kind: "destroyed" })));
  try {
    assert.deepEqual(await describeHelper({ socketPath: helper.socketPath }), info);
    assert.deepEqual(helper.requests.map((r) => r.op), [{ operation: "describe" }]);
  } finally {
    helper.close();
  }
});

test("one session sandbox: empty boot, per-call cwd and policy, scoped sync-back", async () => {
  const helper = await fakeHelper(({ op }) => {
    if (op.operation === "create") return ok({ kind: "created", handle: HANDLE });
    if (op.operation === "exec")
      return ok({
        kind: "executed",
        result: { exit_code: 0, stdout: "", stderr: "", timed_out: false, degraded: [], duration_ms: 1, reported_by: "sandbox",
          execution: report("per_call", "L2", op.spec.policy) },
      });
    if (op.operation === "sync_back")
      return ok({ kind: "synced", export: { path: "/s", files: 1, bytes: 2, skipped: [] } });
    return ok({ kind: "destroyed" });
  });
  try {
    const sandbox = await createSessionSandbox({
      socketPath: helper.socketPath,
      sessionId: "s1",
      workspaceSource: "/state",
      emptyWorkspace: true,
    });
    const limits = { tasks: 256, memory_mb: 8192, cpu_millis: 4000 };
    await sandbox.exec({ command: "ls", leaseId: "L2", cwd: "L2", policy: "version: 1\n", limits, receipt: "run:s1:n:0", stablePath: true, timeoutMs: 1000 });
    await sandbox.exec({ command: "ls", leaseId: "L2", timeoutMs: 1000 });
    await sandbox.syncBack({ keep: ["inbox"], path: "L2" });
    await sandbox.syncBack();
    await sandbox.close();

    const [create, exec1, exec2, sync1, sync2] = helper.requests.map((r) => r.op);
    assert.equal(create.spec.empty_workspace, true);
    assert.equal(create.spec.workspace_source, "/state");
    assert.equal(exec1.spec.cwd, "L2");
    assert.equal(exec1.spec.policy, "version: 1\n");
    assert.deepEqual(exec1.spec.limits, limits);
    assert.equal(exec1.spec.receipt, "run:s1:n:0");
    assert.equal(exec1.spec.stable_path, true);
    assert.equal("cwd" in exec2.spec, false);
    assert.equal("policy" in exec2.spec, false);
    assert.equal("limits" in exec2.spec, false);
    assert.equal("receipt" in exec2.spec, false);
    assert.equal("stable_path" in exec2.spec, false, "a runner that predates the stable path still parses the call");
    assert.deepEqual([sync1.path, sync1.keep], ["L2", ["inbox"]]);
    assert.equal("path" in sync2, false);
  } finally {
    helper.close();
  }
});

test("startHarness maps to start_harness and returns pid/uid", async () => {
  const helper = await fakeHelper(({ op }) => {
    if (op.operation === "create") return ok({ kind: "created", handle: HANDLE });
    if (op.operation === "start_harness")
      return ok({
        kind: "harness_started",
        result: { pid: 42, uid: 10000, waited: true, exit_code: 0, stdout: "HTTP/1.1 401", stderr: "" },
      });
    return ok({ kind: "destroyed" });
  });
  try {
    const sandbox = await createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" });
    const started = await sandbox.startHarness({
      argv: ["/usr/local/bin/axis-channel", "messages-probe"],
      wait: true,
      timeoutMs: 15000,
      env: { ANTHROPIC_BASE_URL: "http://127.0.0.1:13400" },
    });
    assert.equal(started.uid, 10000);
    assert.equal(started.waited, true);
    assert.equal(helper.requests[1].op.operation, "start_harness");
    assert.equal(helper.requests[1].op.spec.wait, true);
    assert.equal("receipt" in helper.requests[1].op.spec, false);
    assert.equal("claude_json" in helper.requests[1].op.spec, false);
    await sandbox.startHarness({ argv: ["/harness/bin/claude"], receipt: "harness:s1:r", claudeJson: '{"theme":"dark"}' });
    assert.equal(helper.requests[2].op.spec.receipt, "harness:s1:r");
    assert.equal(helper.requests[2].op.spec.claude_json, '{"theme":"dark"}');
    assert.equal("view" in helper.requests[2].op.spec, false);
    await sandbox.startHarness({ argv: ["/harness/bin/claude"], receipt: "harness:s1:v", view: true });
    assert.equal(helper.requests[3].op.spec.view, true);
    assert.equal("cwd" in helper.requests[3].op.spec, false, "the helper picks the project path");
    await sandbox.close();
  } finally {
    helper.close();
  }
});

test("viewFill, viewScan and viewCopyBack map to view_fill, view_scan and view_copy_back", async () => {
  const scan = { scan_id: 2, files: 1, bytes: 3, changes: [{ path: "a.py", after: { hash: "blake3:aa", size: 3 } }], irregular: [], duration_ms: 1 };
  const copy = { files: 1, hashed: 1, changes: [], skipped: [], duration_ms: 1 };
  const helper = await fakeHelper(({ op }) => {
    if (op.operation === "create") return ok({ kind: "created", handle: HANDLE });
    if (op.operation === "view_fill") return ok({ kind: "view_filled", fill: { files: 1, bytes: 3, written: 1, removed: 0, hashed: 2, skipped: [], duration_ms: 1 } });
    if (op.operation === "view_scan") return ok({ kind: "view_scanned", scan });
    if (op.operation === "view_copy_back") return ok({ kind: "view_copied_back", copy });
    if (op.operation === "view_apply") return ok({ kind: "view_applied", apply: { applied: ["a.py"], conflicts: [], baseline: [], duration_ms: 1 } });
    if (op.operation === "view_read") return ok({ kind: "view_bytes_read", files: [{ path: "a.py", after: "eA==", lease: { hash: "blake3:aa", bytes: "dw==" } }] });
    return ok({ kind: "destroyed" });
  });
  try {
    const sandbox = await createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" });
    const fill = await sandbox.viewFill({ lease: "L1" });
    assert.equal(fill.written, 1);
    assert.deepEqual(helper.requests[1].op, { operation: "view_fill", sandbox_id: HANDLE.sandbox_id, lease: "L1" });
    assert.deepEqual(await sandbox.viewScan(), scan);
    assert.deepEqual(helper.requests[2].op, { operation: "view_scan", sandbox_id: HANDLE.sandbox_id });
    assert.deepEqual(await sandbox.viewCopyBack({ lease: "L1" }), copy);
    assert.deepEqual(helper.requests[3].op, { operation: "view_copy_back", sandbox_id: HANDLE.sandbox_id, lease: "L1" });
    const applied = await sandbox.viewApply({
      lease: "L1",
      scanId: 2,
      entries: [{ path: "a.py", expect: null, after: "blake3:aa" }, { path: "b.py", expect: "blake3:bb", after: null }],
      reset: ["c.py"],
      policy: "version: 1\n",
    });
    assert.deepEqual(applied.applied, ["a.py"]);
    assert.deepEqual(helper.requests[4].op, {
      operation: "view_apply",
      sandbox_id: HANDLE.sandbox_id,
      lease: "L1",
      scan_id: 2,
      entries: [{ path: "a.py", after: "blake3:aa" }, { path: "b.py", expect: "blake3:bb" }],
      reset: ["c.py"],
      policy: "version: 1\n",
    });
    await assert.rejects(sandbox.viewApply({ lease: "L1", scanId: 2, entries: [] }), (e) => e.kind === "invalid_request", "never the baked policy");
    assert.equal(helper.requests.length, 5, "an apply without a policy never reaches the helper");
    const files = await sandbox.viewRead({ lease: "L1", scanId: 2, paths: ["a.py"] });
    assert.equal(Buffer.from(files[0].after, "base64").toString(), "x");
    assert.deepEqual(helper.requests[5].op, { operation: "view_read", sandbox_id: HANDLE.sandbox_id, lease: "L1", scan_id: 2, paths: ["a.py"] });
    await sandbox.close();
    await assert.rejects(sandbox.viewScan(), (e) => e.kind === "closed");
  } finally {
    helper.close();
  }
});

// The same vectors as broker.rs harness_digest_matches_the_client.
test("harnessDigest binds argv, env, cwd, MCP config, a terminal and first-run state, field by field", () => {
  const full = {
    argv: ["/harness/bin/claude", "-p", "hi"],
    env: { HOME: "/home/harness", ANTHROPIC_BASE_URL: "http://127.0.0.1:13400" },
    cwd: "/home/harness",
    mcpJson: '{"mcpServers":{}}',
  };
  assert.equal(harnessDigest(full), "sha256:4b1deca250191a8b69f34b5464c7ef1f3ceda2a99dbb51b9b1293dd97263d0db");
  assert.equal(
    harnessDigest({ ...full, argv: ["/harness/bin/claude", "-p hi"] }),
    "sha256:0c8f5932e3829be314d237f78f1bdd05097745ce295b8c96ddb4dcfe5e501d90",
  );
  assert.equal(
    harnessDigest({ argv: ["/usr/local/bin/axis-channel", "messages-probe"] }),
    "sha256:abe5f272677392b3431904a66d91096a908666c9a2b45d4cfa7c9d57ada98c6a",
  );
  assert.equal(harnessDigest({ ...full, env: { ...full.env, LD_PRELOAD: "/x.so" } }) === harnessDigest(full), false);
  const interactive = { ...full, argv: ["/harness/bin/claude"] };
  assert.equal(harnessDigest(interactive), "sha256:c462c47691b0c4667dc5d556958306f90f0aa3eb210db26e2610d068665c5bdb");
  const onTty = "sha256:b88bd377f497a53567aed8140af062ce5199a5e38cdd2c73cda79c87343cb31c";
  assert.equal(harnessDigest({ ...interactive, tty: { rows: 40, cols: 120 } }), onTty);
  assert.equal(harnessDigest({ ...interactive, tty: { rows: 1, cols: 1 } }), onTty, "the terminal, not its size");
  assert.equal(
    harnessDigest({ ...interactive, tty: { rows: 40, cols: 120 }, claudeJson: '{"hasCompletedOnboarding":true}' }),
    "sha256:91bc5b2535128d70debd8be91c280d694b5eea4ae3e8a8c802f77428a474b3d9",
  );
  const inProject = { ...interactive, cwd: "/work/project", tty: { rows: 40, cols: 120 } };
  assert.equal(
    harnessDigest({ ...inProject, view: true }),
    "sha256:10bf5e8a2f6b747b41db5d765e7e6a78e242edc73a2487c5a61140caa3200c2d",
  );
  assert.equal(harnessDigest(inProject), "sha256:5fa381be4a7e69707cf95dc3a74f440c2d4060a299b08d4d23a0b15c2bdedee6");
});

// The same vector as broker.rs exec_digest_matches_the_client.
test("execDigest binds the exact argv an exec runs, field by field", () => {
  assert.deepEqual(execArgv("echo hi"), ["bash", "-c", "echo hi"]);
  assert.equal(execDigest(execArgv("echo hi")), "sha256:c8c78f3a6f9b85a847beda9540054a20e6d7ab6167bc466fb88488a0298f6bc6");
  assert.notEqual(execDigest(["bash", "-c", "echo  hi"]), execDigest(execArgv("echo hi")));
  assert.notEqual(execDigest(["bash", "-c echo hi"]), execDigest(execArgv("echo hi")), "fields are length-prefixed");
});

test("helper errors surface with their kind", async () => {
  const helper = await fakeHelper(() => ({
    status: "error",
    version: 1,
    error: { kind: "not_enforcing", message: "canary was readable" },
  }));
  try {
    await assert.rejects(
      createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1" }),
      (e) => e instanceof SandboxError && e.kind === "not_enforcing",
    );
  } finally {
    helper.close();
  }
});

/** A helper that reads lines and hands each to `onLine(line, socket, n)`. */
function lineHelper(onLine) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sbx-cancel-"));
  const socketPath = path.join(dir, "helper.sock");
  const server = net.createServer((socket) => {
    let buffered = "";
    let n = 0;
    socket.on("data", (chunk) => {
      buffered += chunk;
      for (let newline; (newline = buffered.indexOf("\n")) !== -1;) {
        const line = JSON.parse(buffered.slice(0, newline));
        buffered = buffered.slice(newline + 1);
        onLine(line, socket, n++);
      }
    });
  });
  return new Promise((resolve) =>
    server.listen(socketPath, () =>
      resolve({ socketPath, close: () => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); } }),
    ),
  );
}

test("an aborted exec asks the helper to kill it and resolves with the answer that comes once it is dead", async (t) => {
  const ac = new AbortController();
  const lines = [];
  const helper = await lineHelper((line, socket, n) => {
    lines.push(line);
    if (n === 0) setImmediate(() => ac.abort());
    else socket.end(JSON.stringify(ok({ kind: "executed", result: { timed_out: true, stderr: "request cancelled" } })) + "\n");
  });
  t.after(helper.close);
  const body = await controlRequest(helper.socketPath, { operation: "exec" }, { signal: ac.signal, cancelOnAbort: true });
  assert.deepEqual(lines.slice(1), [{ cancel: true }]);
  assert.deepEqual(body.result, { timed_out: true, stderr: "request cancelled" });
});

test("an aborted exec the helper does not confirm is a timeout, not a kill", async (t) => {
  const ac = new AbortController();
  const helper = await lineHelper((line, socket, n) => {
    if (n === 0) setImmediate(() => ac.abort());
  });
  t.after(helper.close);
  await assert.rejects(
    controlRequest(helper.socketPath, { operation: "exec" }, { signal: ac.signal, cancelOnAbort: true, cancelConfirmMs: 50 }),
    (e) => e.kind === "timeout" && /may still run/.test(e.message),
  );
});

test("an exec aborted before it is sent never reaches the helper", async (t) => {
  const lines = [];
  const helper = await lineHelper((line) => lines.push(line));
  t.after(helper.close);
  await assert.rejects(
    controlRequest(helper.socketPath, { operation: "exec" }, { signal: AbortSignal.abort(), cancelOnAbort: true }),
    (e) => e.kind === "killed",
  );
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(lines, []);
});

test("missing helper is reported as unavailable", async () => {
  await assert.rejects(
    controlRequest("/nonexistent/helper.sock", { operation: "list" }),
    (e) => e.kind === "unavailable",
  );
});

/** A helper that also speaks import_archive (tar until the client ends) and
 *  fetch_archive (header line, then `archive`). */
function archiveHelper({ archive = Buffer.from("SANDBOX-TAR"), short = false, retries = null, importedBytes } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sbx-archive-"));
  const socketPath = path.join(dir, "helper.sock");
  const requests = [];
  const server = net.createServer((socket) => {
    let buffered = Buffer.alloc(0);
    let request = null;
    socket.on("data", (chunk) => {
      buffered = Buffer.concat([buffered, chunk]);
      if (request) return;
      const newline = buffered.indexOf(0x0a);
      if (newline === -1) return;
      request = JSON.parse(buffered.subarray(0, newline).toString("utf8"));
      requests.push(request);
      const { op } = request;
      if (op.operation === "create") socket.end(JSON.stringify(ok({ kind: "created", handle: HANDLE })) + "\n");
      if (op.operation === "fetch_archive") {
        socket.write(JSON.stringify(ok({ kind: "archive", bytes: archive.length, ...(retries ? { retries } : {}) })) + "\n");
        socket.end(short ? archive.subarray(0, 3) : archive);
      }
    });
    socket.on("end", () => {
      if (request?.op.operation !== "import_archive") return;
      const newline = buffered.indexOf(0x0a);
      request.payload = buffered.subarray(newline + 1).toString("utf8");
      socket.end(JSON.stringify(ok({ kind: "imported_archive", bytes: importedBytes ?? request.payload.length })) + "\n");
    });
  });
  return new Promise((resolve) =>
    server.listen(socketPath, () =>
      resolve({
        socketPath,
        requests,
        dir,
        close: () => {
          server.close();
          fs.rmSync(dir, { recursive: true, force: true });
        },
      }),
    ),
  );
}

/** Stands in for `sandbox-helper tree`: pack prints a tar for the path and its
 *  summary; unpack keeps what it was given and prints a result. */
function fakeTree(dir, { fail = null } = {}) {
  const bin = path.join(dir, "tree-bin");
  const failing = fail ? `printf '%s\\n' '${JSON.stringify(fail)}' >&2; exit 1` : "";
  fs.writeFileSync(
    bin,
    `#!/bin/sh
${failing}
[ "$1" = tree ] || exit 64
case "$2" in
  pack) printf 'TAR-OF-%s' "$4"; printf '{"files":1,"bytes":9,"skipped":[]}\\n' >&2 ;;
  unpack) /bin/cat > "${dir}/unpacked"; printf '%s ' "$@" > "${dir}/unpack-args"
          printf '{"path":"%s/%s","files":1,"bytes":11,"skipped":[]}\\n' "$3" "$4" ;;
esac
`,
    { mode: 0o755 },
  );
  return bin;
}

test("AXIS boundary: a kept workspace requires acknowledgement of the entire import", { skip: process.platform === "win32" }, async (t) => {
  const helper = await archiveHelper({ importedBytes: 0 });
  t.after(helper.close);
  const box = await createSessionSandbox({
    socketPath: helper.socketPath, sessionId: "s1", emptyWorkspace: true, workspaceSource: "/state", treeBin: fakeTree(helper.dir),
  });
  await assert.rejects(box.importPath("L2"), /protocol/);
  assert.deepEqual(helper.requests.map((r) => r.op.operation), ["create", "import_archive"]);
});

test("with treeBin the helper never sees the state root: the gateway packs and applies the tars", { skip: process.platform === "win32" }, async () => {
  const helper = await archiveHelper();
  try {
    const treeBin = fakeTree(helper.dir);
    const sandbox = await createSessionSandbox({
      socketPath: helper.socketPath,
      sessionId: "s1",
      workspaceSource: "/var/lib/gas/audit.state",
      emptyWorkspace: true,
      treeBin,
    });
    assert.deepEqual(await sandbox.importPath("L2"), { files: 1, bytes: 9, skipped: [] });
    const synced = await sandbox.syncBack({ keep: ["inbox"], path: "L2" });
    assert.equal(synced.path, "/var/lib/gas/audit.state/L2");
    assert.equal("retries" in synced, false);

    const [create, imported, fetched] = helper.requests;
    assert.equal("workspace_source" in create.op.spec, false);
    assert.equal(create.op.spec.empty_workspace, true);
    assert.deepEqual([imported.op.operation, imported.op.dest, imported.payload], ["import_archive", "L2", "TAR-OF-L2"]);
    assert.deepEqual([fetched.op.operation, fetched.op.path], ["fetch_archive", "L2"]);
    assert.equal(fs.readFileSync(path.join(helper.dir, "unpacked"), "utf8"), "SANDBOX-TAR");
    assert.equal(fs.readFileSync(path.join(helper.dir, "unpack-args"), "utf8"), "tree unpack /var/lib/gas/audit.state L2 --keep inbox ");
    await assert.rejects(sandbox.syncBack({ keep: [] }), (e) => e.kind === "invalid_request");
  } finally {
    helper.close();
  }
});

test("with treeBin, the exports the helper asked for again are in the sync-back's result", { skip: process.platform === "win32" }, async () => {
  const retries = [{ runner_sha256: "aa", received_sha256: "bb", error: "extract: archive arrived as sha256 bb, the runner sent aa" }];
  const helper = await archiveHelper({ retries });
  try {
    const sandbox = await createSessionSandbox({
      socketPath: helper.socketPath,
      sessionId: "s1",
      workspaceSource: "/state",
      emptyWorkspace: true,
      treeBin: fakeTree(helper.dir),
    });
    assert.deepEqual((await sandbox.syncBack({ path: "L2" })).retries, retries);
  } finally {
    helper.close();
  }
});

test("a short archive, a tree failure and a treeBin without a kept root are refused", { skip: process.platform === "win32" }, async () => {
  const helper = await archiveHelper({ short: true });
  try {
    const opts = { socketPath: helper.socketPath, sessionId: "s1", workspaceSource: "/state", emptyWorkspace: true };
    const sandbox = await createSessionSandbox({ ...opts, treeBin: fakeTree(helper.dir) });
    await assert.rejects(sandbox.syncBack({ path: "L2" }), (e) => e.kind === "protocol");
    const failing = await createSessionSandbox({
      ...opts,
      treeBin: fakeTree(helper.dir, { fail: { kind: "rejected", message: "import exceeds 10 bytes" } }),
    });
    await assert.rejects(failing.importPath("L2"), (e) => e.kind === "rejected" && /exceeds 10 bytes/.test(e.message));
    await assert.rejects(
      createSessionSandbox({ socketPath: helper.socketPath, sessionId: "s1", treeBin: "/bin/true" }),
      (e) => e.kind === "invalid_request",
    );
  } finally {
    helper.close();
  }
});
