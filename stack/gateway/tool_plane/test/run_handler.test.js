// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Prove stdoutRaw survives the run_handler → classifyToolCall hop, that a
// synthetic D2 refuse never reaches exec, and that D3 drain refuses L3 while
// sibling L4 still runs. memSink has no applyLeaseCommand (D2 tests skip the fence).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { BLOCK_REASON } from "../disposition.js";

function memSink() {
  const events = [];
  return {
    events,
    ok: () => true,
    emit(e) {
      events.push(e);
    },
    close() {},
  };
}

function identity(session) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: "mem-stamp",
  });
}

test("handleRun: AXIS setup banners on stdoutRaw stay command_error", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-"));
  try {
    const sink = memSink();
    const out = await handleRun({
      command: "echo work; exit 3",
      identity: identity("sess-stdout-raw"),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: {},
      exec: async () => ({
        code: 3,
        stdout: "work",
        stderr: "",
        stdoutRaw:
          "landlock: ABI version 8\nseccomp: prepared default-deny mode\nwork\n",
        stderrRaw: "",
        timedOut: false,
        durationMs: 1,
      }),
    });
    assert.equal(out.ran, true);
    assert.equal(out.event.decision, "allow");
    assert.equal(out.event.outcome, "command_error");
    assert.equal(out.event.sandbox_hint, "none");
    assert.equal(out.event.admission.decision, "admit");
    assert.deepEqual(out.event.admission.evidence, []);
    assert.equal(out.event.schema_version, "1.2");
    assert.ok(out.event.lease_id);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: AXIS denial on stdoutRaw is sandbox_error", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-deny-"));
  try {
    const sink = memSink();
    const out = await handleRun({
      command: "cat ~/.ssh/id_rsa",
      identity: identity("sess-stdout-deny"),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: {},
      exec: async () => ({
        code: 1,
        stdout: "",
        stderr: "",
        stdoutRaw: "axis_sandbox::landlock denied /home/u/.ssh\n",
        stderrRaw: "",
        timedOut: false,
        durationMs: 1,
      }),
    });
    assert.equal(out.event.outcome, "sandbox_error");
    assert.equal(out.event.sandbox_hint, "landlock");
    assert.equal(out.event.decision, "allow");
    assert.equal(out.event.admission.decision, "admit");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: synthetic refuse does not exec and is named admission.refuse", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-refuse-"));
  try {
    const sink = memSink();
    let execCalls = 0;
    const out = await handleRun({
      command: "echo SHOULD_NOT_RUN",
      identity: identity("sess-refuse"),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AUDIT_REQUIRED: "1" },
      policyWouldDeny: true,
      policyDigest: "sha256:synthetic",
      exec: async () => {
        execCalls += 1;
        return { code: 0, stdout: "no", stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(out.ran, false);
    assert.equal(out.event.decision, "block");
    assert.equal(out.event.outcome, "not_run");
    assert.equal(out.event.admission.decision, "refuse");
    assert.equal(out.event.block_reason, "policy");
    assert.notEqual(out.event.decision, "deny");
    assert.match(out.mcpText, /admission refused/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: AXIS_ADMISSION_REFUSE env is the synthetic refuse path", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-env-refuse-"));
  try {
    const sink = memSink();
    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: identity("sess-env-refuse"),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AXIS_ADMISSION_REFUSE: "1" },
      exec: async () => {
        execCalls += 1;
        return { code: 0, stdout: "no", stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(out.event.admission.decision, "refuse");
    assert.equal(out.event.block_reason, "policy");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: require_approval is a legal admission.decision (no UI)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-approval-"));
  try {
    const sink = memSink();
    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: identity("sess-approval"),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AXIS_ADMISSION_REQUIRE_APPROVAL: "1" },
      approver: "alice",
      exec: async () => {
        execCalls += 1;
        return { code: 0, stdout: "no", stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(out.event.admission.decision, "require_approval");
    assert.equal(out.event.decision, "block");
    assert.match(out.mcpText, /requires approval/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: revoke(L2) refuses L3 next renew; sibling L4 still runs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-drain-"));
  const dbPath = join(dir, "audit.db");
  try {
    const { SqliteEventSink } = await import("../sqlite_events.js");
    const { LEASE_OP } = await import("../../../shared/lease_authority.js");
    const sink = new SqliteEventSink({ dbPath });
    const auth = sink.leases();
    auth.apply({ command_id: "mint:L1", op: LEASE_OP.mint, lease_id: "L1" });
    auth.apply({
      command_id: "mint:L2",
      op: LEASE_OP.mint,
      lease_id: "L2",
      parent_lease_id: "L1",
    });
    auth.apply({
      command_id: "mint:L3",
      op: LEASE_OP.mint,
      lease_id: "L3",
      parent_lease_id: "L2",
    });
    auth.apply({
      command_id: "mint:L4",
      op: LEASE_OP.mint,
      lease_id: "L4",
      parent_lease_id: "L1",
    });
    auth.apply({ command_id: "revoke-L2", op: LEASE_OP.revoke, lease_id: "L2" });

    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const idL3 = new SessionIdentity({
      AXIS_SESSION: "tree-l3",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L3",
      AXIS_PARENT_LEASE_ID: "L2",
      AXIS_CAMPAIGN_ID: "L1",
      AXIS_NODE_ID: "N3",
    });
    const idL4 = new SessionIdentity({
      AXIS_SESSION: "tree-l4",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L4",
      AXIS_PARENT_LEASE_ID: "L1",
      AXIS_CAMPAIGN_ID: "L1",
      AXIS_NODE_ID: "N4",
    });
    let l3exec = 0;
    let l4exec = 0;
    const okExec = async () => ({
      code: 0,
      stdout: "ok",
      stderr: "",
      stderrRaw: "",
      timedOut: false,
      durationMs: 1,
    });
    const drained = await handleRun({
      command: "echo L3",
      identity: idL3,
      seq: 0,
      trace: null,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        l3exec += 1;
        return okExec();
      },
    });
    const sibling = await handleRun({
      command: "echo L4",
      identity: idL4,
      seq: 0,
      trace: null,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        l4exec += 1;
        return okExec();
      },
    });

    assert.equal(l3exec, 0);
    assert.equal(drained.ran, false);
    assert.equal(drained.event.admission.decision, "refuse");
    assert.equal(drained.event.admission.reason, "lease_revoked");
    assert.equal(drained.event.decision, "block");
    assert.equal(drained.event.outcome, "not_run");
    assert.equal(drained.event.block_reason, "lease_revoked");
    assert.equal(drained.event.lease_id, "L3");
    assert.equal(l4exec, 1);
    assert.equal(sibling.ran, true);
    assert.equal(sibling.event.admission.decision, "admit");
    assert.equal(sibling.event.decision, "allow");
    assert.equal(sibling.event.lease_id, "L4");
    assert.equal(auth.get("L3").state, "ACTIVE");
    assert.equal(auth.get("L2").state, "DRAINING");
    assert.equal(auth.get("L4").state, "ACTIVE");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: sibling envelope declare is refuse cross_lease_state and does not exec", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-m1-"));
  const dbPath = join(dir, "audit.db");
  const stateRoot = join(dir, "state");
  try {
    const { SqliteEventSink } = await import("../sqlite_events.js");
    const { writeFile } = await import("node:fs/promises");
    const { mkdir } = await import("node:fs/promises");
    const sink = new SqliteEventSink({ dbPath });
    const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
    const { LEASE_OP } = await import("../../../shared/lease_authority.js");
    sink.applyLeaseCommand({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
    sink.applyLeaseCommand({ command_id: "mint:L-B", op: LEASE_OP.mint, lease_id: "L-B" });
    const idA = new SessionIdentity({
      AXIS_SESSION: "m1-a",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L-A",
      AXIS_CAMPAIGN_ID: "L-A",
      AXIS_NODE_ID: "N-A",
    });
    const idB = new SessionIdentity({
      AXIS_SESSION: "m1-b",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L-B",
      AXIS_CAMPAIGN_ID: "L-B",
      AXIS_NODE_ID: "N-B",
    });
    const okExec = async () => ({
      code: 0,
      stdout: "ok",
      stderr: "",
      stderrRaw: "",
      timedOut: false,
      durationMs: 1,
    });
    await handleRun({
      command: "echo A",
      identity: idA,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      stateRoot,
      exec: async (_cmd, ctx) => {
        await mkdir(ctx.cwd, { recursive: true });
        await writeFile(join(ctx.cwd, "memory.db"), "A-SECRET");
        return okExec();
      },
    });
    await handleRun({
      command: "echo B",
      identity: idB,
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      stateRoot,
      exec: okExec,
    });
    let shareExec = 0;
    const share = await handleRun({
      command: "echo SHARE_TO_SIBLING",
      identity: idA,
      seq: 1,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      stateRoot,
      shareRequest: { name: "memory.db", audience: ["L-B"] },
      exec: async () => {
        shareExec += 1;
        return okExec();
      },
    });
    assert.equal(shareExec, 0);
    assert.equal(share.ran, false);
    assert.equal(share.event.admission.decision, "refuse");
    assert.equal(share.event.admission.reason, "cross_lease_state");
    assert.equal(share.event.block_reason, "cross_lease_state");
    assert.equal(share.event.decision, "block");
    assert.equal(share.event.outcome, "not_run");
    assert.deepEqual(share.event.admission.evidence, []);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

const githubEgress = [{ audience: "github", scopes: ["repo.push"] }];

test("handleRun: malformed git push refuses and never execs AXIS", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-bad-"));
  let execs = 0;
  try {
    const id = identity("sess-bad-push");
    id.lineage.egress = githubEgress;
    const out = await handleRun({
      command: "git push --force origin main",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: { GITHUB_PAT: "pat-value", AXIS_APPROVER: "ops" },
      exec: async () => {
        execs += 1;
        return { code: 0, stdout: "axis", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(execs, 0);
    assert.match(out.mcpText, /egress refused/);
    assert.equal(out.mcpText.includes("pat-value"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: git push on empty egress refuses (Remediation)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-rem-"));
  let execs = 0;
  try {
    const id = identity("sess-rem");
    id.lineage.egress = [];
    const out = await handleRun({
      command: "git push origin main",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: { GITHUB_PAT: "pat-value", AXIS_APPROVER: "ops" },
      exec: async () => {
        execs += 1;
        return { code: 0, stdout: "axis", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(execs, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: Publish git push injects on gateway; AXIS never runs; PAT stripped", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-pub-"));
  let execs = 0;
  let forwarded = 0;
  try {
    const id = identity("sess-pub");
    id.lineage.egress = githubEgress;
    const out = await handleRun({
      command: "git push origin main",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: { GITHUB_PAT: "super-secret-pat", AXIS_APPROVER: "ops" },
      exec: async () => {
        execs += 1;
        return { code: 0, stdout: "axis-ran", stderr: "" };
      },
      egressForward: async (token) => {
        forwarded += 1;
        assert.equal(token, "super-secret-pat");
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    assert.equal(out.ran, true);
    assert.equal(execs, 0);
    assert.equal(forwarded, 1);
    assert.match(out.mcpText, /pushed/);
    assert.equal(out.mcpText.includes("super-secret-pat"), false);
    assert.equal(JSON.stringify(out.event).includes("super-secret-pat"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: curl github.com stays in AXIS (no inject)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-curl-"));
  let execs = 0;
  let forwarded = 0;
  try {
    const id = identity("sess-curl");
    id.lineage.egress = githubEgress;
    const out = await handleRun({
      command: "curl https://github.com",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: { GITHUB_PAT: "super-secret-pat", AXIS_APPROVER: "ops" },
      exec: async (cmd) => {
        execs += 1;
        assert.equal(cmd, "curl https://github.com");
        return { code: 1, stdout: "", stderr: "blocked", stdoutRaw: "", stderrRaw: "blocked" };
      },
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "nope", stderr: "" };
      },
    });
    assert.equal(out.ran, true);
    assert.equal(execs, 1);
    assert.equal(forwarded, 0);
    assert.equal(out.mcpText.includes("super-secret-pat"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: held approval does not unwrap", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-held-"));
  let forwarded = 0;
  try {
    const id = identity("sess-held");
    id.lineage.egress = githubEgress;
    const out = await handleRun({
      command: "git push origin main",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: { GITHUB_PAT: "super-secret-pat" },
      exec: async () => ({ code: 0, stdout: "axis", stderr: "" }),
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(forwarded, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
