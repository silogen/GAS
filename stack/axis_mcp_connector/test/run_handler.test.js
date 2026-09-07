// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Prove stdoutRaw survives the run_handler → classifyToolCall hop, and that
// a synthetic D2 refuse never reaches exec. No lease mint/renew (D3).

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SessionIdentity } from "../src/identity.js";
import { JsonlFallbackSink } from "../src/fallback_sink.js";
import { handleRun } from "../src/run_handler.js";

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
