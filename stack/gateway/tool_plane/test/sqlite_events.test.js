// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import {
  SqliteEventSink,
  buildSessionStart,
  buildSessionEnd,
  buildToolCall,
  buildSandboxRelease,
  buildSandboxSyncFailed,
  buildWorkspaceSeed,
  buildHarnessConversation,
  harnessBlock,
  buildAuthorityMismatch,
  projectRecorder,
} from "../sqlite_events.js";
import { hashEventData } from "../../../shared/sqlite_sink.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";

const ADMIT = {
  decision: "admit",
  reason: null,
  policy_digest: null,
  approver: null,
  evidence: [],
};

function id() {
  return new SessionIdentity({
    AXIS_SESSION: "sess-sqlite-1",
    AXIS_USER: "alice",
    AXIS_TENANT: "amd-corp",
    AXIS_DEVICE_ID: "dev-7",
    AXIS_POLICY_SOURCE: "local-control",
    AXIS_POLICY_ID: "coding-agent",
    AXIS_LEASE_ID: "lease-stamp",
    AXIS_NODE_ID: "node-stamp",
  });
}

function toolCall(extra = {}) {
  return buildToolCall({
    identity: extra.identity || id(),
    seq: extra.seq ?? 3,
    argvRedacted: extra.argvRedacted || ["bash", "-c", "echo hello"],
    decision: extra.decision ?? "allow",
    outcome: extra.outcome ?? "ok",
    sandboxHint: extra.sandboxHint ?? "none",
    blockReason: extra.blockReason ?? null,
    result:
      extra.result === undefined
        ? { code: 0, durationMs: 10, timedOut: false }
        : extra.result,
    trace: extra.trace,
    admission: extra.admission || ADMIT,
    ...(extra.toolName ? { toolName: extra.toolName } : {}),
  });
}

test("toolcall names its tool: run, or the file tool with its own argv", () => {
  assert.equal(toolCall().attributes["tool.name"], "run");
  const e = toolCall({ toolName: "write", argvRedacted: ["write", "a.py", `content sha256:${"0".repeat(64)} 3 bytes`] });
  assert.equal(e.attributes["tool.name"], "write");
  assert.deepEqual(e.command.argv_redacted, ["write", "a.py", `content sha256:${"0".repeat(64)} 3 bytes`]);
});

test("toolcall names the session sandbox only when the call ran in one", () => {
  assert.equal("sandbox" in toolCall(), false);
  const e = toolCall({
    result: {
      code: 0,
      durationMs: 10,
      timedOut: false,
      sandboxId: "sbx-1",
      sandboxBackend: "firecracker",
      sandboxAssurance: "high",
    },
  });
  assert.deepEqual(e.sandbox, { id: "sbx-1", backend: "firecracker", assurance: "high", reported_by: "sandbox" });
});

test("AXIS telemetry: one-shot attestation names the request, not an unverified binding", () => {
  const identity = new SessionIdentity({ GAS_LAYOUT: "user", GAS_EXPERIMENTAL_AXIS_MODE: "none" });
  const row = buildSessionStart(identity, { gating_attested: false });
  assert.deepEqual([row.axis_mode_requested, row.axis_mode_effective, row.axis_enforced], ["none", null, false]);
});

test("AXIS telemetry: no invocation on a block, unknown after lost IPC, never enforcement in none", () => {
  const identity = id();
  identity.requestedAxisMode = "none";
  const start = buildSessionStart(identity);
  assert.equal(start.axis_mode_requested, "none");
  assert.equal(start.axis_mode_effective, null, "unverified handle is not an effective mode");
  for (const mode of ["none", "per_lease"]) {
    identity.requestedAxisMode = mode;
    const blocked = toolCall({ identity, result: null, decision: "block", outcome: "not_run", blockReason: "policy" });
    assert.deepEqual([blocked.axis_invoked, blocked.axis_enforced, blocked.axis_starts], [false, false, 0]);
    const result = { code: 125, durationMs: 11, poisonReason: "lease poisoned", executionUnknown: true, effectiveAxisMode: mode };
    const lost = toolCall({ identity, result, outcome: "sandbox_error" });
    assert.equal(lost.poison_reason, "lease poisoned");
    assert.equal(lost.axis_mode_effective, mode);
    assert.deepEqual([lost.axis_invoked, lost.axis_enforced, lost.axis_starts], mode === "none" ? [false, false, 0] : [null, null, null]);
    const failed = buildSandboxSyncFailed(identity, { requestedAxisMode: mode, effectiveAxisMode: mode,
      leaseId: "L2", sandboxId: "box", durationMs: 13, reason: "idle", poisonReason: "cleanup unconfirmed" });
    assert.equal(failed.poison_reason, "cleanup unconfirmed");
    assert.equal(failed.release_reason, "idle");
    assert.equal(failed.wall_ms, 13);
  }
});

test("authority_mismatch records claimed vs derived role, never uses the claim as lease_id", () => {
  const e = buildAuthorityMismatch(id(), {
    seq: 3,
    claimed_role_id: "Testing",
    derived_role_id: 0,
    derived_lease_id: "L102",
    reason: "not_integer",
  });
  assert.equal(e.event, "axis.lineage.authority_mismatch");
  assert.equal(e.claimed_role_id, "Testing");
  assert.equal(e.derived_role_id, 0);
  assert.equal(e.derived_lease_id, "L102");
  assert.equal(e.reason, "not_integer");
  assert.equal(e.lease_id, "lease-stamp");
});

test("sandbox_release names the released lease, the sandbox, what sync-back refused and the exports it asked for again", () => {
  const e = buildSandboxRelease(id(), {
    leaseId: "L-child",
    sandboxId: "sbx-1",
    backend: "container",
    assurance: "low",
    reason: "session_end",
    synced: { path: "/x", files: 2, bytes: 30, skipped: [".envrc (refused)"] },
  });
  assert.equal(e.event, "axis.sandbox_release");
  assert.equal(e.lease_id, "L-child");
  assert.deepEqual(e.sandbox, { id: "sbx-1", backend: "container", assurance: "low" });
  assert.deepEqual(e.sync_back, { files: 2, bytes: 30, skipped: [".envrc (refused)"], retries: [] });
  assert.equal(e.synced, true);
  assert.equal(e.sync_error, null);
  const retry = { runner_sha256: "aa", received_sha256: "bb", error: "extract: archive arrived as sha256 bb, the runner sent aa" };
  const retried = buildSandboxRelease(id(), {
    sandboxId: "sbx-1",
    reason: "session_end",
    synced: { files: 2, bytes: 30, skipped: [], retries: [retry, { runner_sha256: 7, error: "x".repeat(600) }] },
  });
  assert.deepEqual(retried.sync_back.retries, [retry, { runner_sha256: null, received_sha256: null, error: "x".repeat(512) }]);
  const lost = buildSandboxRelease(id(), { sandboxId: "sbx-1", reason: "sandbox_lost", synced: null, syncError: "sandbox_lost" });
  assert.equal(lost.lease_id, "lease-stamp");
  assert.equal(lost.sync_back, null);
  assert.equal(lost.synced, false);
  assert.equal(lost.sync_error, "sandbox_lost");
  assert.equal(buildSandboxRelease(id(), { sandboxId: "sbx-1", reason: "x", synced: null }).sync_error, "sync_failed");
});

test("sandbox_sync_failed says the sandbox kept a lease's work it could not sync", () => {
  const e = buildSandboxSyncFailed(id(), {
    leaseId: "L-child",
    sandboxId: "sbx-1",
    backend: "firecracker",
    assurance: "high",
    reason: "idle",
    syncError: "export_too_many",
  });
  assert.equal(e.event, "axis.sandbox_sync_failed");
  assert.equal(e.lease_id, "L-child");
  assert.equal(e.reason, "idle");
  assert.equal(e.sync_error, "export_too_many");
  assert.deepEqual(e.sandbox, { id: "sbx-1", backend: "firecracker", assurance: "high" });
});

test("workspace_seed and harness.conversation carry ids, counts and digests only", () => {
  const seed = buildWorkspaceSeed(id(), {
    lease_id: "L-turn2",
    source_lease_id: "L-turn1",
    source_synced: true,
    files: 2,
    bytes: 11,
    digest: "sha256:ab",
    skipped: ["link (symlink)"],
    head_before: "L-turn1",
    head_advanced: true,
  });
  assert.equal(seed.event, "axis.workspace_seed");
  assert.equal(seed.lease_id, "L-turn2");
  assert.equal(seed.source_lease_id, "L-turn1");
  assert.equal(seed.source_synced, true);
  assert.equal(seed.refused, null);
  assert.deepEqual([seed.head_before, seed.head_advanced], ["L-turn1", true]);
  const refused = buildWorkspaceSeed(id(), { lease_id: "L-turn3", refused: "source_lost", sync_error: "sandbox_lost" });
  assert.deepEqual([refused.head_before, refused.head_advanced, refused.sync_error], [null, false, "sandbox_lost"]);
  assert.deepEqual(
    Object.keys(seed).filter((k) => /content|text|body/.test(k)),
    [],
  );
  const convo = buildHarnessConversation(id(), {
    harness: "claude-code",
    conversation_id: "0f8fad5b-d9cb-469f-a165-70867728950e",
    resumed: true,
  });
  assert.equal(convo.event, "axis.harness.conversation");
  assert.equal(convo.campaign_id, "lease-stamp");
  assert.equal(convo.conversation_id, "0f8fad5b-d9cb-469f-a165-70867728950e");
  assert.equal(convo.resumed, true);
});

test("buildSessionStart carries identity + policy", () => {
  const e = buildSessionStart(id(), { platform: null });
  assert.equal(e.event, "axis.session_start");
  assert.equal(e.identity.session, "sess-sqlite-1");
  assert.equal(e.identity.user, "alice");
  assert.equal(e.policy.source, "local-control");
  assert.equal(e.policy.id, "coding-agent");
  assert.equal(e.lease_id, "lease-stamp");
  assert.equal(e.campaign_id, "lease-stamp");
  assert.equal(typeof e.time, "number");
  assert.ok(!("gating_attested" in e), "omit gating_attested when harness did not probe");
  assert.ok(!("attestation" in e), "omit chokepoint when harness did not probe");
  assert.ok(!("profile" in e), "omit profile when the caller did not give one");
  assert.equal(buildSessionStart(id(), { platform: null, profile: "production" }).profile, "production");
});

test("buildSessionStart stamps platform snapshot on the session row (root join)", () => {
  const platform = {
    os: { type: "Linux", release: "6.8", pretty_name: "Ubuntu", id: "ubuntu", version_id: "24.04" },
    dmi: { product_sku: "SKU-1", product_serial: null },
    tpm: { present: true },
    secure_boot: true,
  };
  const e = buildSessionStart(id(), { platform });
  assert.equal(e.campaign_id, "lease-stamp");
  assert.equal(e.platform.dmi.product_sku, "SKU-1");
  assert.equal(e.platform.tpm.present, true);
  assert.equal(e.platform.secure_boot, true);
  assert.ok(!("identity_ek" in (e.platform.tpm || {})));
});

test("session bookends omit lineage until a lease_id is bound", () => {
  const unbound = new SessionIdentity({
    AXIS_SESSION: "sess-unbound",
    AXIS_USER: "alice",
  });
  const start = buildSessionStart(unbound);
  const end = buildSessionEnd(unbound);
  assert.equal(start.lease_id, undefined);
  assert.equal(start.campaign_id, undefined);
  assert.equal(end.lease_id, undefined);
  assert.equal(end.campaign_id, undefined);
});

test("buildSessionStart carries gating_attested when provided", () => {
  assert.equal(buildSessionStart(id(), { gating_attested: true }).gating_attested, true);
  assert.equal(buildSessionStart(id(), { gating_attested: false }).gating_attested, false);
});

test("buildSessionStart carries attestation.chokepoint enum", () => {
  const v = buildSessionStart(id(), { chokepoint: "verified" });
  assert.equal(v.attestation.chokepoint, "verified");
  assert.equal(v.gating_attested, true);
  const f = buildSessionStart(id(), { chokepoint: "failed" });
  assert.equal(f.attestation.chokepoint, "failed");
  assert.equal(f.gating_attested, false);
  const s = buildSessionStart(id(), { chokepoint: "skipped" });
  assert.equal(s.attestation.chokepoint, "skipped");
  assert.ok(!("gating_attested" in s));
});

test("buildSessionStart carries what the launch opened of the harness, and nothing when it opened nothing", () => {
  assert.ok(!("harness_launch" in buildSessionStart(id(), { platform: null })));
  const launch = { version: 1, tools: ["TodoWrite"], project_memory: { state: "loaded", sha256: "a".repeat(64) } };
  assert.deepEqual(buildSessionStart(id(), { platform: null, harness_launch: launch }).harness_launch, launch);
});

test("buildSessionStart REJECTS an unknown chokepoint", () => {
  assert.throws(
    () => buildSessionStart(id(), { chokepoint: "maybe" }),
    /verified\|failed\|skipped/,
  );
});

test("buildSessionStart H0 policy digest does not set chokepoint verified", () => {
  const e = buildSessionStart(id(), {
    policy_digest: "sha256:" + "a".repeat(64),
    expected_policy_digest: "sha256:" + "b".repeat(64),
    policy_digest_match: false,
    policy_digest_reason: "mismatch",
  });
  assert.equal(e.attestation.policy_digest_match, false);
  assert.equal(e.attestation.policy_digest_reason, "mismatch");
  assert.ok(!("chokepoint" in e.attestation));
  assert.ok(!("gating_attested" in e));
});

test("buildSessionStart carries the digest of the lease limits the session runs under", () => {
  const digest = "sha256:" + "c".repeat(64);
  assert.equal(buildSessionStart(id(), { lease_limits_digest: digest, platform: null }).attestation.lease_limits_digest, digest);
  const both = buildSessionStart(id(), { chokepoint: "verified", lease_limits_digest: digest, platform: null });
  assert.deepEqual(both.attestation, { chokepoint: "verified", lease_limits_digest: digest });
  assert.ok(!("attestation" in buildSessionStart(id(), { lease_limits_digest: null, platform: null })));
});

test("buildToolCall records the lease's envelope, policy digest, why it fell back, and its limits", () => {
  const identity = id();
  Object.assign(identity.lineage, {
    envelope: "ExecuteLocal",
    policy_digest: "sha256:" + "d".repeat(64),
    policy_digest_reason: "mismatch",
    limits: { tasks: 256, memory_mb: 8192, cpus: 4 },
  });
  const e = toolCall({ identity });
  assert.equal(e.envelope, "ExecuteLocal");
  assert.equal(e.policy_digest, "sha256:" + "d".repeat(64));
  assert.equal(e.policy_digest_reason, "mismatch");
  assert.deepEqual(e.limits, { tasks: 256, memory_mb: 8192, cpus: 4 });

  const plain = toolCall();
  for (const field of ["envelope", "policy_digest", "policy_digest_reason", "limits"]) {
    assert.ok(!(field in plain), field);
  }
});

test("buildSessionStart can be D0 verified and H0 mismatch", () => {
  const e = buildSessionStart(id(), {
    chokepoint: "verified",
    policy_digest_match: false,
    policy_digest_reason: "mismatch",
  });
  assert.equal(e.attestation.chokepoint, "verified");
  assert.equal(e.gating_attested, true);
  assert.equal(e.attestation.policy_digest_match, false);
});

test("buildSessionEnd carries identity", () => {
  const e = buildSessionEnd(id());
  assert.equal(e.event, "axis.session_end");
  assert.equal(e.identity.session, "sess-sqlite-1");
  assert.equal(e.lease_id, "lease-stamp");
  assert.equal(e.campaign_id, "lease-stamp");
  assert.equal(e.telemetry, undefined);
});

test("buildSessionEnd stamps proxy coverage when given", () => {
  const e = buildSessionEnd(id(), { llm_requests: 2, llm_with_tokens: 1, last_event_time: 9 });
  assert.deepEqual(e.telemetry, { llm_requests: 2, llm_with_tokens: 1, last_event_time: 9 });
});

test("buildSessionEnd links to the session_start it ends, and to nothing without one", () => {
  const identity = id();
  const start = buildSessionStart(identity, { platform: null });
  const end = buildSessionEnd(identity, null, start);
  assert.deepEqual(end.links, [{ trace_id: start.trace_id, span_id: start.span_id, attributes: { "gas.link.type": "ends" } }]);
  assert.equal(end.trace_id, start.trace_id);
  assert.equal(buildSessionEnd(identity).links, undefined);
});

test("projectRecorder: a pull's landed row links to the project_out that sent that lease's files, and to nothing for another lease", () => {
  const written = [];
  const record = projectRecorder(id(), (e) => written.push(e));
  record("in", { lease_id: "L1", files: 3, bytes: 30, digest: "sha256:in", skipped: [] });
  record("out", { lease_id: "L1", files: 1, bytes: 10, digest: "sha256:old" });
  record("out", { lease_id: "L1", files: 2, bytes: 20, digest: "sha256:new" });
  const landed = { written: 2, removed: 0, kept: 0, reasons: {}, written_digest: null, removed_digest: null, kept_digest: null };
  record("landed", { lease_id: "L1", ...landed });
  record("landed", { lease_id: "L2", ...landed });
  assert.deepEqual(written.map((e) => e.event), ["axis.project_in", "axis.project_out", "axis.project_out", "axis.project_landed", "axis.project_landed"]);
  const [, , last, here, other] = written;
  assert.deepEqual(here.links, [{ trace_id: last.trace_id, span_id: last.span_id, attributes: { "gas.link.type": "landed_from" } }]);
  assert.equal(other.links, undefined, "no files of L2 were sent out");
  assert.equal(written[0].links, undefined);
});

test("buildToolCall carries admission.* and D1 lineage; never persists raw argv", () => {
  const identity = id();
  const e = toolCall({ identity });
  assert.equal(e.event, "axis.toolcall");
  assert.equal(e.command.seq, 3);
  assert.equal(e.decision, "allow");
  assert.equal(e.outcome, "ok");
  assert.equal(e.block_reason, null);
  assert.equal(e.schema_version, "1.2");
  assert.equal(e.result.duration_ms, 10);
  assert.equal(e.admission.decision, "admit");
  assert.deepEqual(e.admission.evidence, []);
  assert.equal(e.lease_id, identity.lineage.lease_id);
  assert.equal(e.actor, e.principal);
  assert.ok(!("defenseclaw" in e), "event must not have defenseclaw block");
  assert.deepEqual(e.command.argv_redacted, ["bash", "-c", "echo hello"]);
  assert.ok(!("argv" in e.command), "event must not persist raw argv");
});

test("buildToolCall carries what the harness said about the call, nulls when it said nothing", () => {
  const base = {
    identity: id(),
    seq: 0,
    argvRedacted: ["bash", "-c", "ls"],
    decision: "allow",
    outcome: "ok",
    result: { code: 0, durationMs: 1, timedOut: false },
    admission: ADMIT,
  };
  const none = { client: null, client_version: null, tool_use_id: null, agent_id: null, conversation_id: null };
  assert.deepEqual(buildToolCall(base).harness, none);
  const e = buildToolCall({
    ...base,
    harness: { client: { name: "claude-code", version: "2.1.121" }, toolUseId: "toolu_01ABC" },
  });
  assert.deepEqual(e.harness, { ...none, client: "claude-code", client_version: "2.1.121", tool_use_id: "toolu_01ABC" });
  const named = buildToolCall({
    ...base,
    harness: { toolUseId: "toolu_02", agentId: "agt-0f8fad5b-d9cb-469f-a165-70867728950e", conversationId: "1b4e28ba-2fa1-11d2-883f-0016d3cca427" },
  });
  assert.deepEqual([named.harness.agent_id, named.harness.conversation_id], [
    "agt-0f8fad5b-d9cb-469f-a165-70867728950e", "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
  ]);
});

test("harnessBlock keeps only strings and clips what a client could bloat", () => {
  assert.deepEqual(harnessBlock({ toolUseId: 42, client: { name: {} }, agentId: 7 }), {
    client: null,
    client_version: null,
    tool_use_id: null,
    agent_id: null,
    conversation_id: null,
  });
  assert.equal(harnessBlock({ toolUseId: "t".repeat(10_000) }).tool_use_id.length, 256);
});

test("buildToolCall admission.evidence cites reserved kinds on admit, not only refuse", () => {
  const e = toolCall({
    admission: {
      decision: "admit",
      reason: null,
      policy_digest: null,
      approver: null,
      evidence: [
        { kind: "harness", digest: "sha256:m5" },
        { kind: "retrieve", digest: "sha256:ctx" },
      ],
    },
  });
  assert.equal(e.admission.decision, "admit");
  assert.equal(e.admission.evidence.length, 2);
  assert.equal(e.admission.evidence[0].kind, "harness");
});

test("buildToolCall: contained sandbox is allow + sandbox_error, never deny/error", () => {
  const e = toolCall({
    seq: 0,
    argvRedacted: ["bash", "-c", "cat ~/.ssh/id_rsa"],
    decision: "allow",
    outcome: "sandbox_error",
    sandboxHint: "landlock",
    result: { code: 1, durationMs: 12, timedOut: false },
  });
  assert.equal(e.decision, "allow");
  assert.equal(e.outcome, "sandbox_error");
  assert.equal(e.block_reason, null);
  assert.equal(e.sandbox_hint, "landlock");
  assert.equal(e.result.exit, 1);
  assert.equal(e.admission.decision, "admit");
  assert.notEqual(e.decision, "deny");
  assert.notEqual(e.decision, "error");
});

test("buildToolCall block shape: null result → null exit", () => {
  const e = toolCall({
    seq: 1,
    argvRedacted: ["bash", "-c", "ls"],
    decision: "block",
    outcome: "not_run",
    blockReason: "audit_unavailable",
    result: null,
  });
  assert.equal(e.decision, "block");
  assert.equal(e.outcome, "not_run");
  assert.equal(e.block_reason, "audit_unavailable");
  assert.equal(e.result.exit, null);
});

test("buildToolCall refuse is a named admission field, not decision=deny", () => {
  const e = toolCall({
    seq: 2,
    argvRedacted: ["bash", "-c", "echo x"],
    decision: "block",
    outcome: "not_run",
    blockReason: "policy",
    result: null,
    admission: {
      decision: "refuse",
      reason: "policy",
      policy_digest: "sha256:4b1e",
      approver: null,
    },
  });
  assert.equal(e.admission.decision, "refuse");
  assert.equal(e.decision, "block");
  assert.notEqual(e.decision, "deny");
  assert.notEqual(e.admission.decision, "deny");
});

test("buildToolCall REJECTS hand-built allow + not_run", () => {
  assert.throws(
    () =>
      toolCall({
        seq: 0,
        argvRedacted: ["bash", "-c", "x"],
        decision: "allow",
        outcome: "not_run",
        result: null,
      }),
    /allow ⇒ outcome ≠ not_run/,
  );
});

test("buildToolCall REJECTS I2a {decision:block, outcome:ok}", () => {
  assert.throws(
    () =>
      toolCall({
        seq: 0,
        argvRedacted: ["bash", "-c", "x"],
        decision: "block",
        outcome: "ok",
        blockReason: "audit_unavailable",
        result: { code: 0, durationMs: 1, timedOut: false },
      }),
    /block ⇔ outcome=not_run/,
  );
});

test("buildToolCall REJECTS I2b {decision:block, block_reason:null}", () => {
  assert.throws(
    () =>
      toolCall({
        seq: 0,
        argvRedacted: ["bash", "-c", "x"],
        decision: "block",
        outcome: "not_run",
        blockReason: null,
        result: null,
      }),
    /block ⇔ block_reason ≠ null/,
  );
});

test("buildToolCall REJECTS the old mixed field decision=error", () => {
  assert.throws(
    () =>
      toolCall({
        seq: 0,
        argvRedacted: ["bash", "-c", "cat ~/.ssh/id_rsa"],
        decision: "error",
        outcome: "sandbox_error",
        result: { code: 1, durationMs: 12, timedOut: false },
      }),
    /decision must be allow\|block/,
  );
});

test("buildToolCall REJECTS decision=deny", () => {
  assert.throws(
    () =>
      toolCall({
        decision: "deny",
        outcome: "not_run",
        blockReason: "policy",
        result: null,
      }),
    /decision must be allow\|block/,
  );
});

test("buildToolCall carries OTEL envelope fields", () => {
  const trace = { trace_id: "a".repeat(32), root_span_id: "b".repeat(16), turn: 1 };
  const e = toolCall({
    seq: 1,
    argvRedacted: ["bash", "-c", "echo hi"],
    decision: "allow",
    outcome: "ok",
    result: { code: 0, durationMs: 5, timedOut: false },
    trace,
  });
  assert.match(e.event_id, /^[0-9a-f-]{36}$/);
  assert.equal(e.trace_id, "a".repeat(32));
  assert.match(e.span_id, /^[0-9a-f]{16}$/);
  assert.equal(e.parent_span_id, "b".repeat(16));
  assert.equal(e.attributes["axis.turn"], 1);
  assert.equal(e.attributes["tool.name"], "run");
});

test("SqliteEventSink: ok() is true for a writable DB", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-audit-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    assert.equal(sink.ok(), true);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SqliteEventSink: events are written to the DB", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-audit-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const identity = id();
    sink.emit(buildSessionStart(identity));
    sink.emit(toolCall({ identity, seq: 0, argvRedacted: ["bash", "-c", "echo hi"] }));
    sink.emit(buildSessionEnd(identity));
    sink.close();

    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT * FROM events ORDER BY id").all();
    db.close();

    assert.equal(rows.length, 3);
    assert.equal(JSON.parse(rows[0].data).event, "axis.session_start");
    assert.equal(JSON.parse(rows[1].data).event, "axis.toolcall");
    assert.equal(JSON.parse(rows[2].data).event, "axis.session_end");

    assert.equal(rows[1].event, "axis.toolcall");
    assert.equal(rows[1].session, "sess-sqlite-1");
    assert.equal(typeof rows[1].time, "number");
    const start = JSON.parse(rows[0].data);
    assert.ok(start.platform);
    assert.equal(typeof start.platform.tpm.present, "boolean");
    for (const row of rows) {
      const body = JSON.parse(row.data);
      assert.equal(body.campaign_id, "lease-stamp");
      assert.equal(body.lease_id, "lease-stamp");
      if (Object.prototype.hasOwnProperty.call(row, "campaign_id")) {
        assert.equal(row.campaign_id, "lease-stamp");
        assert.equal(row.lease_id, "lease-stamp");
      }
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SqliteEventSink: migrates campaign_id/lease_id columns from existing event JSON", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-corr-mig-"));
  const dbPath = join(dir, "audit.db");
  try {
    const db = new Database(dbPath);
    db.exec(`
      CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        time REAL, event TEXT, session TEXT, data TEXT
      );
    `);
    const payload = JSON.stringify({ event: "axis.toolcall", campaign_id: "L-ROOT", lease_id: "L-CHILD" });
    db.prepare("INSERT INTO events (time, event, session, data) VALUES (1, 'axis.toolcall', 's', ?)").run(payload);
    db.close();
    const sink = new SqliteEventSink({ dbPath });
    sink.close();
    const ro = new Database(dbPath, { readonly: true });
    const cols = ro.prepare("PRAGMA table_info(events)").all().map((r) => r.name);
    if (!cols.includes("campaign_id")) {
      ro.close();
      return;
    }
    const row = ro.prepare("SELECT campaign_id, lease_id, data FROM events").get();
    const idx = ro.prepare("PRAGMA index_list(events)").all().map((i) => i.name);
    ro.close();
    assert.equal(row.campaign_id, "L-ROOT");
    assert.equal(row.lease_id, "L-CHILD");
    assert.equal(row.data, payload, "backfill must not rewrite data (prev_hash)");
    assert.ok(idx.includes("events_by_campaign"));
    assert.ok(idx.includes("events_by_lease"));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SqliteEventSink: emit degrades to a no-op (ok()=false) on an invalid path", () => {
  const sink = new SqliteEventSink({ dbPath: "/nonexistent/path/audit.db" });
  assert.equal(sink.ok(), false);
  assert.doesNotThrow(() => {
    sink.emit({ event: "axis.session_start", time: Date.now() / 1000 });
  });
  sink.close();
});

test("SqliteEventSink: event table schema has expected columns", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-audit-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    sink.close();

    const db = new Database(dbPath, { readonly: true });
    const cols = db
      .prepare("PRAGMA table_info(events)")
      .all()
      .map((r) => r.name);
    const leaseCols = db
      .prepare("PRAGMA table_info(leases)")
      .all()
      .map((r) => r.name);
    const cmdCols = db
      .prepare("PRAGMA table_info(lease_commands)")
      .all()
      .map((r) => r.name);
    const envCols = db
      .prepare("PRAGMA table_info(envelopes)")
      .all()
      .map((r) => r.name);
    const authCols = db
      .prepare("PRAGMA table_info(authority_history)")
      .all()
      .map((r) => r.name);
    const handleCols = db
      .prepare("PRAGMA table_info(handles)")
      .all()
      .map((r) => r.name);
    const deviceCols = db
      .prepare("PRAGMA table_info(device_samples)")
      .all()
      .map((r) => r.name);
    db.close();

    for (const col of ["id", "time", "event", "session", "data"]) {
      assert.ok(cols.includes(col), `column ${col} should exist`);
    }
    const joinSchema = leaseCols.includes("campaign_id");
    if (joinSchema) {
      for (const col of ["campaign_id", "lease_id"]) {
        assert.ok(cols.includes(col), `column ${col} should exist`);
      }
      for (const col of ["lease_id", "parent_lease_id", "campaign_id", "lease_epoch", "created_at", "state"]) {
        assert.ok(leaseCols.includes(col), `leases.${col} should exist`);
      }
      for (const col of ["command_id", "op", "lease_id", "campaign_id", "payload", "ok", "code"]) {
        assert.ok(cmdCols.includes(col), `lease_commands.${col} should exist`);
      }
      for (const col of ["writer_lease_id", "name", "audience", "campaign_id", "created_at"]) {
        assert.ok(envCols.includes(col), `envelopes.${col} should exist`);
      }
      for (const col of ["id", "time", "op", "lease_id", "campaign_id", "command_id", "data"]) {
        assert.ok(authCols.includes(col), `authority_history.${col} should exist`);
      }
      for (const col of ["handle_id", "lease_id", "campaign_id"]) {
        assert.ok(handleCols.includes(col), `handles.${col} should exist`);
      }
    } else {
      for (const col of ["lease_id", "parent_lease_id", "lease_epoch", "created_at", "state"]) {
        assert.ok(leaseCols.includes(col), `leases.${col} should exist`);
      }
    }
    if (joinSchema) {
      for (const col of ["gpu_busy_percent", "npu_power_w", "cpu_busy_percent", "mem_used_bytes", "lease_id", "campaign_id", "user", "data"]) {
        assert.ok(deviceCols.includes(col), `device_samples.${col} should exist`);
      }
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("buildToolCall carries D1 lineage and D2 admission (schema 1.2)", () => {
  const identity = id();
  const e = toolCall({
    identity,
    seq: 0,
    argvRedacted: ["bash", "-c", "echo hi"],
  });
  assert.equal(e.schema_version, "1.2");
  assert.equal(e.lease_id, identity.lineage.lease_id);
  assert.equal(e.campaign_id, identity.lineage.campaign_id);
  assert.equal(e.node_id, identity.lineage.node_id);
  assert.equal(e.lease_epoch, 1);
  assert.equal(e.actor, e.principal);
  assert.equal(e.admission.decision, "admit");
  assert.deepEqual(e.admission.evidence, []);
  assert.ok(!("prev_hash" in e), "prev_hash is stamped by the sink on emit");
});

test("SqliteEventSink: prev_hash chains events; leases table walks two trees", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-lineage-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });

    sink.applyLeaseCommand({
      command_id: "mint:L-A",
      op: LEASE_OP.mint,
      lease_id: "L-A",
    });
    sink.applyLeaseCommand({
      command_id: "mint:L-A-child",
      op: LEASE_OP.mint,
      lease_id: "L-A-child",
      parent_lease_id: "L-A",
    });
    sink.applyLeaseCommand({
      command_id: "mint:L-B",
      op: LEASE_OP.mint,
      lease_id: "L-B",
    });

    const a = new SessionIdentity({
      AXIS_SESSION: "sess-a",
      AXIS_USER: "alice",
      AXIS_LEASE_ID: "L-A",
      AXIS_NODE_ID: "N-A",
    });
    const b = new SessionIdentity({
      AXIS_SESSION: "sess-b",
      AXIS_USER: "bob",
      AXIS_LEASE_ID: "L-B",
      AXIS_NODE_ID: "N-B",
    });

    const first = sink.emit(buildSessionStart(a));
    const second = sink.emit(
      toolCall({
        identity: a,
        seq: 0,
        argvRedacted: ["bash", "-c", "echo a"],
      }),
    );
    sink.emit(
      toolCall({
        identity: b,
        seq: 0,
        argvRedacted: ["bash", "-c", "echo b"],
      }),
    );
    sink.close();

    assert.equal(first.prev_hash, null);
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT id, data FROM events ORDER BY id").all();
    const e0 = JSON.parse(rows[0].data);
    const e1 = JSON.parse(rows[1].data);
    assert.equal(e0.prev_hash, null);
    assert.equal(e1.prev_hash, hashEventData(rows[0].data));
    assert.equal(e1.lease_id, "L-A");
    assert.equal(JSON.parse(rows[2].data).lease_id, "L-B");

    const walk = db.prepare(`
      WITH RECURSIVE tree(lease_id) AS (
        SELECT lease_id FROM leases WHERE lease_id = ?
        UNION ALL
        SELECT l.lease_id FROM leases l JOIN tree t ON l.parent_lease_id = t.lease_id
      )
      SELECT lease_id FROM tree ORDER BY lease_id
    `);
    const treeA = walk.all("L-A").map((r) => r.lease_id);
    const treeB = walk.all("L-B").map((r) => r.lease_id);
    db.close();

    assert.deepEqual(treeA, ["L-A", "L-A-child"]);
    assert.deepEqual(treeB, ["L-B"]);
    assert.ok(!treeA.includes("L-B"));
    assert.equal(second.lease_id, "L-A");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("operator filter: refuse vs command_error are distinct SQL predicates", async () => {
  const dir = await mkdtemp(join(tmpdir(), "sqlite-filter-"));
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    const identity = id();
    sink.emit(
      toolCall({
        identity,
        seq: 0,
        argvRedacted: ["bash", "-c", "pytest"],
        decision: "allow",
        outcome: "command_error",
        result: { code: 1, durationMs: 8, timedOut: false },
      }),
    );
    sink.emit(
      toolCall({
        identity,
        seq: 1,
        argvRedacted: ["bash", "-c", "echo drained"],
        decision: "block",
        outcome: "not_run",
        blockReason: "policy",
        result: null,
        admission: {
          decision: "refuse",
          reason: "policy",
          policy_digest: null,
          approver: null,
        },
      }),
    );
    sink.close();

    const db = new Database(dbPath, { readonly: true });
    const refuses = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.admission.decision')='refuse'`,
      )
      .get();
    const errors = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.outcome')='command_error'`,
      )
      .get();
    db.close();

    assert.equal(refuses.n, 1);
    assert.equal(errors.n, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
