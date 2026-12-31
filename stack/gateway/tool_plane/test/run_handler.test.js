// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Prove stdoutRaw survives the run_handler → classifyToolCall hop, that a
// synthetic D2 refuse never reaches exec, and that D3 drain refuses L3 while
// sibling L4 still runs. memSink has no applyLeaseCommand (D2 tests skip the fence).

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { describeClassification, handleRun, outsidePaths, shortOfEnvelope } from "../run_handler.js";
import { BLOCK_REASON, digestOf } from "../disposition.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { ENVELOPE } from "../../../shared/envelope_policy.js";
import { ZERO_OID } from "../../../shared/publish.js";
import { listSessions, sessionStory } from "../../../shared/session_story.js";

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
    assert.deepEqual(out.event.admission.evidence, [{ kind: "memory", digest: null, reason: "no_launch_record" }]);
    assert.equal(out.event.schema_version, "1.2");
    assert.ok(out.event.lease_id);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: admission.evidence cites envelope/harness/chokepoint/policy when present", async () => {
  const dir = await mkdtemp(join(tmpdir(), "axis-run-handler-evidence-"));
  try {
    const sink = memSink();
    const idn = identity("sess-evidence");
    idn.lineage.envelope = "ReadOnly";
    idn.lineage.policy_digest = "sha256:policy-pin";
    const out = await handleRun({
      command: "echo hi",
      identity: idn,
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { ATTESTATION_CHOKEPOINT: "verified" },
      harness: { client: { name: "claude-code", version: "2.1.121" } },
      exec: async () => ({
        code: 0,
        stdout: "hi",
        stderr: "",
        stderrRaw: "",
        timedOut: false,
        durationMs: 1,
      }),
    });
    const kinds = out.event.admission.evidence.map((e) => e.kind);
    assert.deepEqual(kinds, ["policy", "envelope", "chokepoint", "harness", "memory"]);
    assert.equal(out.event.admission.evidence[0].digest, "sha256:policy-pin");
    assert.equal(out.event.admission.evidence[1].digest, digestOf("ReadOnly"));
    assert.ok(!kinds.includes("skill"));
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
    assert.ok(Number.isFinite(out.event.wall_ms) && out.event.wall_ms >= 0);
    assert.equal(out.event.result.duration_ms, null);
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
    assert.equal(drained.mcpText, "[blocked] admission refused (the lease was revoked) under ReadOnly; command was not run");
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
    assert.match(share.mcpText, /^\[blocked\] admission refused \(another lease's state is not shared with this one\)/);
    assert.equal(share.event.decision, "block");
    assert.equal(share.event.outcome, "not_run");
    assert.deepEqual(share.event.admission.evidence, [{ kind: "memory", digest: null, reason: "no_launch_record" }]);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

const githubEgress = [{ audience: "github", scopes: ["repo.push"] }];
const githubDest = [
  {
    audience: "github",
    scopes: ["repo.push"],
    repo: "git://example/dest.git",
    remote: "origin",
    ref: "main",
  },
];

function publishEnv(dir, extra = {}) {
  return {
    GITHUB_PAT: "super-secret-pat",
    GATEWAY_PUBLISH_REPO: "git://example/dest.git",
    GATEWAY_PUBLISH_REMOTE: "origin",
    GATEWAY_PUBLISH_REF: "main",
    GATEWAY_PUBLISH_WORKDIR: join(dir, "publish-repo"),
    ...extra,
  };
}

function childIdentity(session, lease_id, campaign, extra = {}) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: lease_id,
    AXIS_CAMPAIGN_ID: campaign,
    AXIS_PARENT_LEASE_ID: campaign,
    AXIS_NODE_ID: `n-${lease_id}`,
    ...extra,
  });
}

function mintCampaign(sink, { publishEgress = githubDest } = {}) {
  sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
  sink.applyLeaseCommand({
    command_id: "mint:L-TEST",
    op: LEASE_OP.mint,
    lease_id: "L-TEST",
    parent_lease_id: "L-ROOT",
    envelope: ENVELOPE.ExecuteLocal,
    egress: [],
  });
  sink.applyLeaseCommand({
    command_id: "mint:L-PUB",
    op: LEASE_OP.mint,
    lease_id: "L-PUB",
    parent_lease_id: "L-ROOT",
    envelope: ENVELOPE.WriteCapable,
    egress: publishEgress,
  });
}

const okSync = async () => ({ ok: true });
const noExec = async () => {
  throw new Error("AXIS must not run");
};

function destFetchMissing() {
  return async () => ({
    code: 1,
    stdout: "",
    stderr: "fatal: couldn't find remote ref refs/heads/main",
    stdoutRaw: "",
    stderrRaw: "fatal: couldn't find remote ref refs/heads/main",
  });
}

function destFetchAuthFail() {
  return async () => ({
    code: 128,
    stdout: "",
    stderr: "fatal: Authentication failed for 'https://example.test/dest.git/'",
    stdoutRaw: "",
    stderrRaw: "fatal: Authentication failed for 'https://example.test/dest.git/'",
  });
}

/** Same as a successful fetch: write dest tip into the grant's unique ref. */
function destFetchPlanted(repo, sha) {
  return async (_ticket, ctx) => {
    const tip = ctx?.tipRef || "refs/gas-dest/tip";
    execFileSync("git", ["-C", repo, "update-ref", tip, sha]);
    return {
      code: 0,
      stdout: "",
      stderr: "",
      stdoutRaw: "",
      stderrRaw: "",
    };
  };
}

function plantDestTip(repo, { name = "old.txt", body = "remote\n" } = {}) {
  const blob = execFileSync("git", ["-C", repo, "hash-object", "-w", "--stdin"], {
    encoding: "utf8",
    input: body,
  }).trim();
  const tree = execFileSync("git", ["-C", repo, "mktree"], {
    encoding: "utf8",
    input: `100644 blob ${blob}\t${name}\n`,
  }).trim();
  const sha = execFileSync("git", ["-C", repo, "commit-tree", tree, "-m", "dest tip"], {
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "dest",
      GIT_AUTHOR_EMAIL: "dest@local",
      GIT_COMMITTER_NAME: "dest",
      GIT_COMMITTER_EMAIL: "dest@local",
    },
  }).trim();
  execFileSync("git", ["-C", repo, "update-ref", "refs/gas-dest/tip", sha]);
  return sha;
}

async function exportMarker(dir, sink, stateRoot) {
  await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
  await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
  return handleRun({
    command: "export ./MARKER",
    identity: childIdentity("sess-exp", "L-TEST", "L-ROOT"),
    seq: 0,
    sink,
    fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-exp.jsonl") }),
    env: publishEnv(dir),
    stateRoot,
    syncLease: okSync,
    exec: noExec,
  });
}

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

test("handleRun: Publish git push without export/grant refuses; AXIS_APPROVER is not enough", async () => {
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
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(execs, 0);
    assert.equal(forwarded, 0);
    assert.equal(out.mcpText.includes("super-secret-pat"), false);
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

test("handleRun: Testing export then Publish grant injects from gateway repo; AXIS never runs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-grant-"));
  const stateRoot = join(dir, "state");
  const dbPath = join(dir, "audit.db");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    assert.match(exported.mcpText, /exported MARKER/);
    assert.equal(sink.hasPublishExport("L-ROOT"), true);

    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-pub.jsonl") }),
      env: publishEnv(dir, { AXIS_APPROVER: "env-must-not-count" }),
      stateRoot,
      approver: "ops",
      exec: noExec,
      destFetch: destFetchMissing(),
      egressForward: async (ticket, ctx) => {
        forwarded += 1;
        assert.equal(ticket, "tkt_test");
        assert.equal(ticket.includes("super-secret-pat"), false);
        assert.equal(ctx.cwd, join(dir, "publish-repo"));
        assert.equal(ctx.remote, "git://example/dest.git");
        assert.equal(ctx.ref, "main");
        assert.match(ctx.sha, /^[0-9a-f]{40,64}$/);
        assert.equal(ctx.expected_old, ZERO_OID);
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    assert.equal(out.ran, true);
    assert.equal(forwarded, 1);
    assert.match(out.mcpText, /pushed/);
    assert.equal(out.mcpText.includes("super-secret-pat"), false);
    assert.equal(JSON.stringify(out.event).includes("super-secret-pat"), false);
    const grant = sink.publishGrant(out.receipt.command_id);
    assert.equal(grant.lease_id, "L-PUB");
    assert.equal(grant.publish_lease_id, "L-PUB");
    assert.equal(grant.writer_lease_id, "L-TEST");
    assert.equal(grant.remote, "origin");
    assert.equal(grant.ref, "main");
    assert.equal(grant.approval, "approved");
    assert.match(grant.commit_sha, /^[0-9a-f]{40,64}$/);
    assert.equal(grant.precondition, ZERO_OID);
    assert.equal(grant.effect_type, "git.push");
    assert.equal(grant.verifiability, "verification");
    assert.equal(grant.reversibility, "recoverable_idempotent");
    assert.ok(grant.consumed_at);
    assert.equal(grant.apply_receipt.status, "applied");
    assert.match(grant.grant_id, /^[0-9a-f]{64}$/);
    assert.ok(grant.valid_until > Date.now() / 1000);
    assert.equal(grant.credential_handle, "cred://github");
    assert.equal(typeof grant.approval_latency_ms, "number");
    assert.ok(grant.approval_latency_ms >= 0);
    assert.equal(grant.manifest.length, 1);
    assert.equal(grant.manifest[0].path, "MARKER");
    assert.match(grant.manifest[0].hash, /^sha256:[0-9a-f]{64}$/);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: dest fetch auth failure does not mint a grant or push", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-fetch-fail-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  let fetched = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      destFetch: async (...args) => {
        fetched += 1;
        return destFetchAuthFail()(...args);
      },
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(fetched, 1);
    assert.equal(forwarded, 0);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    // Refuse after admit still returns receipt: null (emitBlocked). Count the
    // ledger: dest fetch fail must not mint a grant.
    sink.close();
    const db = new Database(join(dir, "audit.db"));
    const n = db.prepare("SELECT COUNT(*) AS n FROM publish_grants").get().n;
    db.close();
    assert.equal(n, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: existing dest tip is parent; the push keeps the paths it did not export", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-ff-"));
  const stateRoot = join(dir, "state");
  const repo = join(dir, "publish-repo");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const destTip = plantDestTip(repo);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      destFetch: destFetchPlanted(repo, destTip),
      egressForward: async (token, ctx) => {
        forwarded += 1;
        assert.match(ctx.sha, /^[0-9a-f]{40,64}$/);
        assert.equal(ctx.expected_old, destTip);
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    assert.equal(out.ran, true);
    assert.equal(forwarded, 1);
    const grant = sink.publishGrant(out.receipt.command_id);
    assert.match(grant.commit_sha, /^[0-9a-f]{40,64}$/);
    assert.equal(grant.precondition, destTip);
    assert.equal(grant.effect_type, "git.push");
    assert.ok(grant.consumed_at);
    assert.equal(grant.apply_receipt.status, "applied");
    const parent = execFileSync("git", ["-C", repo, "rev-parse", `${grant.commit_sha}^`], {
      encoding: "utf8",
    }).trim();
    assert.equal(parent, destTip);
    const tree = execFileSync("git", ["-C", repo, "ls-tree", "--name-only", grant.commit_sha], {
      encoding: "utf8",
    });
    assert.match(tree, /MARKER/);
    assert.match(tree, /old\.txt/);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: a push to a branch the row's refs allow lands there, new from the catalog ref's tip, with a fresh fetch ticket", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-branch-"));
  const stateRoot = join(dir, "state");
  const repo = join(dir, "publish-repo");
  const fetched = [];
  let tickets = 0;
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink, { publishEgress: [{ ...githubDest[0], refs: "agent/*" }] });
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const baseTip = plantDestTip(repo);
    const out = await handleRun({
      command: "git push origin agent/fix-1",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir, { GATEWAY_PUBLISH_REF: "" }),
      stateRoot,
      approver: "ops",
      exec: noExec,
      issueTicket: async (_handle, scope) => {
        tickets += 1;
        assert.equal(scope.purpose === "fetch" || scope.purpose === "push", true);
        return { ok: true, ticket: `tkt_${tickets}` };
      },
      destFetch: async (ticket, ctx) => {
        fetched.push([ticket, ctx.ref]);
        if (ctx.ref === "main") return destFetchPlanted(repo, baseTip)(ticket, ctx);
        return destFetchMissing()(ticket, ctx);
      },
      egressForward: async (_ticket, ctx) => {
        forwarded += 1;
        assert.equal(ctx.ref, "agent/fix-1");
        assert.equal(ctx.expected_old, ZERO_OID);
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    assert.equal(out.ran, true, out.mcpText);
    assert.equal(forwarded, 1);
    assert.deepEqual(
      fetched.map(([, ref]) => ref),
      ["agent/fix-1", "main"],
    );
    assert.notEqual(fetched[0][0], fetched[1][0], "the base fetch has its own ticket");
    const grant = sink.publishGrant(out.receipt.command_id);
    assert.equal(grant.ref, "agent/fix-1");
    assert.equal(grant.precondition, ZERO_OID);
    assert.equal(execFileSync("git", ["-C", repo, "rev-parse", `${grant.commit_sha}^`], { encoding: "utf8" }).trim(), baseTip);
    assert.match(execFileSync("git", ["-C", repo, "ls-tree", "--name-only", grant.commit_sha], { encoding: "utf8" }), /old\.txt/);
    // GAS pushes a commit of its own: open_pull_request needs this one, not the workspace's HEAD.
    assert.notEqual(grant.commit_sha, baseTip);
    assert.ok(out.mcpText.endsWith(`\n[GAS pushed commit ${grant.commit_sha} to agent/fix-1 on ${grant.repo}.]`), out.mcpText);
    assert.equal(sink.lastAppliedPush({ campaign_id: "L-ROOT", repo: grant.repo, ref: "agent/fix-1" }), grant.commit_sha);
    assert.equal(sink.lastAppliedPush({ campaign_id: "L-ROOT", repo: grant.repo, ref: "agent/other" }), null);
    assert.equal(sink.lastAppliedPush({ campaign_id: "L-OTHER", repo: grant.repo, ref: "agent/fix-1" }), null, "another session's push is not this one's");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: a push the remote rejects names no commit, and is no session's last push", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-branch-rejected-"));
  const stateRoot = join(dir, "state");
  const repo = join(dir, "publish-repo");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink, { publishEgress: [{ ...githubDest[0], refs: "agent/*" }] });
    assert.equal((await exportMarker(dir, sink, stateRoot)).ran, true);
    const baseTip = plantDestTip(repo);
    const out = await handleRun({
      command: "git push origin agent/fix-1",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir, { GATEWAY_PUBLISH_REF: "" }),
      stateRoot,
      approver: "ops",
      exec: noExec,
      issueTicket: async () => ({ ok: true, ticket: "tkt_1" }),
      destFetch: async (ticket, ctx) => (ctx.ref === "main" ? destFetchPlanted(repo, baseTip)(ticket, ctx) : destFetchMissing()(ticket, ctx)),
      egressForward: async () => ({ code: 1, stdout: "", stderr: "! [rejected] (fetch first)", stdoutRaw: "", stderrRaw: "! [rejected] (fetch first)" }),
    });
    assert.doesNotMatch(out.mcpText ?? "", /GAS pushed commit/);
    const grant = out.receipt ? sink.publishGrant(out.receipt.command_id) : null;
    assert.equal(sink.lastAppliedPush({ campaign_id: "L-ROOT", repo: grant?.repo ?? githubDest[0].repo, ref: "agent/fix-1" }), null);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: with refs, a branch outside the pattern, or a refs row under GATEWAY_PUBLISH_REF, is argv_dest and mints nothing", async () => {
  for (const [command, extra] of [
    ["git push origin feature/x", { GATEWAY_PUBLISH_REF: "" }],
    ["git push origin agent", { GATEWAY_PUBLISH_REF: "" }],
    ["git push origin agent/fix-1", {}],
  ]) {
    const dir = await mkdtemp(join(tmpdir(), "egress-branch-no-"));
    const stateRoot = join(dir, "state");
    let forwarded = 0;
    try {
      const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
      mintCampaign(sink, { publishEgress: [{ ...githubDest[0], refs: "agent/*" }] });
      assert.equal((await exportMarker(dir, sink, stateRoot)).ran, true);
      const out = await handleRun({
        command,
        identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
        seq: 0,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: publishEnv(dir, extra),
        stateRoot,
        approver: "ops",
        exec: noExec,
        egressForward: async () => {
          forwarded += 1;
          return { code: 0, stdout: "pushed", stderr: "" };
        },
      });
      assert.equal(out.ran, false, command);
      assert.equal(forwarded, 0, command);
      assert.equal(out.event.publish_mismatch, "argv_dest", command);
      sink.close();
      const db = new Database(join(dir, "audit.db"));
      assert.equal(db.prepare("SELECT COUNT(*) AS n FROM publish_grants").get().n, 0, command);
      db.close();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }
});

function mintWriter(sink, lease_id) {
  sink.applyLeaseCommand({
    command_id: `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id: "L-ROOT",
    envelope: ENVELOPE.ExecuteLocal,
    egress: [],
  });
}

async function exportFrom(dir, sink, stateRoot, lease_id, name, seq = 0) {
  await mkdir(join(stateRoot, lease_id), { recursive: true });
  await writeFile(join(stateRoot, lease_id, name), `${name} from ${lease_id}\n`);
  return handleRun({
    command: `export ./${name}`,
    identity: childIdentity(`sess-${lease_id}`, lease_id, "L-ROOT"),
    seq,
    sink,
    fallback: new JsonlFallbackSink({ filePath: join(dir, `fb-${lease_id}.jsonl`) }),
    env: publishEnv(dir),
    stateRoot,
    syncLease: okSync,
    exec: noExec,
  });
}

function pushFromPub(dir, sink, stateRoot, seq, destFetch) {
  return handleRun({
    command: "git push origin main",
    identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
    seq,
    sink,
    fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-pub.jsonl") }),
    env: publishEnv(dir),
    stateRoot,
    approver: "alice@example.com",
    exec: noExec,
    destFetch,
    egressForward: async () => ({ code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" }),
  });
}

test("handleRun: a second turn's export pushes in the same session, on top of the first push", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-second-"));
  const stateRoot = join(dir, "state");
  const repo = join(dir, "publish-repo");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    mintWriter(sink, "L-TEST2");
    assert.equal((await exportFrom(dir, sink, stateRoot, "L-TEST", "first.txt")).ran, true);
    const destTip = plantDestTip(repo);
    const first = await pushFromPub(dir, sink, stateRoot, 0, destFetchPlanted(repo, destTip));
    assert.equal(first.ran, true, first.mcpText);
    const firstGrant = sink.publishGrant(first.receipt.command_id);
    assert.equal(firstGrant.named_approver, "alice@example.com");

    assert.equal((await exportFrom(dir, sink, stateRoot, "L-TEST2", "second.txt")).ran, true);
    const second = await pushFromPub(dir, sink, stateRoot, 1, destFetchPlanted(repo, firstGrant.commit_sha));
    assert.equal(second.ran, true, second.mcpText);
    const grant = sink.publishGrant(second.receipt.command_id);
    assert.equal(grant.writer_lease_id, "L-TEST2");
    assert.deepEqual(grant.manifest.map((m) => m.path), ["second.txt"]);
    assert.equal(grant.precondition, firstGrant.commit_sha);
    assert.equal(grant.named_approver, "alice@example.com");
    const tree = execFileSync("git", ["-C", repo, "ls-tree", "--name-only", grant.commit_sha], { encoding: "utf8" });
    assert.deepEqual(tree.trim().split("\n").sort(), ["first.txt", "old.txt", "second.txt"]);

    const again = await pushFromPub(dir, sink, stateRoot, 2, destFetchPlanted(repo, grant.commit_sha));
    assert.equal(again.ran, false);
    assert.match(again.mcpText, /nothing was exported since the last push/);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: exports from two leases before a push refuse and say so", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-two-writers-"));
  const stateRoot = join(dir, "state");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    mintWriter(sink, "L-TEST2");
    assert.equal((await exportFrom(dir, sink, stateRoot, "L-TEST", "first.txt")).ran, true);
    assert.equal((await exportFrom(dir, sink, stateRoot, "L-TEST2", "second.txt")).ran, true);
    const out = await pushFromPub(dir, sink, stateRoot, 0, destFetchMissing());
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.publish_mismatch);
    assert.equal(out.event.publish_mismatch, "multi_writer");
    assert.match(out.mcpText, /^\[blocked\] publish mismatch under WriteCapable: files were exported from more than one lease/);
    assert.match(out.mcpText, /start a new session to push/);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: stale dest spends the grant and does not land", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-stale-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      destFetch: destFetchMissing(),
      egressForward: async () => {
        forwarded += 1;
        return {
          code: 1,
          stdout: `!\t${"a".repeat(40)}:refs/heads/main\t[rejected] (stale info)\n`,
          stderr: "",
          stdoutRaw: `!\t${"a".repeat(40)}:refs/heads/main\t[rejected] (stale info)\n`,
          stderrRaw: "",
        };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(forwarded, 1);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    sink.close();
    const db = new Database(join(dir, "audit.db"));
    const row = db.prepare("SELECT precondition, consumed_at, effect_type, apply_receipt FROM publish_grants").get();
    db.close();
    assert.equal(row.precondition, ZERO_OID);
    assert.equal(row.effect_type, "git.push");
    assert.ok(row.consumed_at);
    assert.equal(JSON.parse(row.apply_receipt).status, "stale");
    assert.equal(JSON.parse(row.apply_receipt).summary, "[rejected] (stale info)");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: remote reject spends the grant as rejected, not stale", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-reject-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      destFetch: destFetchMissing(),
      egressForward: async () => {
        forwarded += 1;
        return {
          code: 1,
          stdout: `!\t${"a".repeat(40)}:refs/heads/main\t[remote rejected] (pre-receive hook declined)\n`,
          stderr: "",
          stdoutRaw: `!\t${"a".repeat(40)}:refs/heads/main\t[remote rejected] (pre-receive hook declined)\n`,
          stderrRaw: "",
        };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(forwarded, 1);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    sink.close();
    const db = new Database(join(dir, "audit.db"));
    const row = db.prepare("SELECT consumed_at, apply_receipt FROM publish_grants").get();
    db.close();
    assert.ok(row.consumed_at);
    const receipt = JSON.parse(row.apply_receipt);
    assert.equal(receipt.status, "rejected");
    assert.equal(receipt.summary, "[remote rejected] (pre-receive hook declined)");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: AXIS_APPROVER without approver arg does not mint a grant", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-axis-appr-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir, { AXIS_APPROVER: "ops" }),
      stateRoot,
      exec: noExec,
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.match(out.mcpText, /a push needs an approver/);
    assert.equal(forwarded, 0);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: argv dest mismatch refuses and does not mint a grant", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-argv-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin other",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(forwarded, 0);
    assert.equal(out.event.block_reason, BLOCK_REASON.publish_mismatch);
    assert.equal(out.event.publish_mismatch, "argv_dest");
    assert.match(out.mcpText, /publish mismatch under WriteCapable: the push names another remote or ref/);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: dest+approver without a named export is egress_refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-noexp-grant-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(forwarded, 0);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: tampered frozen copy is publish_mismatch", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-hash-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    await writeFile(join(dir, "publish-repo", "MARKER"), "tampered\n");
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "" };
      },
    });
    assert.equal(out.ran, false);
    assert.equal(forwarded, 0);
    assert.equal(out.event.block_reason, BLOCK_REASON.publish_mismatch);
    assert.equal(out.event.publish_mismatch, "frozen_changed");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: Publish lease cannot export; sibling path is not nameable", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-noexp-"));
  const stateRoot = join(dir, "state");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    await mkdir(join(stateRoot, "L-PUB"), { recursive: true });
    await writeFile(join(stateRoot, "L-PUB", "MARKER"), "nope\n");
    const fromPub = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-pub-exp", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: okSync,
      exec: noExec,
    });
    assert.equal(fromPub.ran, false);
    assert.equal(fromPub.event.block_reason, BLOCK_REASON.export_needs_development);

    await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
    const sibling = await handleRun({
      command: "export ../L-PUB/MARKER",
      identity: childIdentity("sess-sib", "L-TEST", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb2.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: okSync,
      exec: noExec,
    });
    assert.equal(sibling.ran, false);
    assert.equal(sibling.event.block_reason, BLOCK_REASON.egress_refused);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: pack-walk sibling read is export_escape, not egress_refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-pack-"));
  const stateRoot = join(dir, "state");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
    const out = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-pack", "L-TEST", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: false, reason: BLOCK_REASON.export_escape }),
      exec: noExec,
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.export_escape);
    assert.match(out.mcpText, /^\[blocked\] export escape under \w+: packing the workspace would leave it .*; command was not run$/);
    assert.equal(sink.hasPublishExport("L-ROOT"), false);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: freeze of a named skip is export_symlink; unrelated skip is not", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-sym-"));
  const stateRoot = join(dir, "state");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
    const blocked = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-sym", "L-TEST", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-sym.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: true, skipped: ["MARKER (symlink)"] }),
      exec: noExec,
    });
    assert.equal(blocked.ran, false);
    assert.equal(blocked.event.block_reason, BLOCK_REASON.export_symlink);
    assert.match(blocked.mcpText, /^\[blocked\] export symlink under \w+: "MARKER" is a symbolic link, lies under one or holds one/);
    await mkdir(join(stateRoot, "L-TEST", "src"), { recursive: true });
    const holds = await handleRun({
      command: "export ./src",
      identity: childIdentity("sess-sym-dir", "L-TEST", "L-ROOT"),
      seq: 2,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-sym-dir.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: true, skipped: ["src/link (symlink)"] }),
      exec: noExec,
    });
    assert.equal(holds.ran, false);
    assert.equal(holds.event.block_reason, BLOCK_REASON.export_symlink);
    assert.match(holds.mcpText, /: "src" is a symbolic link, lies under one or holds one/);
    const ok = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-sym2", "L-TEST", "L-ROOT"),
      seq: 1,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-sym2.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: true, skipped: ["venv (symlink)"] }),
      exec: noExec,
    });
    assert.equal(ok.ran, true);
    assert.equal(ok.event.block_reason, null);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: a refused export names the check and the path it refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-why-"));
  const stateRoot = join(dir, "state");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    await mkdir(join(stateRoot, "L-TEST", "src"), { recursive: true });
    await mkdir(join(stateRoot, "L-TEST", ".git"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", ".git", "config"), "[core]\n");
    let seq = 0;
    const exportOf = (command, syncLease = async () => ({ ok: true, skipped: [] })) =>
      handleRun({
        command,
        identity: childIdentity(`sess-why-${seq}`, "L-TEST", "L-ROOT"),
        seq: seq++,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, `fb-why-${seq}.jsonl`) }),
        env: publishEnv(dir),
        stateRoot,
        syncLease,
        exec: noExec,
      });

    const many = await exportOf("export ./src", async () => ({ ok: false, reason: BLOCK_REASON.export_too_many }));
    assert.equal(many.event.block_reason, BLOCK_REASON.export_too_many);
    assert.match(many.mcpText, /^\[blocked\] export too many under \w+: the workspace has more files and directories than an export packs/);

    for (const [command, why] of [
      ["export ./nope.txt", /: "nope\.txt" does not exist in the workspace; command was not run$/],
      ["export ./src", /: "src" is not a regular file; export the files themselves, not a directory;/],
      ["export ./.git/config", /: "\.\/\.git\/config" is the workspace itself, outside it or under \.git;/],
      ["export ../outside.txt", /: "\.\.\/outside\.txt" is the workspace itself, outside it or under \.git;/],
      ["export .", /: "\." is the workspace itself, outside it or under \.git; export the files inside the workspace by name;/],
      ["export ./", /: "\.\/" is the workspace itself, outside it or under \.git; export the files inside the workspace by name;/],
    ]) {
      const out = await exportOf(command);
      assert.equal(out.ran, false, command);
      assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused, command);
      assert.match(out.mcpText, /^\[blocked\] egress refused under \w+/, command);
      assert.match(out.mcpText, why, command);
    }
    assert.equal(sink.hasPublishExport("L-ROOT"), false);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: GITHUB_PAT in gateway env does not apply without a credential proxy", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-no-proxy-"));
  const stateRoot = join(dir, "state");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const exported = await exportMarker(dir, sink, stateRoot);
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: noExec,
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(forwarded, 0);
    assert.equal(out.mcpText.includes("super-secret-pat"), false);
    sink.close();
    const db = new Database(join(dir, "audit.db"));
    const n = db.prepare("SELECT COUNT(*) AS n FROM publish_grants").get().n;
    db.close();
    assert.equal(n, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: export without syncLease refuses (no host-dir fallback)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "egress-nosync-"));
  const stateRoot = join(dir, "state");
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
    const out = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-nosync", "L-TEST", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      exec: noExec,
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(sink.hasPublishExport("L-ROOT"), false);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: a lineage start whose write transaction fails is refused, not run", async () => {
  const dir = await mkdtemp(join(tmpdir(), "start-tx-fail-"));
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    // What runInWriteTx returns when its transaction throws (SQLITE_BUSY): no ok, no code.
    sink.runInWriteTx = () => ({
      authorityStoreOk: false,
      leaseRevoked: false,
      crossLeaseState: false,
      receipt: null,
      admission: null,
    });
    let execs = 0;
    const out = await handleRun({
      command: "true",
      identity: new SessionIdentity({ AXIS_SESSION: "start-tx-fail", AXIS_USER: "alice" }),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: {},
      exec: async () => {
        execs += 1;
        return { code: 0, stdout: "", stderr: "", stdoutRaw: "", stderrRaw: "", timedOut: false, durationMs: 1 };
      },
    });
    assert.equal(execs, 0);
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.unknown_lease);
    assert.match(out.mcpText, /^\[blocked\] admission refused \(unknown lease\)/);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// 2026-11-04T05:08:11Z, and a fraction the text drops.
const TAINTED_AT = 1793768891.5;
const taintBy = (tool, reasons, cleared = null) => ({ cleared, began: { tool, reasons, at: TAINTED_AT }, digests: [] });

test("refusals: a push with no egress names the envelope, and the taint that took the network away", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-egress-"));
  try {
    const push = (taint) => {
      const id = identity("sess-refusal-egress");
      id.lineage.envelope = ENVELOPE.ExecuteLocal;
      if (taint) id.taint = taint;
      return handleRun({
        command: "git push origin main",
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: noExec,
      });
    };
    const plain = await push(null);
    assert.equal(plain.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(plain.mcpText, "[blocked] egress refused: ExecuteLocal has no network; command was not run");
    assert.equal(
      (await push(taintBy("mcp__qa__ask", ["outside_source"]))).mcpText,
      "[blocked] egress refused: ExecuteLocal has no network, because the session read outside content (mcp__qa__ask, 2026-11-04T05:08:11Z); command was not run",
    );
    assert.equal(
      (await push(taintBy("mcp__qa__ask", ["outside_source"], { by: "ops", reason: "read it" }))).mcpText,
      plain.mcpText,
      "a cleared taint is not named",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a push GAS cannot parse says what goes out, under the envelope", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-parse-"));
  try {
    const id = identity("sess-refusal-parse");
    id.lineage.envelope = ENVELOPE.WriteCapable;
    const out = await handleRun({
      command: "git push --force origin main",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: {},
      exec: noExec,
    });
    assert.equal(out.mcpText, '[blocked] egress refused under WriteCapable: only a plain "git push [remote] [ref]" goes out; command was not run');
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a push from a lease that cannot push, or with no approver, says so", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-push-"));
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    sink.applyLeaseCommand({
      command_id: "mint:L-EL",
      op: LEASE_OP.mint,
      lease_id: "L-EL",
      parent_lease_id: "L-ROOT",
      envelope: ENVELOPE.ExecuteLocal,
      egress: githubDest,
    });
    const push = (lease_id, approver) =>
      handleRun({
        command: "git push origin main",
        identity: childIdentity(`sess-${lease_id}`, lease_id, "L-ROOT"),
        seq: 0,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: publishEnv(dir),
        stateRoot: join(dir, "state"),
        approver,
        exec: noExec,
      });
    assert.equal(
      (await push("L-EL", "ops")).mcpText,
      "[blocked] egress refused: ExecuteLocal cannot push, only WriteCapable can; command was not run",
    );
    assert.equal(
      (await push("L-PUB", null)).mcpText,
      "[blocked] egress refused under WriteCapable: a push needs an approver, and none is set; command was not run",
    );
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a push with nothing exported, or with no credential proxy, says so", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-export-"));
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    const stateRoot = join(dir, "state");
    const push = (seq) =>
      handleRun({
        command: "git push origin main",
        identity: childIdentity(`sess-push-${seq}`, "L-PUB", "L-ROOT"),
        seq,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: publishEnv(dir),
        stateRoot,
        approver: "ops",
        exec: noExec,
      });
    assert.equal(
      (await push(0)).mcpText,
      '[blocked] egress refused under WriteCapable: nothing was exported since the last push (a turn that wrote the files runs "export <files>" first); command was not run',
    );
    assert.equal((await exportMarker(dir, sink, stateRoot)).ran, true);
    assert.equal(
      (await push(1)).mcpText,
      "[blocked] egress refused under WriteCapable: no credential proxy is set for the destination; command was not run",
    );
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a push or export refused after its intent carries the intent's command_id, so gas log tells it once, as refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-joined-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    mintCampaign(sink);
    const stateRoot = join(dir, "state");
    await mkdir(join(stateRoot, "L-PUB"), { recursive: true });
    await writeFile(join(stateRoot, "L-PUB", "rings.py"), "fixed\n");
    const run = (command, seq) =>
      handleRun({
        command,
        identity: childIdentity("sess-joined", "L-PUB", "L-ROOT"),
        seq,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: publishEnv(dir),
        stateRoot,
        approver: "ops",
        syncLease: okSync,
        exec: noExec,
      });
    const push = await run("git push origin main", 0);
    const exported = await run("export rings.py", 1);
    assert.equal(push.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(exported.event.block_reason, BLOCK_REASON.export_needs_development);
    sink.close();

    const db = new Database(dbPath, { readonly: true });
    try {
      const intents = db.prepare("SELECT json_extract(data, '$.command_id') AS id FROM events WHERE event = 'axis.toolcall.intent' ORDER BY id").all().map((r) => r.id);
      const ends = db.prepare("SELECT json_extract(data, '$.command_id') AS id FROM events WHERE event = 'axis.toolcall' ORDER BY id").all().map((r) => r.id);
      assert.equal(intents.length, 2, "both were admitted, and refused after");
      assert.deepEqual(ends, intents, "each refusal joins its intent");

      const story = sessionStory(db, "sess-joined");
      const steps = story.turns.flatMap((t) => t.steps);
      assert.deepEqual(steps.map((s) => [s.command, s.status]), [["git push origin main", "refused"], ["export rings.py", "refused"]]);
      assert.equal(story.counts.commands, 2);
      assert.equal(story.counts.refused, 2);
      assert.equal(story.counts.running, 0);
      assert.equal(listSessions(db)[0].commands, 2);
    } finally {
      db.close();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: an export from a Publish or a read-only lease names the turn it needs, packs nothing, and a Development lease still exports", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-export-turn-"));
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    sink.applyLeaseCommand({
      command_id: "mint:L-RO",
      op: LEASE_OP.mint,
      lease_id: "L-RO",
      parent_lease_id: "L-ROOT",
      envelope: ENVELOPE.ReadOnly,
      egress: [],
    });
    const stateRoot = join(dir, "state");
    let synced = 0;
    const exportFrom = async (lease_id) => {
      await mkdir(join(stateRoot, lease_id), { recursive: true });
      await writeFile(join(stateRoot, lease_id, "rings.py"), "fixed\n");
      return handleRun({
        command: "export rings.py",
        identity: childIdentity(`sess-${lease_id}`, lease_id, "L-ROOT"),
        seq: 0,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: publishEnv(dir),
        stateRoot,
        syncLease: async () => {
          synced += 1;
          return { ok: true };
        },
        exec: noExec,
      });
    };
    const why =
      "an export runs only in a turn that changes the project's files and cannot push, not in one that pushes or only reads; " +
      "ask for the export in a turn of its own (the session carries on), then push in a later turn; command was not run";

    for (const [lease_id, envelope] of [["L-PUB", "WriteCapable"], ["L-RO", "ReadOnly"]]) {
      const out = await exportFrom(lease_id);
      assert.equal(out.ran, false, lease_id);
      assert.equal(out.event.decision, "block", lease_id);
      assert.equal(out.event.outcome, "not_run", lease_id);
      assert.equal(out.event.block_reason, BLOCK_REASON.export_needs_development, lease_id);
      assert.equal(out.mcpText, `[blocked] export needs a development turn under ${envelope}: ${why}`);
      assert.equal(shortOfEnvelope(out), false, "approving the turn would not let it export");
    }
    assert.equal(synced, 0, "a refused export packs nothing");
    assert.equal(sink.campaignPublishExport("L-ROOT", "git://example/dest.git").ok, false, "a refused export freezes nothing");

    const dev = await exportFrom("L-TEST");
    assert.equal(dev.ran, true);
    assert.equal(dev.result.stdout, "exported rings.py");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: an export on a held turn's ReadOnly lease waits for the approver when the approved lease could export, and names the turn it needs when it could not", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-export-held-"));
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    sink.applyLeaseCommand({
      command_id: "mint:L-HELD",
      op: LEASE_OP.mint,
      lease_id: "L-HELD",
      parent_lease_id: "L-ROOT",
      envelope: ENVELOPE.ReadOnly,
      egress: [],
    });
    const stateRoot = join(dir, "state");
    await mkdir(join(stateRoot, "L-HELD"), { recursive: true });
    await writeFile(join(stateRoot, "L-HELD", "notes.md"), "notes\n");
    let synced = 0;
    const exportHeld = (held) => {
      const identity = childIdentity("sess-held", "L-HELD", "L-ROOT");
      identity.held = { turn: 1, since: 1_700_000_000, approval_id: "a1", ...held };
      return handleRun({
        command: "export notes.md",
        identity,
        seq: 0,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: publishEnv(dir),
        stateRoot,
        syncLease: async () => {
          synced += 1;
          return { ok: true };
        },
        exec: noExec,
      });
    };
    const wait =
      "turn 1 asked for WriteCapable (Remediation) and is held for approval (approval a1) since 2023-11-14T22:13:20Z: " +
      "the user or an approver decides it; once it is approved, make the same call again; do not try it another way";

    const write = await exportHeld({ envelope: "WriteCapable", category: "Remediation", egress: [], state: "pending" });
    assert.equal(write.event.block_reason, BLOCK_REASON.egress_refused);
    assert.equal(write.mcpText, `[blocked] egress refused under ReadOnly: this lease cannot export; ${wait}; command was not run`);

    const push = await exportHeld({ envelope: "WriteCapable", category: "Publish", egress: githubDest, state: "pending" });
    assert.equal(push.event.block_reason, BLOCK_REASON.export_needs_development, "approved, a push turn still cannot export");
    assert.equal(shortOfEnvelope(push), false);

    const denied = await exportHeld({ envelope: "WriteCapable", category: "Remediation", egress: [], state: "denied" });
    assert.equal(denied.event.block_reason, BLOCK_REASON.export_needs_development, "no approval is coming");
    assert.equal(synced, 0, "a refused export packs nothing");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: an admission refusal names the envelope and the taint in force", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-admission-"));
  try {
    const id = identity("sess-refusal-admission");
    id.taint = taintBy("mcp__axis__run", ["consult_veto"]);
    const out = await handleRun({
      command: "echo no",
      identity: id,
      seq: 0,
      sink: memSink(),
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
      env: { AXIS_ADMISSION_REFUSE: "1" },
      exec: noExec,
    });
    assert.equal(
      out.mcpText,
      "[blocked] admission refused under ReadOnly, and a tool result was withheld (mcp__axis__run, 2026-11-04T05:08:11Z); command was not run",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a revoked presented lease is named by its own envelope, whatever AXIS_ENVELOPE says", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-presented-"));
  try {
    const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
    mintCampaign(sink);
    sink.applyLeaseCommand({ command_id: "revoke:L-PUB", op: LEASE_OP.revoke, lease_id: "L-PUB" });
    const present = (session, extra) =>
      handleRun({
        command: "echo hi",
        identity: childIdentity(session, "L-PUB", "L-ROOT", extra),
        seq: 0,
        sink,
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: noExec,
      });
    const refused = "[blocked] admission refused (the lease was revoked) under WriteCapable; command was not run";
    assert.equal((await present("sess-no-envelope", {})).mcpText, refused, "no AXIS_ENVELOPE");
    assert.equal(
      (await present("sess-readonly-envelope", { AXIS_ENVELOPE: ENVELOPE.ReadOnly })).mcpText,
      refused,
      "AXIS_ENVELOPE asserts ReadOnly",
    );
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("outsidePaths: an absolute path the failure names, outside the workspace and the system directories", () => {
  const ws = { workspace: "/srv/gas/state/lease-7", leaseId: "lease-7" };
  const missing = "ls: cannot access '/home/dev1/work/testbed/src': No such file or directory";
  assert.deepEqual(outsidePaths("ls /home/dev1/work/testbed/src/", missing, ws), ["/home/dev1/work/testbed/src"]);
  assert.deepEqual(outsidePaths("cd /home/dev1/work/testbed && make", "bash: cd: /home/dev1/work/testbed: No such file or directory", ws), [
    "/home/dev1/work/testbed",
  ]);
  assert.deepEqual(outsidePaths("ls /home/dev1/work/testbed/src", "", ws), [], "nothing on stderr names it");
  assert.deepEqual(outsidePaths("cat /etc/shadow", "cat: /etc/shadow: Permission denied", ws), [], "a system directory");
  assert.deepEqual(outsidePaths("cat /srv/gas/state/lease-7/a.txt", "cat: /srv/gas/state/lease-7/a.txt: No such file", ws), []);
  assert.deepEqual(outsidePaths("cat /work/session/lease-7/a.txt", "cat: /work/session/lease-7/a.txt: No such file", ws), [], "the lease's own directory in the sandbox");
  assert.deepEqual(outsidePaths("cat /work/session/lease-6/a.txt", "cat: /work/session/lease-6/a.txt: No such file", ws), ["/work/session/lease-6/a.txt"], "an earlier turn's");
  assert.deepEqual(outsidePaths("grep -r x ./src", "grep: ./src: No such file", ws), [], "relative");
});

test("a failed command that names a path outside the workspace says it is not in the sandbox; a successful one does not", async () => {
  const dir = await mkdtemp(join(tmpdir(), "outside-path-"));
  try {
    const run = (code) => {
      const id = identity("sess-outside-path");
      id.lineage.envelope = ENVELOPE.ExecuteLocal;
      const stderr = code ? "ls: cannot access '/home/dev1/work/testbed/src': No such file or directory" : "";
      return handleRun({
        command: "ls /home/dev1/work/testbed/src",
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: async () => ({ code, stdout: "", stderr, stdoutRaw: "", stderrRaw: stderr, timedOut: false, durationMs: 1 }),
      });
    };
    assert.doesNotMatch((await run(0)).mcpText, /not in this sandbox/);
    const lines = (await run(2)).mcpText.split("\n");
    assert.equal(lines.at(-2), "[envelope ExecuteLocal: no network]");
    assert.equal(
      lines.at(-1),
      "[/home/dev1/work/testbed/src is not in this sandbox: each call runs in this work's workspace, its current directory, " +
        "and not in the harness's own working directory: give paths relative to the current directory]",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a file tool call denied a path outside the workspace is named from its shell form, in a held turn too, and is not short of its envelope", async () => {
  const dir = await mkdtemp(join(tmpdir(), "outside-path-file-tool-"));
  try {
    const host = "/home/dev1/work/testbed/calc.py";
    const stderr = `${host}: permission denied (this turn may not do that here)\n`;
    const run = (held) => {
      const id = identity("sess-outside-path-file-tool");
      id.lineage.envelope = ENVELOPE.ReadOnly;
      id.held = held;
      return handleRun({
        command: "/usr/bin/python3 -I -S -B -c '...' eJyrVkrLz1eyUkosKlbSUcpLzE0F",
        shell: `cat -- '${host}'`,
        argvRedacted: ["read", host],
        toolName: "read",
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: async () => ({ code: 1, stdout: "", stderr, stdoutRaw: "", stderrRaw: stderr, timedOut: false, durationMs: 1 }),
      });
    };
    const note = (approval) =>
      `[${host} is not in this sandbox${approval}: each call runs in this work's workspace, its current directory, ` +
      "and not in the harness's own working directory: give paths relative to the current directory]";

    const plain = await run(null);
    assert.deepEqual(plain.outside, [host]);
    assert.equal(plain.mcpText.split("\n").at(-1), note(""));
    assert.equal(shortOfEnvelope(plain), false);

    const held = await run({ turn: 3, envelope: "WriteCapable", category: "Remediation", state: "pending", since: 1793768891.5, approval_id: "a-1" });
    const lines = held.mcpText.split("\n");
    assert.equal(lines.at(-2), "[envelope ReadOnly: read-only workspace, no network]", "the hold is not offered as the way out");
    assert.equal(lines.at(-1), note(", and no approval changes that"));
    assert.equal(shortOfEnvelope(held), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a command that ran and failed ends with its envelope; one that succeeded does not", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-failed-run-"));
  try {
    const run = (code, { envelope = ENVELOPE.ExecuteLocal, taint = null } = {}) => {
      const id = identity("sess-failed-run");
      id.lineage.envelope = envelope;
      if (taint) id.taint = taint;
      const stderr = code ? "Could not resolve host" : "";
      return handleRun({
        command: "pip install requests",
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: async () => ({ code, stdout: "out", stderr, stdoutRaw: "out", stderrRaw: stderr, timedOut: false, durationMs: 1 }),
      });
    };
    assert.equal((await run(0)).mcpText, "out\n[exit 0]");
    assert.equal((await run(1)).mcpText, "out\n[stderr]\nCould not resolve host\n[exit 1]\n[envelope ExecuteLocal: no network]");
    const tainted = await run(1, { envelope: ENVELOPE.ReadOnly, taint: taintBy("mcp__qa__ask", ["outside_source"]) });
    assert.equal(
      tainted.mcpText.split("\n").at(-1),
      "[envelope ReadOnly: read-only workspace, no network; the session read outside content (mcp__qa__ask, 2026-11-04T05:08:11Z)]",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: where the gateway serves install_packages, any failed command outside a ReadOnly turn names it, whatever the command", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-install-tool-"));
  try {
    const run = ({ code = 1, command = "pip install requests", envelope = ENVELOPE.ExecuteLocal, taint = null, held = null, installTool = "install_packages" } = {}) => {
      const id = identity("sess-install-tool");
      id.lineage.envelope = envelope;
      if (taint) id.taint = taint;
      if (held) id.held = held;
      const stderr = code ? "Could not resolve host" : "";
      return handleRun({
        command,
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        installTool,
        exec: async () => ({ code, stdout: "out", stderr, stdoutRaw: "out", stderrRaw: stderr, timedOut: false, durationMs: 1 }),
      });
    };
    const last = async (opts) => (await run(opts)).mcpText.split("\n").at(-1);
    const hint = "[envelope ExecuteLocal: no network; install_packages installs Python and npm packages]";
    for (const command of ["pip install requests", "python -m pytest", "apt-get install -y jq"]) assert.equal(await last({ command }), hint, command);
    assert.equal(await last({ envelope: ENVELOPE.WriteCapable }), "[envelope WriteCapable: no network; install_packages installs Python and npm packages]");
    assert.equal(
      await last({ taint: taintBy("mcp__qa__ask", ["outside_source"]) }),
      "[envelope ExecuteLocal: no network; install_packages installs Python and npm packages; the session read outside content (mcp__qa__ask, 2026-11-04T05:08:11Z)]",
    );
    // Refused cases: no note where the tool would be refused or is not served, and none on success.
    assert.equal(await last({ envelope: ENVELOPE.ReadOnly }), "[envelope ReadOnly: read-only workspace, no network]", "a ReadOnly turn's install_packages is refused");
    assert.equal(
      await last({ envelope: ENVELOPE.ReadOnly, held: { turn: 3, envelope: "WriteCapable", category: null, state: "denied", since: 1793768891.5 } }),
      "[envelope ReadOnly: read-only workspace, no network; turn 3 asked for WriteCapable, and its approval was denied: the turn stays ReadOnly; " +
        "there is nothing to run for it: tell the user it was denied, and do not try it another way]",
    );
    assert.equal(await last({ installTool: null }), "[envelope ExecuteLocal: no network]", "without the registry hop nothing is named");
    assert.equal((await run({ code: 0 })).mcpText, "out\n[exit 0]");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: in a held turn a failed command names the hold, and says to wait only while it is pending", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-held-turn-"));
  try {
    const since = 1793768891.5; // 2026-11-04T05:08:11Z
    const run = (held, taint = null) => {
      const id = identity("sess-held-turn");
      id.lineage.envelope = ENVELOPE.ReadOnly;
      id.held = held;
      if (taint) id.taint = taint;
      return handleRun({
        command: "touch notes.md",
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: async () => ({ code: 1, stdout: "", stderr: "Permission denied", stdoutRaw: "", stderrRaw: "Permission denied", timedOut: false, durationMs: 1 }),
      });
    };
    const hold = (state, category = "Remediation") => ({ turn: 3, envelope: "WriteCapable", category, state, since, approval_id: "a-1" });
    const last = async (...args) => (await run(...args)).mcpText.split("\n").at(-1);
    const again = "once it is approved, make the same call again; do not try it another way";
    assert.equal(
      await last(hold("pending")),
      `[envelope ReadOnly: read-only workspace, no network; turn 3 asked for WriteCapable (Remediation) and is held for approval (approval a-1) since 2026-11-04T05:08:11Z: the user or an approver decides it; ${again}]`,
    );
    assert.equal(
      await last({ ...hold("pending"), self_approvable: true }),
      "[envelope ReadOnly: read-only workspace, no network; turn 3 asked for WriteCapable (Remediation) and is held for approval (approval a-1) since 2026-11-04T05:08:11Z: " +
        `GAS is asking the user in their own terminal to approve it (or with gas ask approve a-1), so tell them it waits for their answer there; ${again}]`,
    );
    assert.equal(
      await last({ ...hold("pending"), self_approvable: "not_self_row" }),
      "[envelope ReadOnly: read-only workspace, no network; turn 3 asked for WriteCapable (Remediation) and is held for approval (approval a-1) since 2026-11-04T05:08:11Z: " +
        `an approver decides it (gas approve), not the user, so tell the user it waits for an approver; ${again}]`,
    );
    assert.equal(
      await last(hold("pending"), taintBy("mcp__qa__ask", ["outside_source"])),
      "[envelope ReadOnly: read-only workspace, no network; the session read outside content (mcp__qa__ask, 2026-11-04T05:08:11Z); " +
        `turn 3 asked for WriteCapable (Remediation) and is held for approval (approval a-1) since 2026-11-04T05:08:11Z: the user or an approver decides it; ${again}]`,
    );
    assert.equal(
      await last(hold("denied", null)),
      "[envelope ReadOnly: read-only workspace, no network; turn 3 asked for WriteCapable, and approval a-1 was denied: the turn stays ReadOnly; " +
        "there is nothing to run for it: tell the user it was denied, and do not try it another way]",
    );
    assert.match(await last({ ...hold("denied"), decided_by: "alice" }), /, and approval a-1 was denied by alice: the turn stays ReadOnly; there is nothing to run for it/);
    assert.match(
      await last(hold("expired")),
      /and approval a-1 expired with no decision: the turn stays ReadOnly; nothing of it runs: tell the user, who can ask again, and do not try it another way\]$/,
    );
    assert.match(
      await last(hold("no_approver")),
      /which needs an approver's decision, and no approver service is set: the turn stays ReadOnly; nothing of it runs: tell the user\]$/,
    );
    assert.match(await last(hold("mint_failed")), /and the approval did not widen it \(mint_failed\): the turn stays ReadOnly\]$/);
    for (const state of ["pending", "denied", "expired"]) assert.doesNotMatch(await last(hold(state)), /<|ID\b|approval_id/, `${state}: the real id, no placeholder`);
    assert.equal(await last(null), "[envelope ReadOnly: read-only workspace, no network]");

    const unconfirmed = (state, extra) => ({ turn: 3, envelope: "ExecuteLocal", category: "Development", state, since, approval_id: "a-2", why: "cross_check", ...extra });
    assert.equal(
      await last(unconfirmed("pending", { other: "Investigation", failed: false })),
      "[envelope ReadOnly: read-only workspace, no network; turn 3 asked for ExecuteLocal (Development) and is held for approval (approval a-2) since 2026-11-04T05:08:11Z, " +
        `as the cross-check did not confirm Development (it picked Investigation): the user or an approver decides it; ${again}]`,
    );
    assert.equal(
      await last(unconfirmed("no_approver", { other: null, failed: true })),
      "[envelope ReadOnly: read-only workspace, no network; turn 3 asked for ExecuteLocal (Development), as the cross-check of Development failed, " +
        "which needs an approver's decision, and no approver service is set: the turn stays ReadOnly; nothing of it runs: tell the user]",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("refusals: a failed command names the taint it was admitted under, not one set or cleared while it ran", async () => {
  const dir = await mkdtemp(join(tmpdir(), "refusal-taint-while-running-"));
  try {
    const failed = { code: 6, stdout: "", stderr: "Could not resolve host", stdoutRaw: "", stderrRaw: "Could not resolve host", timedOut: false, durationMs: 1 };
    // `whileRunning` is what another call, or an approver's clear, does to the session meanwhile.
    const run = (id, whileRunning) =>
      handleRun({
        command: "pip install requests",
        identity: id,
        seq: 0,
        sink: memSink(),
        fallback: new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") }),
        env: {},
        exec: async () => {
          whileRunning(id);
          return failed;
        },
      });
    const clean = identity("sess-tainted-while-running");
    clean.lineage.envelope = ENVELOPE.ExecuteLocal;
    const taintedMeanwhile = await run(clean, (id) => {
      id.taint = taintBy("mcp__qa__ask", ["outside_source"]);
    });
    assert.equal(taintedMeanwhile.mcpText.split("\n").at(-1), "[envelope ExecuteLocal: no network]");
    const tainted = identity("sess-cleared-while-running");
    tainted.lineage.envelope = ENVELOPE.ReadOnly;
    tainted.taint = taintBy("mcp__qa__ask", ["outside_source"]);
    const clearedMeanwhile = await run(tainted, (id) => {
      id.taint.cleared = { by: "ops", reason: "read it" };
    });
    assert.equal(
      clearedMeanwhile.mcpText.split("\n").at(-1),
      "[envelope ReadOnly: read-only workspace, no network; the session read outside content (mcp__qa__ask, 2026-11-04T05:08:11Z)]",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("describeClassification: a timed-out classification says the turn is ReadOnly, and nothing otherwise", () => {
  assert.equal(describeClassification(null), null);
  assert.equal(describeClassification({ turn: 4, why: "timed_out" }), "turn 4: classification did not answer in time, so this turn is ReadOnly");
});

test("describeClassification: each other way a turn ends up ReadOnly without a row says which", () => {
  const says = (c) => describeClassification({ turn: 5, ...c });
  assert.equal(says({ why: "failed" }), "turn 5: classification failed, so this turn is ReadOnly");
  assert.equal(
    says({ why: "unset" }),
    "turn 5: no turn classifier is set (GAS_SELECTOR, AXIS_JEV_REPLAY or JEV_LIVE), so this turn is ReadOnly",
  );
  assert.equal(says({ why: "empty" }), "turn 5: the request had no text to classify, so this turn is ReadOnly");
  assert.equal(says({ why: "consult_veto" }), "turn 5: the prompt check vetoed what was asked, so this turn is ReadOnly");
  assert.equal(says({ why: "no_row" }), "turn 5: no catalog row matched what was asked, so this turn is ReadOnly");
});
