// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { SessionIdentity } from "../identity.js";
import { handleRun } from "../run_handler.js";
import { BLOCK_REASON, ADMISSION_DECISION, reasonIsRetryable } from "../disposition.js";
import { LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";
import { ENVELOPE } from "../../../shared/envelope_policy.js";
import { ZERO_OID } from "../../../shared/publish.js";

const T9_WORKER = fileURLToPath(new URL("./writer_liveness_t9_worker.mjs", import.meta.url));
const SHA = "b".repeat(40);
const MANIFEST = [{ path: "MARKER", hash: "sha256:" + "c".repeat(64) }];

function gitGrant(command_id, writer_lease_id, publish_lease_id) {
  return {
    command_id,
    publish_lease_id,
    writer_lease_id,
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    approval: "approved",
    manifest: MANIFEST,
    commit_sha: SHA,
    precondition: ZERO_OID,
  };
}

function mint(sink, lease_id, parent_lease_id = null, extra = {}) {
  const r = sink.applyLeaseCommand({
    command_id: extra.command_id || `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id,
    envelope: extra.envelope ?? null,
    egress: extra.egress ?? [],
  });
  assert.equal(r.ok, true, r.error || r.code);
  return r;
}

function mintPublisher(sink, lease_id, parent_lease_id = null) {
  return mint(sink, lease_id, parent_lease_id, {
    envelope: ENVELOPE.WriteCapable,
    egress: [{ audience: "github", scopes: ["repo.push"], repo: "amd/foo", remote: "origin", ref: "main" }],
  });
}

function grantEvents(dbPath, command_id) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db
      .prepare("SELECT data FROM events WHERE event = 'axis.publish_grant' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data))
      .filter((e) => !command_id || e.command_id === command_id);
  } finally {
    db.close();
  }
}

function revokeCreatedAt(dbPath, command_id) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db.prepare("SELECT created_at FROM lease_commands WHERE command_id = ?").get(command_id)
      ?.created_at;
  } finally {
    db.close();
  }
}

function assertRefuse(sink, dbPath, minted, { command_id, reason }) {
  assert.equal(minted.ok, false);
  assert.equal(minted.reason, reason);
  assert.equal(minted.grant, null);
  assert.equal(sink.publishGrant(command_id), null);
  assert.equal(reasonIsRetryable(reason), false);
  const rows = grantEvents(dbPath, command_id);
  assert.equal(rows.length, 1, `expected one refuse row for ${command_id}`);
  assert.equal(rows[0].admission.decision, ADMISSION_DECISION.refuse);
  assert.equal(rows[0].admission.reason, reason);
}

function assertGranted(sink, dbPath, minted, command_id) {
  assert.equal(minted.ok, true, minted.reason);
  assert.ok(minted.grant);
  assert.equal(sink.publishGrant(command_id)?.command_id, command_id);
  assert.equal(grantEvents(dbPath, command_id).length, 0);
}

async function withSink(fn) {
  const dir = await mkdtemp(join(tmpdir(), "writer-live-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  try {
    await fn(sink, dbPath, dir);
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("T1: depth-1 writer ACTIVE + publisher ACTIVE creates a grant", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "W1", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P1");
    assertGranted(sink, dbPath, sink.recordPublishGrant(gitGrant("C-t1", "W1", "P1")), "C-t1");
  });
});

test("T2: revoke writer after mint, before grant → writer_lease_revoked", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "R2");
    mint(sink, "W2", "R2", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P2");
    assert.equal(
      sink.applyLeaseCommand({ command_id: "rev-W2", op: LEASE_OP.revoke, lease_id: "W2" }).lease.state,
      LEASE_STATE.DRAINING,
    );
    const minted = sink.recordPublishGrant(gitGrant("C-t2", "W2", "P2"));
    assertRefuse(sink, dbPath, minted, { command_id: "C-t2", reason: BLOCK_REASON.writer_lease_revoked });
    assert.equal(minted.reached_root, true);
  });
});

test("T3: writer ACTIVE, parent DRAINING → writer_ancestor_revoked", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "R3");
    mint(sink, "W3", "R3", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P3");
    assert.equal(sink.applyLeaseCommand({ command_id: "rev-R3", op: LEASE_OP.revoke, lease_id: "R3" }).ok, true);
    const minted = sink.recordPublishGrant(gitGrant("C-t3", "W3", "P3"));
    assertRefuse(sink, dbPath, minted, {
      command_id: "C-t3",
      reason: BLOCK_REASON.writer_ancestor_revoked,
    });
  });
});

test("T3+: depth-2 all ACTIVE creates a grant", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "R3p");
    mint(sink, "W3p", "R3p", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P3p");
    assertGranted(sink, dbPath, sink.recordPublishGrant(gitGrant("C-t3p", "W3p", "P3p")), "C-t3p");
  });
});

test("T4: grandparent DRAINING → writer_ancestor_revoked", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "GP4");
    mint(sink, "PA4", "GP4");
    mint(sink, "W4", "PA4", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P4");
    assert.equal(sink.applyLeaseCommand({ command_id: "rev-GP4", op: LEASE_OP.revoke, lease_id: "GP4" }).ok, true);
    const minted = sink.recordPublishGrant(gitGrant("C-t4", "W4", "P4"));
    assertRefuse(sink, dbPath, minted, {
      command_id: "C-t4",
      reason: BLOCK_REASON.writer_ancestor_revoked,
    });
  });
});

test("T4+: depth-3 all ACTIVE creates a grant", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "GP4p");
    mint(sink, "PA4p", "GP4p");
    mint(sink, "W4p", "PA4p", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P4p");
    assertGranted(sink, dbPath, sink.recordPublishGrant(gitGrant("C-t4p", "W4p", "P4p")), "C-t4p");
  });
});

test("T6: truncated walk (missing parent / cycle) → writer_walk_truncated", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "R6");
    mint(sink, "W6", "R6", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P6");
    const db = new Database(dbPath);
    db.prepare("UPDATE leases SET parent_lease_id = 'NOPE' WHERE lease_id = 'W6'").run();
    db.close();
    const truncated = sink.recordPublishGrant(gitGrant("C-t6", "W6", "P6"));
    assertRefuse(sink, dbPath, truncated, {
      command_id: "C-t6",
      reason: BLOCK_REASON.writer_walk_truncated,
    });
    assert.equal(truncated.reached_root, false);

    mint(sink, "R6c");
    mint(sink, "W6c", "R6c", { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P6c");
    const db2 = new Database(dbPath);
    db2.prepare("UPDATE leases SET parent_lease_id = 'W6c' WHERE lease_id = 'R6c'").run();
    db2.close();
    const cycle = sink.recordPublishGrant(gitGrant("C-t6c", "W6c", "P6c"));
    assertRefuse(sink, dbPath, cycle, {
      command_id: "C-t6c",
      reason: BLOCK_REASON.writer_walk_truncated,
    });
  });
});

test("T10: publisher DRAINING, writer ACTIVE → lease_revoked, not a writer_* reason", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "W10", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P10");
    assert.equal(
      sink.applyLeaseCommand({ command_id: "rev-P10", op: LEASE_OP.revoke, lease_id: "P10" }).lease.state,
      LEASE_STATE.DRAINING,
    );
    const minted = sink.recordPublishGrant(gitGrant("C-t10", "W10", "P10"));
    assertRefuse(sink, dbPath, minted, { command_id: "C-t10", reason: BLOCK_REASON.lease_revoked });
    assert.notEqual(minted.reason, BLOCK_REASON.writer_lease_revoked);
  });
});

test("a writer or publisher past its expiry but still ACTIVE on disk gets no grant", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "W-exp", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P-exp");
    const db = new Database(dbPath);
    db.prepare("UPDATE leases SET expiry = 1 WHERE lease_id = 'W-exp'").run();
    db.close();
    assert.equal(sink.leases().get("W-exp").state, LEASE_STATE.ACTIVE);
    const writer = sink.recordPublishGrant(gitGrant("C-exp-w", "W-exp", "P-exp"));
    assertRefuse(sink, dbPath, writer, { command_id: "C-exp-w", reason: BLOCK_REASON.writer_lease_revoked });
    assert.equal(sink.leases().get("W-exp").state, LEASE_STATE.EXPIRED);

    mint(sink, "W-ok", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P-exp2");
    const db2 = new Database(dbPath);
    db2.prepare("UPDATE leases SET expiry = 1 WHERE lease_id = 'P-exp2'").run();
    db2.close();
    const publisher = sink.recordPublishGrant(gitGrant("C-exp-p", "W-ok", "P-exp2"));
    assertRefuse(sink, dbPath, publisher, { command_id: "C-exp-p", reason: BLOCK_REASON.lease_expired });
  });
});

test("liveness refuse commits the EVENTS row (does not throw / roll back with the grant)", async () => {
  await withSink((sink, dbPath) => {
    mint(sink, "W-ev", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P-ev");
    sink.applyLeaseCommand({ command_id: "rev-W-ev", op: LEASE_OP.revoke, lease_id: "W-ev" });
    const minted = sink.recordPublishGrant(gitGrant("C-ev", "W-ev", "P-ev"));
    assertRefuse(sink, dbPath, minted, {
      command_id: "C-ev",
      reason: BLOCK_REASON.writer_lease_revoked,
    });
    sink.close();
    const reopened = new SqliteEventSink({ dbPath });
    try {
      assert.equal(reopened.publishGrant("C-ev"), null);
      assert.equal(grantEvents(dbPath, "C-ev").length, 1);
    } finally {
      reopened.close();
    }
  });
});

test("replay of an existing grant does not re-walk after writer revoke", async () => {
  await withSink((sink) => {
    mint(sink, "W-rp", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P-rp");
    const first = sink.recordPublishGrant(gitGrant("C-rp", "W-rp", "P-rp"));
    assert.equal(first.ok, true);
    sink.applyLeaseCommand({ command_id: "rev-W-rp", op: LEASE_OP.revoke, lease_id: "W-rp" });
    const again = sink.recordPublishGrant(gitGrant("C-rp", "W-rp", "P-rp"));
    assert.equal(again.ok, true);
    assert.equal(again.reason, "replay");
    assert.equal(again.grant.command_id, "C-rp");
  });
});

test("grant-to-effect interval is consumed_at − created_at", async () => {
  await withSink((sink) => {
    mint(sink, "W-int", null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, "P-int");
    const minted = sink.recordPublishGrant(gitGrant("C-int", "W-int", "P-int"));
    assert.equal(minted.ok, true);
    const spent = sink.consumePublishGrant("C-int", { status: "applied" });
    assert.equal(spent.ok, true);
    const grant = sink.publishGrant("C-int");
    assert.ok(grant.consumed_at >= grant.created_at);
  });
});

test("T9: concurrent revoke vs grant never mints after the revoke committed", { timeout: 60_000 }, async () => {
  for (let i = 0; i < 8; i++) {
    const dir = await mkdtemp(join(tmpdir(), "writer-t9-"));
    const dbPath = join(dir, "audit.db");
    const writer = `W9-${i}`;
    const publisher = `P9-${i}`;
    const command_id = `C-t9-${i}`;
    const sink = new SqliteEventSink({ dbPath });
    mint(sink, writer, null, { envelope: ENVELOPE.ExecuteLocal });
    mintPublisher(sink, publisher);
    sink.close();

    const revokeCmd = `rev-${writer}`;
    const grant = gitGrant(command_id, writer, publisher);
    const [grantOut] = await Promise.all([
      runT9Worker({ op: "grant", dbPath, grant }),
      runT9Worker({ op: "revoke", dbPath, lease_id: writer, command_id: revokeCmd }),
    ]);

    const check = new SqliteEventSink({ dbPath });
    try {
      const row = check.publishGrant(command_id);
      const revAt = revokeCreatedAt(dbPath, revokeCmd);
      if (row && revAt != null && revAt < row.created_at) {
        assert.fail(
          `T9 BETWEEN window: grant ${command_id} created_at ${row.created_at} after revoke ${revAt}`,
        );
      }
      if (!row && grantOut.ok) {
        assert.fail("worker reported grant ok but ledger has no row");
      }
      if (!row) {
        const refuses = grantEvents(dbPath, command_id);
        assert.ok(
          refuses.length === 1 && refuses[0].admission.reason === BLOCK_REASON.writer_lease_revoked,
          `revoke-first must refuse with ledger row, got ${JSON.stringify(refuses)}`,
        );
      }
    } finally {
      check.close();
      await rm(dir, { recursive: true, force: true });
    }
  }
});

function runT9Worker(workerData) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(T9_WORKER, { workerData });
    let settled = false;
    worker.once("message", (msg) => {
      settled = true;
      resolve(msg);
    });
    worker.once("error", (err) => {
      if (!settled) reject(err);
    });
    worker.once("exit", (code) => {
      if (!settled && code !== 0) reject(new Error(`t9 worker exit ${code}`));
    });
  });
}

function childIdentity(session, lease_id, campaign) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: lease_id,
    AXIS_CAMPAIGN_ID: campaign,
    AXIS_PARENT_LEASE_ID: campaign,
    AXIS_NODE_ID: `n-${lease_id}`,
  });
}

const githubDest = [
  {
    audience: "github",
    scopes: ["repo.push"],
    repo: "git://example/dest.git",
    remote: "origin",
    ref: "main",
  },
];

function publishEnv(dir) {
  return {
    GITHUB_PAT: "super-secret-pat",
    GATEWAY_PUBLISH_REPO: "git://example/dest.git",
    GATEWAY_PUBLISH_REMOTE: "origin",
    GATEWAY_PUBLISH_REF: "main",
    GATEWAY_PUBLISH_WORKDIR: join(dir, "publish-repo"),
  };
}

test("handleRun: writer DRAINING after freeze refuses writer_lease_revoked, not egress_refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "writer-hr-"));
  const stateRoot = join(dir, "state");
  const dbPath = join(dir, "audit.db");
  try {
    const sink = new SqliteEventSink({ dbPath });
    mint(sink, "L-ROOT");
    mint(sink, "L-TEST", "L-ROOT", { envelope: ENVELOPE.ExecuteLocal });
    mint(sink, "L-PUB", "L-ROOT", {
      envelope: ENVELOPE.WriteCapable,
      egress: githubDest,
    });
    await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
    const exported = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-exp", "L-TEST", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-exp.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: true }),
      exec: async () => {
        throw new Error("AXIS must not run");
      },
    });
    assert.equal(exported.ran, true);
    assert.equal(
      sink.applyLeaseCommand({ command_id: "rev-writer", op: LEASE_OP.revoke, lease_id: "L-TEST" }).lease
        .state,
      LEASE_STATE.DRAINING,
    );
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-pub.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: async () => {
        throw new Error("AXIS must not run");
      },
      destFetch: async () => ({
        code: 1,
        stdout: "",
        stderr: "fatal: couldn't find remote ref refs/heads/main",
        stdoutRaw: "",
        stderrRaw: "fatal: couldn't find remote ref refs/heads/main",
      }),
      egressForward: async () => {
        throw new Error("must not push");
      },
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.writer_lease_revoked);
    assert.equal(out.event.admission.decision, ADMISSION_DECISION.refuse);
    assert.equal(out.event.admission.reason, BLOCK_REASON.writer_lease_revoked);
    assert.notEqual(out.event.block_reason, BLOCK_REASON.egress_refused);
    const ledger = new Database(dbPath, { readonly: true });
    try {
      assert.equal(ledger.prepare("SELECT COUNT(*) AS n FROM publish_grants").get().n, 0);
    } finally {
      ledger.close();
    }
    const refuses = grantEvents(dbPath).filter((e) => e.admission?.reason === BLOCK_REASON.writer_lease_revoked);
    assert.ok(refuses.length >= 1);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: freeze without revoke publishes (deny-everything guard)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "writer-hr-ok-"));
  const stateRoot = join(dir, "state");
  const dbPath = join(dir, "audit.db");
  let forwarded = 0;
  try {
    const sink = new SqliteEventSink({ dbPath });
    mint(sink, "L-ROOT");
    mint(sink, "L-TEST", "L-ROOT", { envelope: ENVELOPE.ExecuteLocal });
    mint(sink, "L-PUB", "L-ROOT", {
      envelope: ENVELOPE.WriteCapable,
      egress: githubDest,
    });
    await mkdir(join(stateRoot, "L-TEST"), { recursive: true });
    await writeFile(join(stateRoot, "L-TEST", "MARKER"), "vm-only\n");
    const exported = await handleRun({
      command: "export ./MARKER",
      identity: childIdentity("sess-exp", "L-TEST", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-exp.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      syncLease: async () => ({ ok: true }),
      exec: async () => {
        throw new Error("AXIS must not run");
      },
    });
    assert.equal(exported.ran, true);
    const out = await handleRun({
      command: "git push origin main",
      identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fb-pub.jsonl") }),
      env: publishEnv(dir),
      stateRoot,
      approver: "ops",
      exec: async () => {
        throw new Error("AXIS must not run");
      },
      destFetch: async () => ({
        code: 1,
        stdout: "",
        stderr: "fatal: couldn't find remote ref refs/heads/main",
        stdoutRaw: "",
        stderrRaw: "fatal: couldn't find remote ref refs/heads/main",
      }),
      egressForward: async () => {
        forwarded += 1;
        return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
      },
    });
    assert.equal(out.ran, true);
    assert.equal(forwarded, 1);
    assert.equal(sink.publishGrant(out.receipt.command_id)?.writer_lease_id, "L-TEST");
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
