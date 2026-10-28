// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { commitLineageStart } from "../broker.js";
import { stripStandingIntentFlags } from "../disposition.js";
import { LEASE_CODE, LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";
import { inFlightCount, killInFlight } from "../../../shared/in_flight.js";

function identity(session, extra = {}) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    ...extra,
  });
}

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  timedOut: false,
  durationMs: 1,
});

async function withSink(fn, opts = {}) {
  const dir = await mkdtemp(join(tmpdir(), "resume-explicit-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath, ...opts });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const env = { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir, AUDIT_REQUIRED: "1" };
  try {
    await fn({ dir, dbPath, sink, fallback, env });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("AXIS_NEW_WORK mints a clean root: parent null, campaign_id === lease_id", async () => {
  await withSink(async ({ sink, fallback, env, dir }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("s1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const declined = first.receipt.lease_id;
    const second = await handleRun({
      command: "echo b",
      identity: identity("s2", env),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_NEW_WORK: "1" },
      exec: okExec,
    });
    assert.equal(second.ran, true);
    const minted = second.receipt.lease_id;
    assert.notEqual(minted, declined);
    assert.equal(second.event.parent_lease_id ?? null, null);
    const row = sink.leases().get(minted);
    assert.equal(row.parent_lease_id, null);
    assert.equal(row.campaign_id, minted);
    assert.equal(row.lease_epoch, 1);
  });
});

test("AXIS_LEASE_ID + AXIS_NEW_WORK is conflicting_intent, not presented-first", async () => {
  await withSink(async ({ sink, fallback, env }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("s1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const root = first.receipt.lease_id;
    let execCalls = 0;
    const out = await handleRun({
      command: "echo no",
      identity: identity("s2", { ...env, AXIS_LEASE_ID: root }),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_LEASE_ID: root, AXIS_NEW_WORK: "1" },
      exec: async () => {
        execCalls += 1;
        return okExec();
      },
    });
    assert.equal(execCalls, 0);
    assert.equal(out.ran, false);
    assert.equal(out.event.admission.reason, "conflicting_intent");
  });
});

test("presented AXIS_LEASE_ID resumes the same root with a new handle", async () => {
  await withSink(async ({ sink, fallback, env }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("s1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const root = first.receipt.lease_id;
    const h1 = first.receipt.handle_id;
    const second = await handleRun({
      command: "echo b",
      identity: identity("s2", { ...env, AXIS_LEASE_ID: root }),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_LEASE_ID: root },
      exec: okExec,
    });
    assert.equal(second.ran, true);
    assert.equal(second.receipt.lease_id, root);
    assert.notEqual(second.receipt.handle_id, h1);
  });
});

test("AXIS_COMPLETE without presented id is invalid; with idle cone completes", async () => {
  await withSink(async ({ sink, fallback, env }) => {
    const missing = commitLineageStart(sink, {
      identity: identity("c0", env),
      env: { ...env, AXIS_COMPLETE: "1" },
    });
    assert.equal(missing.ok, false);
    assert.equal(missing.code, LEASE_CODE.invalid_op);

    const first = await handleRun({
      command: "echo a",
      identity: identity("c1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const root = first.receipt.lease_id;
    const out = await handleRun({
      command: "echo done",
      identity: identity("c2", { ...env, AXIS_LEASE_ID: root }),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_LEASE_ID: root, AXIS_COMPLETE: "1" },
      exec: okExec,
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.admission.reason, "lease_completed");
    assert.equal(sink.leases().get(root).state, LEASE_STATE.COMPLETED);

    const again = await handleRun({
      command: "echo no",
      identity: identity("c3", { ...env, AXIS_LEASE_ID: root }),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_LEASE_ID: root },
      exec: okExec,
    });
    assert.equal(again.event.admission.reason, "lease_completed");
    assert.notEqual(again.event.admission.reason, "lease_revoked");
  });
});

test("expired presented id is lease_expired, not lease_revoked", async () => {
  let now = 1_000;
  await withSink(
    async ({ sink, fallback, env }) => {
      const id = identity("e1", env);
      const first = await handleRun({
        command: "echo a",
        identity: id,
        seq: 0,
        sink,
        fallback,
        env,
        exec: okExec,
      });
      const root = first.receipt.lease_id;
      now = 1_100;
      const out = await handleRun({
        command: "echo no",
        identity: identity("e2", { ...env, AXIS_LEASE_ID: root }),
        seq: 0,
        sink,
        fallback,
        env: { ...env, AXIS_LEASE_ID: root },
        exec: okExec,
      });
      assert.equal(out.ran, false);
      assert.equal(out.event.admission.reason, "lease_expired");
      assert.notEqual(out.event.admission.reason, "lease_revoked");
      assert.equal(sink.leases().get(root).state, LEASE_STATE.EXPIRED);
    },
    { ttlSec: 10, clock: () => now },
  );
});

test("standing AXIS_NEW_WORK is stripped and not honored", async () => {
  await withSink(async ({ sink, env }) => {
    const firstId = identity("st1", env);
    const first = commitLineageStart(sink, { identity: firstId, env });
    assert.equal(first.ok, true);
    firstId.rememberWallet({ lease_id: first.lease.lease_id });
    const standing = { ...env, AXIS_NEW_WORK: "1" };
    const stripped = stripStandingIntentFlags(standing);
    assert.deepEqual(stripped, ["AXIS_NEW_WORK"]);
    assert.equal(standing.AXIS_NEW_WORK, undefined);
    const second = commitLineageStart(sink, {
      identity: identity("st2", env),
      env: standing,
    });
    assert.equal(second.ok, false);
    assert.equal(second.code, LEASE_CODE.resume_unresolved);
    assert.ok(second.candidates.some((c) => c.lease_id === first.lease.lease_id));
  });
});

test("AXIS_COMPLETE + AXIS_NEW_WORK is conflicting_intent", async () => {
  await withSink(async ({ sink, env }) => {
    const first = commitLineageStart(sink, { identity: identity("cx1", env), env });
    assert.equal(first.ok, true);
    const conflict = commitLineageStart(sink, {
      identity: identity("cx2", { ...env, AXIS_LEASE_ID: first.lease.lease_id }),
      env: {
        ...env,
        AXIS_LEASE_ID: first.lease.lease_id,
        AXIS_COMPLETE: "1",
        AXIS_NEW_WORK: "1",
      },
    });
    assert.equal(conflict.ok, false);
    assert.equal(conflict.code, LEASE_CODE.conflicting_intent);
    assert.equal(sink.leases().get(first.lease.lease_id).state, LEASE_STATE.ACTIVE);
  });
});

test("revoked vs expired near-miss: same reconnect, distinct reasons", async () => {
  let now = 1_000;
  await withSink(
    async ({ sink, fallback, env }) => {
      const first = await handleRun({
        command: "echo a",
        identity: identity("n1", env),
        seq: 0,
        sink,
        fallback,
        env,
        exec: okExec,
      });
      const revokedId = first.receipt.lease_id;
      const second = await handleRun({
        command: "echo b",
        identity: identity("n2", env),
        seq: 0,
        sink,
        fallback,
        env: { ...env, AXIS_NEW_WORK: "1" },
        exec: okExec,
      });
      const expiredId = second.receipt.lease_id;
      sink.applyLeaseCommand({
        command_id: `revoke:${revokedId}`,
        op: LEASE_OP.revoke,
        lease_id: revokedId,
      });
      now = 1_100;
      const revoked = await handleRun({
        command: "echo no",
        identity: identity("n3", { ...env, AXIS_LEASE_ID: revokedId }),
        seq: 0,
        sink,
        fallback,
        env: { ...env, AXIS_LEASE_ID: revokedId },
        exec: okExec,
      });
      const expired = await handleRun({
        command: "echo no",
        identity: identity("n4", { ...env, AXIS_LEASE_ID: expiredId }),
        seq: 0,
        sink,
        fallback,
        env: { ...env, AXIS_LEASE_ID: expiredId },
        exec: okExec,
      });
      assert.equal(revoked.event.admission.reason, "lease_revoked");
      assert.equal(expired.event.admission.reason, "lease_expired");
      assert.notEqual(revoked.event.admission.reason, expired.event.admission.reason);
      assert.notEqual(sink.leases().get(revokedId).state, LEASE_STATE.EXPIRED);
      assert.equal(sink.leases().get(expiredId).state, LEASE_STATE.EXPIRED);
    },
    { ttlSec: 10, clock: () => now },
  );
});

test("completed wallet entry does not block mint; AXIS_NEW_WORK still a clean root", async () => {
  await withSink(async ({ sink, fallback, env }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("d1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const done = first.receipt.lease_id;
    await handleRun({
      command: "echo done",
      identity: identity("d2", { ...env, AXIS_LEASE_ID: done }),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_LEASE_ID: done, AXIS_COMPLETE: "1" },
      exec: okExec,
    });
    assert.equal(sink.leases().get(done).state, LEASE_STATE.COMPLETED);
    const unset = await handleRun({
      command: "echo fresh",
      identity: identity("d3", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    assert.equal(unset.ran, true);
    assert.notEqual(unset.receipt.lease_id, done);
    const row = sink.leases().get(unset.receipt.lease_id);
    assert.equal(row.parent_lease_id, null);
    assert.equal(row.campaign_id, row.lease_id);
  });
});

test("empty wallet still refuses when the ledger has a live root for this identity", async () => {
  await withSink(async ({ sink, fallback, env, dir }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("w1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const root = first.receipt.lease_id;
    const id = identity("w1", env);
    await writeFile(id.walletPath, JSON.stringify({ entries: {} }), "utf8");
    const unset = await handleRun({
      command: "echo no",
      identity: identity("w2", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    assert.equal(unset.ran, false);
    assert.equal(unset.event.admission.reason, "resume_unresolved");
    assert.match(unset.mcpText, new RegExp(root));
    const row = sink.leases().listResumableRoots({
      user: "alice",
      tenant: "t",
      workspace: dir,
    });
    assert.ok(row.some((c) => c.lease_id === root));
  });
});

test("a different user on the same ledger may mint while alice has a live root", async () => {
  await withSink(async ({ sink, fallback, env }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("u1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const aliceRoot = first.receipt.lease_id;
    const bob = await handleRun({
      command: "echo b",
      identity: identity("u2", { ...env, AXIS_USER: "bob" }),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    assert.equal(bob.ran, true);
    assert.notEqual(bob.receipt.lease_id, aliceRoot);
  });
});

test("AXIS_COMPLETE with a live child is COMPLETING, not COMPLETED", async () => {
  await withSink(async ({ sink, fallback, env }) => {
    const first = await handleRun({
      command: "echo a",
      identity: identity("k1", env),
      seq: 0,
      sink,
      fallback,
      env,
      exec: okExec,
    });
    const root = first.receipt.lease_id;
    const child = sink.applyLeaseCommand({
      command_id: "mint:child-k",
      op: LEASE_OP.mint,
      lease_id: "child-k",
      parent_lease_id: root,
    });
    assert.equal(child.ok, true);
    const out = await handleRun({
      command: "echo done",
      identity: identity("k2", { ...env, AXIS_LEASE_ID: root }),
      seq: 0,
      sink,
      fallback,
      env: { ...env, AXIS_LEASE_ID: root, AXIS_COMPLETE: "1" },
      exec: okExec,
    });
    assert.equal(out.ran, false);
    assert.equal(out.event.admission.reason, "lease_completing");
    assert.equal(sink.leases().get(root).state, LEASE_STATE.COMPLETING);
    sink.applyLeaseCommand({
      command_id: "rev-child-k",
      op: LEASE_OP.revoke,
      lease_id: "child-k",
    });
    sink.applyLeaseCommand({
      command_id: "drain-child-k",
      op: LEASE_OP.complete_drain,
      lease_id: "child-k",
    });
    assert.equal(sink.leases().get(root).state, LEASE_STATE.COMPLETED);
  });
});

test("kill-on-expiry aborts an in-flight exec for the expired root", async () => {
  let now = 1_000;
  await withSink(
    async ({ sink, fallback, env }) => {
      const first = await handleRun({
        command: "echo a",
        identity: identity("z1", env),
        seq: 0,
        sink,
        fallback,
        env,
        exec: okExec,
      });
      const root = first.receipt.lease_id;
      let aborted = false;
      const hung = handleRun({
        command: "sleep",
        identity: identity("z2", { ...env, AXIS_LEASE_ID: root }),
        seq: 0,
        sink,
        fallback,
        env: { ...env, AXIS_LEASE_ID: root },
        exec: async (_cmd, ctx = {}) =>
          await new Promise((resolve) => {
            const done = (timedOut) =>
              resolve({
                code: 1,
                stdout: "",
                stderr: "",
                stderrRaw: "",
                timedOut,
                durationMs: 1,
              });
            if (ctx.signal) {
              ctx.signal.addEventListener("abort", () => {
                aborted = true;
                done(true);
              });
            }
          }),
      });
      const start = Date.now();
      while (inFlightCount() === 0 && Date.now() - start < 2000) {
        await new Promise((r) => setTimeout(r, 10));
      }
      assert.ok(inFlightCount() > 0, "exec should register before expiry");
      now = 1_100;
      const ids = sink.leases().expireDueAll();
      assert.ok(ids.includes(root));
      killInFlight(ids);
      const out = await hung;
      assert.equal(aborted, true);
      assert.equal(out.result.timedOut, true);
    },
    { ttlSec: 10, clock: () => now },
  );
});

test("mid-run admits inside a short ttl never expire the acting root", async () => {
  let now = 1_000;
  await withSink(
    async ({ sink, fallback, env }) => {
      const id = identity("m1", env);
      const first = await handleRun({
        command: "echo a",
        identity: id,
        seq: 0,
        sink,
        fallback,
        env,
        exec: okExec,
      });
      assert.equal(first.ran, true);
      now = 1_005;
      const second = await handleRun({
        command: "echo b",
        identity: id,
        seq: 1,
        sink,
        fallback,
        env,
        exec: okExec,
      });
      assert.equal(second.ran, true);
      assert.equal(second.receipt.lease_id, first.receipt.lease_id);
      assert.equal(sink.leases().get(first.receipt.lease_id).state, LEASE_STATE.ACTIVE);
    },
    { ttlSec: 10, clock: () => now },
  );
});
