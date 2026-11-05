// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Whose work a lease is: a root whose owner the kernel named, and every lease
// under it, is taken up (resumed, completed, minted under) only by a session
// acting as that uid; one whose owner was only asserted, by a session the
// kernel named only under the same account name.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_CODE } from "../../../shared/lease_authority.js";
import { actingUid, commitLineageComplete, commitLineageStart, commitTurnChild, principalRefusal } from "../broker.js";

const MINT_CHILD = join(dirname(fileURLToPath(import.meta.url)), "../../../scripts/mint_child_lease.mjs");

/** A session; `uid` binds it as the kernel named it at a session door, `processUid` is its own process's. */
function session(name, { user = "alice", uid = null, processUid = 4242, ...env } = {}) {
  const id = new SessionIdentity({ AXIS_SESSION: name, AXIS_USER: user, AXIS_TENANT: "t", AXIS_DEVICE_ID: "d", ...env }, { processUid });
  if (uid !== null) id.bindKernelUser({ uid, user });
  return id;
}

async function withLedger(fn) {
  const dir = await mkdtemp(join(tmpdir(), "principal-owner-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  try {
    await fn({ sink, dir, dbPath });
  } finally {
    sink.close();
    try {
      await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
    } catch (e) {
      if (e?.code !== "EBUSY") throw e;
    }
  }
}

function newRoot(sink, identity) {
  const s = commitLineageStart(sink, { identity, env: { AXIS_NEW_WORK: "1" } });
  assert.equal(s.minted, true);
  return identity.lineage.lease_id;
}

const present = (sink, lease, opts) => {
  const id = session(opts.name ?? "s", { ...opts, AXIS_LEASE_ID: lease });
  return { started: commitLineageStart(sink, { identity: id, env: {} }), id };
};

test("actingUid: the door's uid when the kernel named the user there, else the process's own", () => {
  assert.equal(actingUid(session("a", { uid: 1001, processUid: 990 })), 1001);
  assert.equal(actingUid(session("b", { processUid: 1001 })), 1001);
  assert.equal(actingUid(session("c", { processUid: null })), null);
  assert.equal(actingUid(null), null);
});

test("work whose owner the kernel named resumes only for a session acting as that uid, and a refusal is recorded", async () => {
  await withLedger(async ({ sink, dbPath }) => {
    const root = newRoot(sink, session("s-owner", { uid: 1001 }));
    const cases = [
      [{ uid: 1001, processUid: 990 }, true, "its uid at a session door"],
      [{ processUid: 1001 }, true, "its uid's own process, without a door (a dev subagent's connector)"],
      [{ user: "bob", uid: 1002 }, false, "another uid at a door"],
      [{ uid: 2001 }, false, "another uid of the same name"],
      [{ processUid: 4242 }, false, "another uid's process"],
      [{ processUid: null }, false, "a process whose uid is unknown"],
    ];
    for (const [opts, ok, why] of cases) {
      const { started, id } = present(sink, root, opts);
      assert.equal(started.ok, ok, why);
      if (ok) {
        assert.equal(id.lineage.campaign_id, root, why);
      } else {
        assert.equal(started.code, LEASE_CODE.principal_mismatch, why);
        assert.equal(id.lineageBound, false, why);
        assert.equal(id.lineage.campaign_id, null, why);
      }
    }
    const db = new Database(dbPath, { readonly: true });
    const rows = db.prepare("SELECT data FROM events WHERE event = 'axis.lineage.principal_mismatch' ORDER BY id").all().map((r) => JSON.parse(r.data));
    db.close();
    assert.deepEqual(rows.map((r) => r.acting_uid), [1002, 2001, 4242, null]);
    assert.deepEqual(rows[0].owner, { user: "alice", uid: 1001, source: "kernel" });
    assert.equal(rows[0].lease_id, root);
    assert.equal(rows[0].campaign_id, root);
    assert.equal(rows[0].identity.uid, 1002);
  });
});

test("a lease under that work, as a subagent presents it, carries its owner", async () => {
  await withLedger(async ({ sink }) => {
    const root = newRoot(sink, session("s-owner", { uid: 1001 }));
    const child = commitTurnChild(sink, {
      identity: { lineage: { campaign_id: root, lease_id: root } },
      envelope: "ReadOnly",
      approval: "allow",
      parent_lease_id: root,
    }).lease.lease_id;
    assert.equal(present(sink, child, { processUid: 1001 }).started.ok, true);
    assert.equal(present(sink, child, { processUid: 1002 }).started.code, LEASE_CODE.principal_mismatch);
  });
});

test("an older root whose owner was only asserted: a session the kernel named takes it up only under that name; others as before", async () => {
  await withLedger(async ({ sink }) => {
    const root = newRoot(sink, session("s-asserted"));
    assert.equal(present(sink, root, { uid: 1001 }).started.ok, true, "alice, named by the kernel");
    assert.equal(present(sink, root, { user: "bob", uid: 1002 }).started.code, LEASE_CODE.principal_mismatch, "bob, named by the kernel");
    assert.equal(present(sink, root, { user: "bob", processUid: 1002 }).started.ok, true, "bob, asserted: as before");
  });
});

test("completing another account's work is refused; its owner completes it", async () => {
  await withLedger(async ({ sink }) => {
    const root = newRoot(sink, session("s-owner", { uid: 1001 }));
    const bob = session("s-bob", { user: "bob", uid: 1002 });
    assert.equal(commitLineageComplete(sink, { identity: bob, lease_id: root }).code, LEASE_CODE.principal_mismatch);
    assert.equal(sink.leases().get(root).state, "ACTIVE");
    assert.equal(commitLineageComplete(sink, { identity: undefined, lease_id: root }).code, LEASE_CODE.principal_mismatch, "nobody named");
    const done = commitLineageComplete(sink, { identity: session("s-alice", { uid: 1001 }), lease_id: root });
    assert.equal(done.ok, true);
  });
});

test("the resume offer names only work the session could resume", async () => {
  await withLedger(async ({ sink }) => {
    const mine = newRoot(sink, session("s-mine", { uid: 1001 }));
    // An account of the same name with another uid, e.g. one deleted and made again.
    newRoot(sink, session("s-namesake", { uid: 2001 }));
    const start = commitLineageStart(sink, { identity: session("s-later", { uid: 1001 }), env: {} });
    assert.equal(start.code, LEASE_CODE.resume_unresolved);
    assert.deepEqual(start.candidates.map((c) => c.lease_id), [mine]);

    const fresh = session("s-fresh", { uid: 3003 });
    assert.equal(commitLineageStart(sink, { identity: fresh, env: {} }).minted, true, "nothing of 3003's to offer");
  });
});

test("a call that presents another account's work is blocked as principal_mismatch, and says why", async () => {
  await withLedger(async ({ sink, dir }) => {
    const root = newRoot(sink, session("s-owner", { uid: 1001 }));
    let ran = 0;
    const out = await handleRun({
      command: "echo no",
      identity: session("s-bob", { user: "bob", uid: 1002, AXIS_LEASE_ID: root }),
      seq: 0,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AUDIT_REQUIRED: "1" },
      exec: async () => {
        ran += 1;
        return { code: 0, stdout: "", stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
      },
    });
    assert.equal(ran, 0);
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, "principal_mismatch");
    assert.equal(out.event.admission.reason, "principal_mismatch");
    assert.match(out.mcpText, /another account's work/);
  });
});

test("principalRefusal: nothing to refuse without a row; an asserted row and an asserted session as before", () => {
  assert.equal(principalRefusal(session("a"), null), null);
  assert.equal(principalRefusal(session("b", { user: "bob" }), { principal_user: "alice" }), null);
  assert.equal(principalRefusal(session("c", { uid: 1001 }), { principal_user: null }), null);
});

test("mint_child_lease.mjs refuses a subagent's lease under another uid's work", async () => {
  await withLedger(async ({ sink, dbPath }) => {
    const root = newRoot(sink, session("s-owner", { uid: 4040 }));
    const r = spawnSync(process.execPath, [MINT_CHILD], {
      env: { ...process.env, AUDIT_DB: dbPath, AXIS_PARENT_LEASE_ID: root, AXIS_ENVELOPE: "ReadOnly" },
      encoding: "utf8",
    });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /another account's work \(principal_mismatch\)/);
    assert.equal(sink.leases().get(root).state, "ACTIVE");
  });
});

test("mint_child_lease.mjs mints under work whose owner is the uid it runs as", { skip: typeof process.getuid !== "function" && "needs a uid" }, async () => {
  await withLedger(async ({ sink, dbPath }) => {
    const root = newRoot(sink, session("s-owner", { uid: process.getuid() }));
    const r = spawnSync(process.execPath, [MINT_CHILD], {
      env: { ...process.env, AUDIT_DB: dbPath, AXIS_PARENT_LEASE_ID: root, AXIS_ENVELOPE: "ReadOnly" },
      encoding: "utf8",
    });
    assert.equal(r.status, 0, r.stderr);
    const child = r.stdout.trim();
    assert.equal(sink.leases().get(child).parent_lease_id, root);
    assert.equal(sink.leases().get(child).principal_uid, process.getuid());
  });
});
