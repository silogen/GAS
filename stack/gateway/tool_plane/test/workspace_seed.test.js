// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { createWorkspaceSeeder, holdsNoWork, readHead, unseededReason, writeHead } from "../workspace_seed.js";
import { inSandboxDir, SANDBOX_LOST } from "../session_sandbox.js";
import { hostLeaseSettler } from "../lease_cgroups.js";

async function setup() {
  const dir = await mkdtemp(join(tmpdir(), "workspace-seed-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  const stateRoot = join(dir, "state");
  mkdirSync(stateRoot);
  const records = [];
  const mint = (lease_id, parent_lease_id = null) => {
    const r = sink.applyLeaseCommand({ command_id: `mint:${lease_id}`, op: LEASE_OP.mint, lease_id, parent_lease_id });
    assert.equal(r.ok, true, r.code);
    return lease_id;
  };
  const write = (lease, rel, text) => {
    const path = join(stateRoot, lease, rel);
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, text);
  };
  const read = (lease, rel) => {
    const path = join(stateRoot, lease, rel);
    return existsSync(path) ? readFileSync(path, "utf8") : null;
  };
  const seeder = (executor = null) =>
    createWorkspaceSeeder({ sink, stateRoot, executor, record: (_who, seed) => records.push(seed) });
  const call = (lease_id) => ({ lineage: { lease_id } });
  const cleanup = async () => {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  };
  return { sink, stateRoot, records, mint, write, read, seeder, call, cleanup };
}

test("a turn lease starts with the previous turn's files; inbox, tmp, .axis-tmp and links stay behind", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    t.mint("T1", root);
    t.mint("T2", root);
    const s = t.seeder();
    assert.deepEqual(await s.ensure(t.call("T1")), {
      lease_id: "T1",
      source_lease_id: null,
      source_synced: null,
      head_before: null,
      head_advanced: true,
    });
    t.write("T1", "notes.txt", "hello\n");
    t.write("T1", "src/app.py", "print(1)\n");
    t.write("T1", "inbox/env-1.json", "{}");
    t.write("T1", "tmp/scratch", "x");
    // What a call cut short leaves: AXIS creates it exclusively for each call.
    t.write("T1", ".axis-tmp/scratch", "x");
    if (process.platform !== "win32") symlinkSync("/etc/passwd", join(t.stateRoot, "T1", "link"));

    const seed = await s.ensure(t.call("T2"));
    assert.equal(seed.source_lease_id, "T1");
    assert.equal(seed.files, 2);
    assert.match(seed.digest, /^sha256:[0-9a-f]{64}$/);
    assert.equal(t.read("T2", "notes.txt"), "hello\n");
    assert.equal(t.read("T2", "src/app.py"), "print(1)\n");
    assert.equal(t.read("T2", "inbox/env-1.json"), null);
    assert.equal(t.read("T2", "tmp/scratch"), null);
    assert.equal(existsSync(join(t.stateRoot, "T2", ".axis-tmp")), false);
    if (process.platform !== "win32") {
      assert.equal(existsSync(join(t.stateRoot, "T2", "link")), false);
      assert.deepEqual(seed.skipped, ["link (symlink)"]);
    }
    assert.equal(readHead(t.stateRoot, root), "T2");
    // Once per lease: a later call of T2 does not copy again.
    assert.equal(await s.ensure(t.call("T2")), seed);
    assert.equal(t.records.length, 2);
  } finally {
    await t.cleanup();
  }
});

test("a subagent's session keeps its own head: it starts from the work's, and the work's head stays the parent's", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    t.mint("T1", root);
    const parent = t.seeder();
    await parent.ensure(t.call("T1"));
    t.write("T1", "notes.txt", "the parent's\n");
    // A subagent's lease under the parent's turn, and two turns of its own under it.
    t.mint("S", "T1");
    t.mint("S1", "S");
    t.mint("S2", "S");
    const sub = createWorkspaceSeeder({ sink: t.sink, stateRoot: t.stateRoot, record: (_who, seed) => t.records.push(seed), headKey: "S" });
    assert.equal((await sub.ensure(t.call("S1"))).source_lease_id, "T1");
    assert.equal(t.read("S1", "notes.txt"), "the parent's\n");
    t.write("S1", "notes.txt", "the subagent's\n");
    sub.retired("S1");
    t.sink.applyLeaseCommand({ command_id: "revoke:S1", op: LEASE_OP.revoke, lease_id: "S1" });
    assert.equal((await sub.ensure(t.call("S2"))).source_lease_id, "S1");
    assert.equal(t.read("S2", "notes.txt"), "the subagent's\n");
    assert.equal(readHead(t.stateRoot, "S"), "S2");
    assert.equal(readHead(t.stateRoot, root), "T1", "the parent's next turn starts from its own files");
  } finally {
    await t.cleanup();
  }
});

test("a seed copies, never links: revoking or deleting one lease's directory leaves the other", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    t.mint("T1", root);
    t.mint("T2", root);
    const s = t.seeder();
    await s.ensure(t.call("T1"));
    t.write("T1", "notes.txt", "hello\n");
    await s.ensure(t.call("T2"));
    t.write("T2", "notes.txt", "changed in T2\n");
    assert.equal(t.read("T1", "notes.txt"), "hello\n");
    t.sink.applyLeaseCommand({ command_id: "revoke:T1", op: LEASE_OP.revoke, lease_id: "T1" });
    rmSync(join(t.stateRoot, "T1"), { recursive: true, force: true });
    assert.equal(t.read("T2", "notes.txt"), "changed in T2\n");
  } finally {
    await t.cleanup();
  }
});

test("the head the sandbox ran is synced back before the copy; one that did not sync seeds nothing and stays the head", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["T1", "T2", "T3", "T4", "T5", "T6"]) t.mint(id, root);
    const order = [];
    const executor = {
      settle: async (leaseId, { reason }) => {
        order.push(["settle", leaseId, reason]);
        // The sandbox's copy reaches the host only now.
        t.write(leaseId, "built.txt", "from the sandbox\n");
        return { current: true, inSandbox: true };
      },
    };
    const s = t.seeder(executor);
    await s.ensure(t.call("T1"));
    order.length = 0;
    const seed = await s.ensure(t.call("T2"));
    assert.deepEqual(order, [["settle", "T1", "turn_end"]]);
    assert.equal(seed.source_synced, true);
    assert.equal(t.read("T2", "built.txt"), "from the sandbox\n");

    executor.settle = async () => ({ current: false, inSandbox: true, error: "export_too_many" });
    const refused = await s.ensure(t.call("T3"));
    assert.equal(refused.refused, "source_not_synced");
    assert.equal(refused.sync_error, "export_too_many");
    assert.equal(refused.source_synced, false);
    assert.equal(holdsNoWork(join(t.stateRoot, "T3")), true);
    // Nothing runs on T3, and T2 stays the head the next turn is seeded from.
    assert.match(unseededReason(refused), /^source_not_synced: .*export_too_many/);
    assert.equal(readHead(t.stateRoot, root), "T2");
    assert.equal(unseededReason(seed), null);

    executor.settle = async () => ({ current: true, inSandbox: true });
    const retried = await s.ensure(t.call("T4"));
    assert.equal(retried.source_lease_id, "T2");
    assert.equal(t.read("T4", "built.txt"), "from the sandbox\n");
    assert.equal(readHead(t.stateRoot, root), "T4");

    // T4's sandbox is gone before T4 came back: its host copy is not copied.
    executor.settle = async () => ({ current: false, inSandbox: true, error: SANDBOX_LOST });
    const lost = await s.ensure(t.call("T5"));
    assert.equal(lost.refused, "source_lost");
    assert.equal(holdsNoWork(join(t.stateRoot, "T5")), true);
    assert.equal(readHead(t.stateRoot, root), "T4");
    assert.match(unseededReason(lost), /^source_lost: .*AXIS_NEW_WORK/);

    // On host AXIS: T4's commands outlived its retirement.
    executor.settle = async () => ({ current: false, inSandbox: false, error: "source_busy" });
    const busy = await s.ensure(t.call("T6"));
    assert.equal(busy.refused, "source_busy");
    assert.equal(busy.source_synced, null);
    assert.equal(readHead(t.stateRoot, root), "T4");
    assert.match(unseededReason(busy), /^source_busy: .*still running/);
  } finally {
    await t.cleanup();
  }
});

test("a head whose sandbox's files never came back stays the head after a restart, however its lease ended", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["T1", "T2", "T3"]) t.mint(id, root);
    await t.seeder().ensure(t.call("T1"));
    t.write("T1", "notes.txt", "only in the sandbox\n");
    // The gateway that ran T1 retired it, its sync-back failed, and it died:
    // the new seeder has no retired set, only the mark T1's sandbox left.
    t.sink.applyLeaseCommand({ command_id: "retire:T1", op: LEASE_OP.revoke, lease_id: "T1" });
    mkdirSync(inSandboxDir(t.stateRoot), { recursive: true });
    writeFileSync(join(inSandboxDir(t.stateRoot), "T1"), "{}\n");

    const lost = await t.seeder().ensure(t.call("T2"));
    assert.equal(lost.refused, "source_lost");
    assert.equal(holdsNoWork(join(t.stateRoot, "T2")), true);
    assert.equal(readHead(t.stateRoot, root), "T1", "the head does not move to a lease with no files");
    assert.match(unseededReason(lost), /^source_lost: .*AXIS_NEW_WORK/);

    // Removing the mark does not make a head retired before the restart seed
    // again: the head stays, and the next turn still runs nothing.
    rmSync(join(inSandboxDir(t.stateRoot), "T1"));
    const refused = await t.seeder().ensure(t.call("T3"));
    assert.equal(refused.refused, "source_not_active", "a revoked head with no mark is still not seeded from");
    assert.equal(readHead(t.stateRoot, root), "T1", "the head does not move to an empty lease");
    assert.match(unseededReason(refused), /^source_not_active: .*AXIS_NEW_WORK/);
  } finally {
    await t.cleanup();
  }
});

test("an ACTIVE head whose sandbox's files never came back is not copied by a gateway restarted on host AXIS", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["T1", "T2", "T3", "T4"]) t.mint(id, root);
    await t.seeder().ensure(t.call("T1"));
    t.write("T1", "notes.txt", "stale host copy\n");
    // The gateway died mid-turn: T1 is still ACTIVE and its newest files are
    // in a sandbox, which the gateway restarted without SANDBOX_SOCKET never ran.
    mkdirSync(inSandboxDir(t.stateRoot), { recursive: true });
    writeFileSync(join(inSandboxDir(t.stateRoot), "T1"), "{}\n");

    for (const [target, executor] of [["T2", hostLeaseSettler(() => null)], ["T3", null]]) {
      const lost = await t.seeder(executor).ensure(t.call(target));
      assert.equal(lost.refused, "source_lost", `${target}`);
      assert.equal(lost.sync_error, SANDBOX_LOST);
      assert.equal(holdsNoWork(join(t.stateRoot, target)), true);
      assert.equal(readHead(t.stateRoot, root), "T1", "the head does not move to a lease with no files");
      assert.match(unseededReason(lost), /^source_lost/);
    }

    // Removing the mark continues from the host's copy.
    rmSync(join(inSandboxDir(t.stateRoot), "T1"));
    const seeded = await t.seeder(hostLeaseSettler(() => null)).ensure(t.call("T4"));
    assert.equal(seeded.refused, undefined);
    assert.equal(t.read("T4", "notes.txt"), "stale host copy\n");
    assert.equal(readHead(t.stateRoot, root), "T4");
  } finally {
    await t.cleanup();
  }
});

test("a seed that throws leaves its lease without the work's files, and nothing runs on it", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["T1", "T2", "T3"]) t.mint(id, root);
    const executor = { settle: async () => ({ current: true, inSandbox: true }) };
    const s = t.seeder(executor);
    await s.ensure(t.call("T1"));
    executor.settle = async () => {
      throw new Error("settle exploded");
    };

    const refused = await s.ensure(t.call("T2"));
    assert.equal(refused.refused, "copy_failed");
    assert.match(refused.sync_error, /settle exploded/);
    assert.match(unseededReason(refused), /^copy_failed: /);
    assert.equal(readHead(t.stateRoot, root), "T1");
    assert.deepEqual(t.records.at(-1), { lease_id: "T2", refused: "copy_failed", sync_error: "settle exploded" });

    // An approval's replacement lease takes the same path.
    const superseded = await s.supersede("T2", { lineage: { lease_id: "T3" } });
    assert.equal(superseded.refused, "copy_failed");
    assert.match(unseededReason(superseded), /^copy_failed: /);
  } finally {
    await t.cleanup();
  }
});

test("works never mix: a head pointer naming another work's lease seeds nothing", async () => {
  const t = await setup();
  try {
    const a = t.mint("RA");
    t.mint("A1", a);
    const b = t.mint("RB");
    t.mint("B1", b);
    t.mint("B2", b);
    t.write("A1", "secret.txt", "work A\n");
    t.write("RA", "root-file.txt", "work A root\n");
    writeHead(t.stateRoot, b, "A1");
    const s = t.seeder();
    const seed = await s.ensure(t.call("B1"));
    assert.equal(seed.refused, "cross_work");
    assert.equal(seed.source_lease_id, "A1");
    assert.equal(holdsNoWork(join(t.stateRoot, "B1")), true);
    // The pointer now names B1, and B2 starts from B1's (empty) directory.
    assert.equal(readHead(t.stateRoot, b), "B1");
    const next = await s.ensure(t.call("B2"));
    assert.equal(next.refused, undefined);
    assert.equal(next.source_lease_id, "B1");
    assert.equal(t.read("B2", "secret.txt"), null);
    assert.equal(t.read("B2", "root-file.txt"), null);
  } finally {
    await t.cleanup();
  }
});

test("a new work starts empty while another work has files", async () => {
  const t = await setup();
  try {
    const a = t.mint("RA");
    t.mint("A1", a);
    const s = t.seeder();
    await s.ensure(t.call("A1"));
    t.write("A1", "notes.txt", "work A\n");
    const fresh = t.mint("RNEW");
    t.mint("N1", fresh);
    const seed = await s.ensure(t.call("N1"));
    assert.deepEqual(seed, {
      lease_id: "N1",
      source_lease_id: null,
      source_synced: null,
      head_before: null,
      head_advanced: true,
    });
    assert.equal(holdsNoWork(join(t.stateRoot, "N1")), true);
  } finally {
    await t.cleanup();
  }
});

test("after a restart the next turn lease starts from the last seeded one", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["T1", "T2"]) t.mint(id, root);
    const first = t.seeder();
    await first.ensure(t.call("T1"));
    t.write("T1", "notes.txt", "turn 1\n");
    // A new gateway process: nothing in memory, the same state root and ledger.
    const second = t.seeder();
    const seed = await second.ensure(t.call("T2"));
    assert.equal(seed.source_lease_id, "T1");
    assert.equal(t.read("T2", "notes.txt"), "turn 1\n");
  } finally {
    await t.cleanup();
  }
});

test("a head revoked by someone else seeds nothing; one this session retired at a turn boundary does", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["T1", "T2", "T3"]) t.mint(id, root);
    const s = t.seeder();
    await s.ensure(t.call("T1"));
    t.write("T1", "notes.txt", "turn 1\n");
    t.sink.applyLeaseCommand({ command_id: "retire:T1", op: LEASE_OP.revoke, lease_id: "T1" });
    s.retired("T1");
    assert.equal((await s.ensure(t.call("T2"))).source_lease_id, "T1");
    assert.equal(t.read("T2", "notes.txt"), "turn 1\n");

    t.sink.applyLeaseCommand({ command_id: "revoke:T2", op: LEASE_OP.revoke, lease_id: "T2" });
    const seed = await t.seeder().ensure(t.call("T3"));
    assert.equal(seed.refused, "source_not_active");
    assert.equal(holdsNoWork(join(t.stateRoot, "T3")), true);
    assert.equal(readHead(t.stateRoot, root), "T2");
    assert.ok(unseededReason(seed), "no call runs on a lease the work's files did not reach");
  } finally {
    await t.cleanup();
  }
});

test("the work-root's own directory seeds the first turn lease; a root or a lease with files is never seeded", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    t.mint("T1", root);
    t.mint("T2", root);
    t.write("R", "from-root.txt", "root worked here\n");
    const s = t.seeder();
    const seed = await s.ensure(t.call("T1"));
    assert.equal(seed.source_lease_id, "R");
    assert.equal(t.read("T1", "from-root.txt"), "root worked here\n");
    assert.equal(await s.ensure(t.call("R")), null);
    t.write("T2", "own.txt", "already working\n");
    assert.equal(await s.ensure(t.call("T2")), null);
    assert.equal(t.read("T2", "from-root.txt"), null);
  } finally {
    await t.cleanup();
  }
});

test("session catalog children: only the one that may change files takes the head, and a revoked head is not seeded from", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["L102", "L103", "L104", "L105"]) t.mint(id, root);
    t.write("R", "src/main.c", "int main(void) { return 0; }\n");
    const settled = [];
    const s = t.seeder({
      settle: async (leaseId, opts) => {
        settled.push([leaseId, opts.keep]);
        return { current: true, inSandbox: true };
      },
    });
    const inv = await s.ensure(t.call("L102"), { catalogChild: true });
    assert.equal(inv.source_lease_id, "R");
    assert.equal(inv.files, 1);
    assert.equal(inv.head_advanced, false);
    assert.equal(t.read("L102", "src/main.c"), "int main(void) { return 0; }\n");
    assert.equal(readHead(t.stateRoot, root), null, "a ReadOnly child does not take the head");

    const testing = await s.ensure(t.call("L103"), { catalogChild: true, takeHead: true });
    assert.equal(testing.source_lease_id, "R");
    assert.equal(testing.head_advanced, true);
    assert.equal(readHead(t.stateRoot, root), "L103", "the child that may change files holds the work's edits");

    t.write("L103", "src/main.c", "int main(void) { return 1; }\n");
    const later = await s.ensure(t.call("L104"), { catalogChild: true });
    assert.equal(later.source_lease_id, "L103", "a later child starts from the edits");
    assert.equal(t.read("L104", "src/main.c"), "int main(void) { return 1; }\n");
    assert.equal(readHead(t.stateRoot, root), "L103");

    t.sink.applyLeaseCommand({ command_id: "revoke:L103", op: LEASE_OP.revoke, lease_id: "L103" });
    const afterRevoke = await s.ensure(t.call("L105"), { catalogChild: true, takeHead: true });
    assert.equal(afterRevoke.refused, "source_not_active");
    assert.equal(afterRevoke.source_lease_id, "L103", "a revoked head is not replaced by the original files");
    assert.match(unseededReason(afterRevoke), /^source_not_active/);
    assert.equal(holdsNoWork(join(t.stateRoot, "L105")), true);
    assert.equal(t.read("L103", "src/main.c"), "int main(void) { return 1; }\n");
    assert.equal(readHead(t.stateRoot, root), "L103", "the head does not move onto a lease that has no files");
    assert.deepEqual(settled, [["R", true], ["R", true], ["L103", true]], "a refused head is not settled");
  } finally {
    await t.cleanup();
  }
});

test("a ReadOnly catalog child starts from the work-root when the head is revoked", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["L102", "L103"]) t.mint(id, root);
    t.write("R", "src/main.c", "int main(void) { return 0; }\n");
    const s = t.seeder();
    await s.ensure(t.call("L103"), { catalogChild: true, takeHead: true });
    t.write("L103", "src/main.c", "int main(void) { return 1; }\n");
    t.sink.applyLeaseCommand({ command_id: "revoke:L103", op: LEASE_OP.revoke, lease_id: "L103" });

    const sibling = await s.ensure(t.call("L102"), { catalogChild: true });
    assert.equal(sibling.refused, undefined);
    assert.equal(sibling.source_lease_id, "R", "a child that never takes the head is not stopped by the revoked one");
    assert.equal(t.read("L102", "src/main.c"), "int main(void) { return 0; }\n");
    assert.equal(readHead(t.stateRoot, root), "L103", "the revoked head stays, so a pull cannot write the original files back");
  } finally {
    await t.cleanup();
  }
});

test("a session catalog child that takes the head starts from the head an earlier session left", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    t.mint("L103", root);
    t.mint("L203", root);
    t.write("R", "src/main.c", "int main(void) { return 0; }\n");
    const s = t.seeder();
    await s.ensure(t.call("L103"), { catalogChild: true, takeHead: true });
    t.write("L103", "src/main.c", "int main(void) { return 1; }\n");

    const resumed = await t.seeder().ensure(t.call("L203"), { catalogChild: true, takeHead: true });
    assert.equal(resumed.source_lease_id, "L103");
    assert.equal(t.read("L203", "src/main.c"), "int main(void) { return 1; }\n", "the edits are not lost");
    assert.equal(readHead(t.stateRoot, root), "L203");
  } finally {
    await t.cleanup();
  }
});

test("a catalog child whose earlier head is no longer ACTIVE is refused, with or without the in-sandbox mark", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    for (const id of ["L103", "L203", "L204"]) t.mint(id, root);
    t.write("R", "src/main.c", "int main(void) { return 0; }\n");
    await t.seeder().ensure(t.call("L103"), { catalogChild: true, takeHead: true });
    t.write("L103", "src/main.c", "int main(void) { return 1; }\n");
    // The session that wrote the edits is gone, and it revoked the head on
    // the way out. The new seeder has no retired set.
    t.sink.applyLeaseCommand({ command_id: "revoke:L103", op: LEASE_OP.revoke, lease_id: "L103" });

    const inactive = await t.seeder().ensure(t.call("L203"), { catalogChild: true, takeHead: true });
    assert.equal(inactive.refused, "source_not_active");
    assert.equal(inactive.source_lease_id, "L103");
    assert.equal(holdsNoWork(join(t.stateRoot, "L203")), true);
    assert.equal(readHead(t.stateRoot, root), "L103", "the original files do not become the head");
    assert.match(unseededReason(inactive), /^source_not_active: .*AXIS_NEW_WORK/);

    mkdirSync(inSandboxDir(t.stateRoot), { recursive: true });
    writeFileSync(join(inSandboxDir(t.stateRoot), "L103"), "{}\n");
    const lost = await t.seeder().ensure(t.call("L204"), { catalogChild: true, takeHead: true });
    assert.equal(lost.refused, "source_lost");
    assert.equal(lost.source_lease_id, "L103");
    assert.equal(holdsNoWork(join(t.stateRoot, "L204")), true);
    assert.equal(readHead(t.stateRoot, root), "L103");
    assert.match(unseededReason(lost), /^source_lost: .*AXIS_NEW_WORK/);
    assert.equal(t.read("L103", "src/main.c"), "int main(void) { return 1; }\n", "the earlier edits stay where they are");
  } finally {
    await t.cleanup();
  }
});

test("a catalog child whose head names another work starts from its own work-root", async () => {
  const t = await setup();
  try {
    const a = t.mint("RA");
    t.mint("A1", a);
    const b = t.mint("RB");
    t.mint("B1", b);
    t.write("A1", "secret.txt", "work A\n");
    t.write("RB", "src/main.c", "int main(void) { return 0; }\n");
    writeHead(t.stateRoot, b, "A1");
    const seed = await t.seeder().ensure(t.call("B1"), { catalogChild: true, takeHead: true });
    assert.equal(seed.refused, undefined);
    assert.equal(seed.source_lease_id, "RB");
    assert.equal(seed.head_before, "A1");
    assert.equal(t.read("B1", "src/main.c"), "int main(void) { return 0; }\n");
    assert.equal(t.read("B1", "secret.txt"), null);
    assert.equal(readHead(t.stateRoot, b), "B1");
  } finally {
    await t.cleanup();
  }
});

test("a session catalog child whose seed was refused is seeded on its next call", async () => {
  const t = await setup();
  try {
    const root = t.mint("R");
    t.mint("L102", root);
    t.mint("T1", root);
    t.write("R", "src/main.c", "int main(void) { return 0; }\n");
    const executor = { settle: async () => ({ current: false, inSandbox: false, error: "source_busy" }) };
    const s = t.seeder(executor);
    const busy = await s.ensure(t.call("L102"), { catalogChild: true });
    assert.match(unseededReason(busy), /^source_busy/);
    assert.equal(holdsNoWork(join(t.stateRoot, "L102")), true);

    executor.settle = async () => ({ current: true, inSandbox: false });
    const seeded = await s.ensure(t.call("L102"), { catalogChild: true });
    assert.equal(unseededReason(seeded), null);
    assert.equal(t.read("L102", "src/main.c"), "int main(void) { return 0; }\n");
    assert.equal(await s.ensure(t.call("L102"), { catalogChild: true }), seeded, "once seeded, not again");

    // A turn lease's refusal stays: its next turn mints a new lease.
    executor.settle = async () => ({ current: false, inSandbox: false, error: "source_busy" });
    const turn = await s.ensure(t.call("T1"));
    executor.settle = async () => ({ current: true, inSandbox: false });
    assert.equal(await s.ensure(t.call("T1")), turn);
  } finally {
    await t.cleanup();
  }
});
