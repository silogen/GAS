// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { createStagingPlane } from "./staging_plane.js";
import { fileFacts, planPull } from "../shared/project_tree.js";

function world(t, { leases = {}, live = new Set(), dead = new Set(), sync = () => ({ ok: true }), apply = async () => ({ ran: true, result: { code: 0 } }), approver = false, onApproved, approverRule, developerDecides = false, autoCheck = null, parents = {}, depend = null } = {}) {
  const roots = Object.fromEntries(Object.values(parents).map((p) => [p, true]));
  const dir = mkdtempSync(join(tmpdir(), "gas-plane-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateRoot = join(dir, "state");
  const write = (lease, rel, text) => {
    const p = join(stateRoot, lease, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, text);
  };
  const events = [];
  const released = [];
  const retired = new Set();
  const applied = [];
  // What the approver was asked, each with the decision's `apply`.
  const asked = [];
  // The lease tree: each lease minted under parents[id] or ROOT; TURN asks for the agent.
  const revoked = new Set();
  const parentOf = (id) => (id === "ROOT" || id in roots ? null : (parents[id] ?? "ROOT"));
  const leaseLive = (id) => Boolean(id) && !dead.has(id) && !revoked.has(id) && !revoked.has(parentOf(id));
  let tainted = null;
  let turn = 1;
  // Leases stopped, not ended with their turn: work built on theirs is refused.
  const stopped = new Set();
  const depends = [];
  const recordDepends = depend ?? (({ lease_id, sources }) => {
    depends.push([lease_id, sources]);
    const gone = sources.find((s) => stopped.has(s.lease_id));
    return gone ? { ok: false, reason: "dependency_not_active", dependency: gone.lease_id } : { ok: true };
  });
  const executor = {
    holds: (id) => live.has(id),
    fresh: (id) => !live.has(id),
    syncLease: async (id) => sync(id),
    release: async (id, opts) => {
      released.push([id, opts.reason]);
      live.delete(id);
    },
  };
  const make = () => createStagingPlane({
    stateRoot,
    session: "s1",
    workRoot: () => "w1",
    currentTurn: () => turn,
    executor,
    leaseInfo: (id) => leases[id] ?? null,
    taint: () => tainted,
    publishRows: () => Object.values(leases).filter((l) => l.project === "publish" && l.envelope !== "ReadOnly").map((l) => l.label),
    runApply: async (id, spec) => {
      applied.push([id, spec]);
      return apply(id, spec);
    },
    authority: ({ work, asking, rows, sources = [], fence }) => {
      if (dead.has(work)) return { ok: false, not_live: "work" };
      if (asking !== undefined && (!asking || retired.has(asking) || dead.has(asking))) return { ok: false, not_live: "turn" };
      if (sources.some(({ lease_id }) => dead.has(lease_id))) return { ok: false, not_live: "source" };
      const rule = approverRule?.(rows) ?? null;
      if (fence?.approved_rule !== undefined && rule !== fence.approved_rule) return { ok: false, changed: "approver_rule" };
      return { ok: true, rule, digest: fence?.digest };
    },
    depend: recordDepends,
    askRelease: approver
      ? async (ask, decide) => {
          asked.push({ ask, decide });
          return { approval_id: ask.approval_id };
        }
      : null,
    ...(onApproved ? { onApproved } : {}),
    developerDecides,
    autoCheck,
    leaseLive,
    parentOf,
    record: (kind, fields) => events.push([kind, fields]),
  });
  let plane = make();
  return {
    get plane() {
      return plane;
    },
    // A new gateway process on the same state root; nothing in memory carries over.
    restart: () => (plane = make()),
    dead,
    retired,
    stopped,
    depends,
    stateRoot,
    write,
    read: (lease, rel) => (existsSync(join(stateRoot, lease, rel)) ? readFileSync(join(stateRoot, lease, rel), "utf8") : null),
    events,
    released,
    applied,
    asked,
    live,
    taint: (t) => (tainted = t),
    nextTurn: () => (turn += 1),
    // A later session of the same work, under the same lease tree.
    laterSession: () =>
      createStagingPlane({
        stateRoot,
        session: "s2",
        workRoot: () => "w1",
        currentTurn: () => 1,
        leaseInfo: (id) => leases[id] ?? null,
        runApply: async () => ({ ran: true, result: { code: 0 } }),
        depend: recordDepends,
        leaseLive,
        parentOf,
        record: (kind, fields) => events.push([kind, fields]),
      }),
  };
}

/** What a pull of the plane's head (`head`, from `plane.head(work)`) reads at `rel`, or null. */
const headText = (head, rel) => {
  const f = head?.files[rel];
  return f ? readFileSync(head.objectPath(f.sha256), "utf8") : null;
};

test("a file the developer brought in that the .gitignore matches stays on the first head, so the first pull removes nothing", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  const brought = { ".gitignore": "*.log\n", "samples/sample.log": "tracked\n", "src/a.txt": "a\n" };
  const checkout = join(w.stateRoot, "..", "checkout");
  for (const [rel, text] of Object.entries(brought)) {
    w.write("w1", rel, text);
    w.write("D", rel, text);
    mkdirSync(dirname(join(checkout, rel)), { recursive: true });
    writeFileSync(join(checkout, rel), text);
  }
  w.write("D", "made.log", "made in the lease\n");
  assert.equal(await w.plane.beforeCall("D"), null);
  const head = w.plane.head("w1");
  assert.deepEqual(Object.keys(head.files).sort(), [".gitignore", "samples/sample.log", "src/a.txt"]);
  const baseline = Object.fromEntries(Object.keys(brought).map((rel) => [rel, fileFacts(join(checkout, rel))]));
  const plan = planPull({ checkout, remote: head.files, baseline });
  assert.deepEqual([plan.write, plan.remove, plan.conflicts], [[], [], []], "the head agrees with what came in");
});

const DEV = { project: "publish", envelope: "ExecuteLocal", label: "Development" };
const TEST = { project: "local", envelope: "ExecuteLocal", label: "Testing" };
const READ = { project: "local", envelope: "ReadOnly", label: "Investigation" };

test("a lease that is not one of the turn's has no part in staging", async (t) => {
  const w = world(t);
  assert.equal(await w.plane.beforeCall("other"), null);
  assert.equal(await w.plane.afterCall("other"), null);
  assert.deepEqual(w.events, []);
});

test("the head comes from the first lease's copy; a local lease's change never commits", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  w.write("D", "a.txt", "a\n");
  assert.equal(await w.plane.beforeCall("D"), null);
  assert.equal(w.events[0][0], "head");
  w.write("T", "a.txt", "a\n");
  assert.equal(await w.plane.beforeCall("T"), null);
  w.write("T", "a.txt", "local\n");
  assert.match(await w.plane.afterCall("T"), /local row \(Testing\): its changes to 1 of the work's file\(s\) were undone \(a\.txt\)/);
  assert.equal(w.read("T", "a.txt"), "a\n");
  w.write("D", "a.txt", "dev\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.read("T", "a.txt"), "dev\n");
  assert.deepEqual(w.events.filter(([k]) => k === "bring_up").map(([, f]) => [f.lease_id, f.via, f.writes]), [["T", "host", 1]]);
  assert.equal((await w.plane.release("D")).split(":")[0], "released");
  assert.equal(headText(w.plane.head("w1"), "a.txt"), "dev\n");
  const commit = w.events.find(([k]) => k === "commit")[1];
  assert.match(commit.commit_id, /^c/);
  assert.equal(commit.replaces.listed.length, 1);
  assert.match(commit.replaces.listed[0].path, /^sha256:/);
  assert.equal(commit.replaces.listed[0].commit, null, "it replaced what the head started with");
  const rel = w.events.find(([k]) => k === "release")[1];
  assert.deepEqual(rel.attribution.listed.map((a) => a.commit), [commit.commit_id], "each released file names the commit that wrote it");
  assert.doesNotMatch(JSON.stringify(w.events), /a\.txt/, "digests, never names");
});

test("a lease of a work that held nothing, with no directory yet, is brought up into a new one", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  mkdirSync(join(w.stateRoot, "D"), { recursive: true });
  assert.equal(await w.plane.beforeCall("D"), null);
  w.write("D", "parse.py", "def parse(line): return line.split()\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  assert.equal(existsSync(join(w.stateRoot, "T")), false, "no seed gave T a directory");
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.read("T", "parse.py"), "def parse(line): return line.split()\n");
  assert.deepEqual(w.events.filter(([k]) => k === "bring_up").map(([, f]) => [f.lease_id, f.via, f.writes, f.depends_on]), [["T", "host", 1, ["D"]]]);
});

test("undo: a local call's changes to the staging's files are written back and kept as a backup; its new files stay", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  w.write("T", "a.txt", "a\n");
  w.write("T", "b.txt", "b\n");
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(await w.plane.afterCall("T"), null, "a call that changed nothing says nothing");
  w.write("T", "a.txt", "edited\n");
  rmSync(join(w.stateRoot, "T", "b.txt"));
  w.write("T", "coverage/lcov.info", "TN:\n");
  const note = await w.plane.afterCall("T");
  assert.match(note, /were undone \(a\.txt, b\.txt\)/);
  const id = /backup (b[0-9a-z-]+)/.exec(note)[1];
  assert.match(note, new RegExp(`restore\\(backup="${id}", authority="Development"\\)`));
  assert.match(note, /New files it made stay in this lease/);
  assert.equal(w.read("T", "a.txt"), "a\n");
  assert.equal(w.read("T", "b.txt"), "b\n");
  assert.equal(w.read("T", "coverage/lcov.info"), "TN:\n");
  const undo = w.events.find(([k]) => k === "undo")[1];
  assert.deepEqual([undo.lease_id, undo.backup, undo.via, undo.files], ["T", id, "host", 2]);
  assert.match(undo.digest, /^sha256:/);
  const [b] = w.plane.status().backups;
  assert.deepEqual([b.id, b.kind, b.lease_id, b.files, b.tainted], [id, "undo", "T", ["a.txt", "b.txt"], false]);
  assert.equal(w.plane.status().stagings[0].files.length, 0, "the staging holds no change");
  assert.equal(await w.plane.afterCall("T"), null, "its own new files are not undone again");
});

test("undo of a live local lease goes through its inbox; one that cannot be written is undone at its next call", async (t) => {
  const live = new Set(["T"]);
  let code = 0;
  const w = world(t, { leases: { D: DEV, T: TEST }, live, apply: async () => ({ ran: true, result: { code } }) });
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("T");
  w.write("T", "a.txt", "edited\n");
  assert.match(await w.plane.afterCall("T"), /were undone \(a\.txt\)/);
  const [[lease, spec]] = w.applied;
  assert.equal(lease, "T");
  const rel = spec.command.split(" ").at(-1);
  const manifest = JSON.parse(readFileSync(join(w.stateRoot, "T", rel, "manifest.json"), "utf8"));
  assert.deepEqual([manifest.writes.map((x) => x.path), manifest.deletes], [["a.txt"], []]);
  assert.equal(readFileSync(join(w.stateRoot, "T", rel, "files", manifest.writes[0].object), "utf8"), "a\n");
  assert.equal(w.events.find(([k]) => k === "undo")[1].via, "inbox");

  w.write("T", "a.txt", "again\n");
  code = 3;
  assert.match(await w.plane.afterCall("T"), /could not be undone now \(the apply program exited 3\) and are undone before this lease's next call/);
  code = 0;
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.applied.length, 3, "the next bring-up writes it back");
  assert.equal(w.events.filter(([k]) => k === "backup" || k === "undo").length, 2);
});

test("a local call whose files did not come back is undone before that lease's next call", async (t) => {
  const live = new Set();
  let ok = true;
  const w = world(t, { leases: { D: DEV, T: TEST }, live, sync: () => (ok ? { ok: true } : { ok: false, reason: "export_escape" }) });
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("T");
  live.add("T");
  ok = false;
  w.write("T", "a.txt", "edited\n");
  assert.match(await w.plane.afterCall("T"), /did not come back from the sandbox \(export_escape\): what it changed .* is undone before this lease's next call/);
  assert.equal(w.events.at(-1)[1].refused, "not_synced");
  assert.equal((await w.plane.beforeCall("T")).refused, "staging_not_brought_up", "still not synced: the call does not run");
  ok = true;
  live.delete("T");
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.read("T", "a.txt"), "a\n");
  assert.equal(w.plane.status().backups.length, 1);
});

test("an undo still owed is done before the lease is brought up to another staging, whether the old one was parked or discarded", async (t) => {
  for (const how of ["parked", "discarded"]) {
    const live = new Set();
    let ok = true;
    const w = world(t, { leases: { D: DEV, T: TEST }, live, sync: () => (ok ? { ok: true } : { ok: false, reason: "export_escape" }) });
    w.write("D", "a.txt", "a\n");
    w.write("T", "a.txt", "a\n");
    await w.plane.beforeCall("D");
    w.write("D", "b.txt", "from dev\n");
    await w.plane.afterCall("D");
    await w.plane.beforeCall("T");
    live.add("T");
    ok = false;
    w.write("T", "a.txt", "edited\n");
    assert.match(await w.plane.afterCall("T"), /is undone before this lease's next call/);
    const [old] = w.plane.status().stagings;
    if (how === "parked") w.plane.sessionEnding();
    else assert.equal(w.plane.discard(old.id).outcome, "discarded");
    ok = true;
    live.delete("T");
    assert.equal(await w.plane.beforeCall("T"), null, how);
    assert.equal(w.read("T", "a.txt"), "a\n", `${how}: the local edit was undone, not carried into the new staging`);
    const open = w.plane.status().stagings.find((s) => s.open_here);
    assert.ok(open && open.id !== old.id, `${how}: a new staging`);
    assert.deepEqual(open.files, [], `${how}: nothing of the local edit is in it`);
    const [backup] = w.plane.status().backups.filter((b) => b.kind === "undo");
    assert.deepEqual([backup?.files, backup?.staging_id], [["a.txt"], how === "parked" ? old.id : open.id], how);
    assert.equal(w.events.filter(([k, f]) => k === "undo" && f.via).length, 1, `${how}: undone once`);
  }
});

test("a local call the gateway stopped before following up is undone before the lease's next call after a restart; a call still running in this process is not", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  w.write("D", "a.txt", "a\n");
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "b.txt", "from dev\n");
  await w.plane.afterCall("D");
  assert.equal(await w.plane.beforeCall("T"), null);
  w.write("T", "a.txt", "edited\n");
  assert.equal(await w.plane.beforeCall("T"), null, "a second call while the first runs");
  assert.equal(w.read("T", "a.txt"), "edited\n", "this process's own running call is not undone under it");

  w.restart();
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.read("T", "a.txt"), "a\n", "the edit the stopped call left is undone before the next call runs");
  const open = w.plane.status().stagings.find((s) => s.open_here);
  assert.deepEqual(open.files, [], "nothing of the edit reached a staging");
  const [backup] = w.plane.status().backups.filter((b) => b.kind === "undo");
  assert.deepEqual(backup?.files, ["a.txt"], "the edit is kept as a backup");
  w.write("T", "a.txt", "again\n");
  assert.match(await w.plane.afterCall("T"), /were undone \(a\.txt\)/, "the restarted process follows up its own call");
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.events.filter(([k, f]) => k === "undo" && f.via).length, 2, "each edit undone once");
});

test("a local call during which another staging opened is undone under the staging it was brought up to", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  w.write("D", "a.txt", "a\n");
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "b.txt", "from dev\n");
  await w.plane.afterCall("D");
  await w.plane.beforeCall("T");
  const [first] = w.plane.status().stagings;
  w.write("T", "a.txt", "edited\n");
  w.plane.sessionEnding();
  await w.plane.beforeCall("D");
  const second = w.plane.status().stagings.find((s) => s.open_here);
  assert.notEqual(second.id, first.id, "another staging opened while the call ran");
  assert.match(await w.plane.afterCall("T"), /were undone \(a\.txt\)/);
  assert.equal(w.read("T", "a.txt"), "a\n");
  const [backup] = w.plane.status().backups.filter((b) => b.kind === "undo");
  assert.equal(backup.staging_id, first.id, "under the staging the lease was brought up to");
  assert.deepEqual(second.files, []);
});

test("a held release does not outlive the gateway: after a restart its approval lands nothing, and releasing again asks anew under the taint as it is", async (t) => {
  const w = await markedWorld(t, { developerDecides: true });
  await w.plane.release("D");
  const { ask } = w.asked[0];
  const before = w.plane.showRelease(ask.staging_id);
  w.restart();
  const late = w.plane.decideRelease(ask.staging_id, { decision: "approved", digest: before.digest, by: "dev" });
  assert.deepEqual([late.outcome, late.state], ["not_held", null], "the old approval has nothing to land on");
  assert.equal(w.plane.head("w1").generation, 0);
  w.taint({ taint_id: "t3", generation: 1, reasons: ["web_fetch"] });
  const again = await w.plane.releaseById(ask.staging_id);
  assert.equal(again.outcome, "awaiting_approval");
  assert.equal(w.asked.length, 2);
  assert.notEqual(w.asked[1].ask.approval_id, ask.approval_id, "a new approval");
  const approve = (digest) => w.plane.decideRelease(ask.staging_id, { decision: "approved", digest, by: "dev" }).outcome;
  assert.equal(approve(before.digest), "wrong_digest");
  assert.equal(approve(ask.changes.digest), "wrong_digest", "a bare file digest never identifies the review");
  assert.equal(approve(w.plane.showRelease(ask.staging_id).digest), "released", "decided under the taint it was asked under");
});

test("restore: a backup into this turn's staging under a publish row, refused where the staging moved, carrying taint", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  const dev = { lease_id: "D", label: "Development" };
  assert.equal(w.plane.restore("bnone", dev), "restore_refused: no backup bnone of this work.");
  w.write("D", "a.txt", "a\n");
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  await w.plane.beforeCall("T");
  w.write("T", "a.txt", "from testing\n");
  const id = /backup (b[0-9a-z-]+)/.exec(await w.plane.afterCall("T"))[1];
  assert.match(w.plane.restore(id, dev), /^restored: backup .* under Development: 1 file\(s\): a\.txt/);
  assert.equal(w.plane.restore(id, dev), `restored: this turn's staging already holds backup ${id}; nothing changed.`);
  assert.equal(await w.plane.beforeCall("D"), null);
  assert.equal(w.read("D", "a.txt"), "from testing\n");
  assert.match(await w.plane.release("D"), /^released: 1 file/);
  assert.equal(w.events.find(([k]) => k === "restore")[1].lease_id, "D");

  await w.plane.beforeCall("T");
  w.write("T", "a.txt", "second edit\n");
  const id2 = /backup (b[0-9a-z-]+)/.exec(await w.plane.afterCall("T"))[1];
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "dev moved on\n");
  await w.plane.afterCall("D");
  assert.equal(w.plane.restore(id2, dev), "restore_refused: changed_in_staging: a.txt changed in this turn's staging since the backup; nothing was restored.");
  assert.equal(w.events.at(-1)[0], "restore_refused");
  assert.match(await w.plane.release("D"), /^released/);

  w.taint({ reasons: ["web_fetch"] });
  await w.plane.beforeCall("T");
  w.write("T", "a.txt", "tainted edit\n");
  const id3 = /backup (b[0-9a-z-]+)/.exec(await w.plane.afterCall("T"))[1];
  w.taint(null);
  assert.match(w.plane.restore(id3, dev), /so its release needs an approver\.$/);
  assert.equal(w.events.at(-1)[1].tainted, true);
  assert.match(w.events.at(-1)[1].commit_id, /^c/);
  assert.match(await w.plane.release("D"), /^release_refused: this staging was changed while the session had read outside content, so this release needs an approver, and this gateway has none/);
  assert.equal(w.plane.status().backups.find((b) => b.id === id3).tainted, true);
});

test("the developer exports a backup: its files, the removed ones named, and a size limit", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  assert.equal(w.plane.exportBackup("bnone").outcome, "no_backup");
  w.write("T", "a.txt", "a\n");
  w.write("T", "run.sh", "#!/bin/sh\n");
  await w.plane.beforeCall("T");
  w.write("T", "a.txt", "kept\n");
  rmSync(join(w.stateRoot, "T", "run.sh"));
  const id = /backup (b[0-9a-z-]+)/.exec(await w.plane.afterCall("T"))[1];
  const x = w.plane.exportBackup(id);
  assert.equal(x.outcome, "exported");
  assert.deepEqual(x.files.map((f) => [f.path, f.deleted ?? false]), [["a.txt", false], ["run.sh", true]]);
  assert.equal(Buffer.from(x.files[0].content, "base64").toString("utf8"), "kept\n");
  assert.equal(w.events.at(-1)[0], "export");
  assert.equal(w.plane.exportBackup(id, 2).outcome, "too_large");
});

test("a live lease is brought up through its inbox; an apply that fails refuses the call", async (t) => {
  const live = new Set(["T"]);
  let code = 0;
  const w = world(t, { leases: { D: DEV, T: TEST }, live, apply: async () => ({ ran: true, result: { code } }) });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("T");
  w.write("D", "a.txt", "dev\n");
  w.write("D", "gone.txt", "x\n");
  await w.plane.afterCall("D");
  assert.equal(await w.plane.beforeCall("T"), null);
  const [[lease, spec]] = w.applied;
  assert.equal(lease, "T");
  const rel = spec.command.split(" ").at(-1);
  const manifest = JSON.parse(readFileSync(join(w.stateRoot, "T", rel, "manifest.json"), "utf8"));
  assert.deepEqual(manifest.writes.map((x) => x.path), ["a.txt", "gone.txt"]);
  assert.equal(readFileSync(join(w.stateRoot, "T", rel, "files", manifest.writes[0].object), "utf8"), "dev\n");
  assert.equal(w.read("T", "a.txt"), "a\n", "a live lease's host copy is never written");

  rmSync(join(w.stateRoot, "D", "gone.txt"));
  await w.plane.afterCall("D");
  code = 2;
  const refused = await w.plane.beforeCall("T");
  assert.equal(refused.refused, "staging_not_brought_up");
  assert.match(refused.why, /the apply program exited 2/);
  assert.equal(w.events.at(-1)[0], "bring_up");
  assert.match(w.events.at(-1)[1].refused, /exited 2/);
  assert.equal(readdirSync(join(w.stateRoot, "T", "inbox", "staging")).length, 1, "one staging directory in the inbox at a time");
});

test("a live ReadOnly lease leaves the sandbox and is written on the host", async (t) => {
  const live = new Set(["R"]);
  const w = world(t, { leases: { D: DEV, R: READ }, live });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("R", "a.txt", "a\n");
  await w.plane.beforeCall("R");
  live.add("R");
  w.write("D", "a.txt", "dev\n");
  await w.plane.afterCall("D");
  assert.equal(await w.plane.beforeCall("R"), null);
  assert.deepEqual(w.released, [["R", "staging"]]);
  assert.equal(w.read("R", "a.txt"), "dev\n");
  assert.equal(w.applied.length, 0);
});

test("a commit whose sync-back fails is refused and said", async (t) => {
  const live = new Set();
  let ok = true;
  const w = world(t, { leases: { D: DEV }, live, sync: () => (ok ? { ok: true } : { ok: false, reason: "export_escape" }) });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  live.add("D");
  ok = false;
  assert.match(await w.plane.afterCall("D"), /did not commit: .*\(export_escape\)/);
  assert.deepEqual(w.events.at(-1), ["commit_refused", { lease_id: "D", staging_id: w.events.at(-1)[1].staging_id, reason: "not_synced" }]);
});

test("without an approver, a release while the session is tainted, or of a marked staging, is refused", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.taint({ reasons: ["web_fetch"] });
  w.write("D", "a.txt", "dev\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  assert.match(await w.plane.release("D"), /^release_refused: this staging was changed while the session had read outside content, so this release needs an approver, and this gateway has none/);
  w.taint(null);
  assert.match(await w.plane.release("D"), /^release_refused: this staging was changed while the session/, "the mark stays with the content");
  const [{ id }] = w.plane.status().stagings;
  assert.equal((await w.plane.releaseById(id)).outcome, "no_approver", "the session door needs the approver too");
  assert.deepEqual(w.events.filter(([k]) => k === "release_refused").map(([, f]) => [f.reason, f.by]), [
    ["no_approver", "agent"],
    ["no_approver", "agent"],
    ["no_approver", "developer"],
  ]);
  assert.equal(w.events.find(([k]) => k === "commit")[1].tainted, true);
  assert.equal(w.plane.head("w1").generation, 0);
});

// A world whose staging holds one change to a.txt, committed under taint.
async function markedWorld(t, opts = {}) {
  const w = world(t, { leases: { D: DEV }, approver: true, ...opts });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.taint({ taint_id: "t1", reasons: ["web_fetch"] });
  w.write("D", "a.txt", "dev\n");
  await w.plane.afterCall("D");
  w.taint(null);
  return w;
}

test("a marked staging's release waits for the approver, shown its diff; approved, it lands and the agent is told", async (t) => {
  const w = await markedWorld(t);
  const text = await w.plane.release("D");
  assert.match(text, /^awaiting_approval: this staging was changed while the session had read outside content, so this release of 1 file\(s\) waits for the developer or an approver \(approval [0-9a-f-]+\), who is shown its changes\. .*Do not change this staging while it waits/);
  assert.equal(w.plane.head("w1").generation, 0, "nothing lands while it waits");
  assert.equal(w.asked.length, 1);
  const { ask, decide } = w.asked[0];
  assert.deepEqual([ask.by, ask.marked, ask.mark.taint_id, ask.base_generation, ask.generation], ["agent", true, "t1", 0, 0]);
  assert.match(ask.changes.digest, /^sha256:/);
  assert.deepEqual(ask.changes.counts, { added: 0, modified: 1, deleted: 0 });
  assert.match(ask.changes.entries[0].body, /-a\n\+dev\n/, "the approver reads each file's diff");
  assert.match(await w.plane.release("D"), new RegExp(`approval ${ask.approval_id}`), "asked again unchanged: the same approval");
  assert.equal(w.asked.length, 1);
  const held = w.events.find(([k]) => k === "release_held")[1];
  assert.deepEqual([held.approval_id, held.changes_digest, held.marked], [ask.approval_id, ask.changes.digest, true]);
  assert.equal(w.plane.status().stagings[0].release.state, "pending");

  const r = decide({ decision: "approved", approver: "alice", decided_at: 5 });
  assert.deepEqual([r.outcome, r.generation], ["released", 1]);
  assert.equal(headText(w.plane.head("w1"), "a.txt"), "dev\n");
  const rel = w.events.filter(([k]) => k === "release").at(-1)[1];
  assert.deepEqual([rel.approval_id, rel.approved_by, rel.changes_digest, rel.cleared_mark], [ask.approval_id, "alice", ask.changes.digest, true]);
  const [s] = w.plane.status().stagings;
  assert.deepEqual([s.tainted, s.release.state, s.release.decided_by], [false, "released", "alice"]);
  const told = w.plane.tell("result");
  assert.match(told, /^result\n\[staging\] the approver alice approved release [0-9a-f-]+: 1 file\(s\) are now the work's head \(generation 1\)/);
  assert.equal(w.plane.tell("next"), "next", "told once");
});

test("tainted_exits release auto_check: a pass lands the release in the call, recorded, and clears no taint", async (t) => {
  const seen = [];
  const cleared = [];
  const w = await markedWorld(t, {
    autoCheck: async (ask) => (seen.push(ask), { pass: true, record: { pass: true, files: 1, scan_findings: 0, advice_class: "clean" } }),
    onApproved: (e) => (cleared.push(e.approval_id), { cleared: true }),
  });
  assert.match(await w.plane.release("D"), /^released: 1 file\(s\) are now the work's head \(generation 1\)/);
  assert.equal(headText(w.plane.head("w1"), "a.txt"), "dev\n");
  assert.equal(w.asked.length, 0, "no person was asked");
  assert.deepEqual([seen.length, seen[0].by, seen[0].changes.counts.modified], [1, "agent", 1], "the check read the release's changes");
  assert.deepEqual(cleared, [], "a pass clears no taint");
  const rel = w.events.filter(([k]) => k === "release").at(-1)[1];
  assert.deepEqual(
    [rel.approved_by, rel.approved_role, rel.auto_check, rel.cleared_taint],
    ["auto_check", "auto_check", { pass: true, files: 1, scan_findings: 0, advice_class: "clean" }, undefined],
  );
  assert.equal(w.events.some(([k]) => k === "release_held"), false);
  assert.equal(w.plane.tell("next"), "next", "the release call itself answered: no note follows");
});

test("tainted_exits release auto_check: what does not pass, a check that fails, an approver's hold and a row kept for approvers go to a person", async (t) => {
  const why = "DefenseClaw flagged what the changes add";
  const failed = await markedWorld(t, { autoCheck: async () => ({ pass: false, why, record: { pass: false, why } }) });
  assert.match(await failed.plane.release("D"), /^awaiting_approval: /);
  assert.equal(failed.asked.length, 1);
  assert.deepEqual(failed.asked[0].ask.auto_check, { pass: false, why }, "the approver is told why it came to them");
  assert.deepEqual(failed.events.find(([k]) => k === "release_held")[1].auto_check, { pass: false, why });
  assert.equal(failed.plane.head("w1").generation, 0);

  const broken = await markedWorld(t, { autoCheck: async () => { throw new Error("boom"); } });
  assert.match(await broken.plane.release("D"), /^awaiting_approval: /);
  assert.deepEqual(broken.asked[0].ask.auto_check, { pass: false, why: "the automatic check failed" });

  let calls = 0;
  const pass = async () => (calls += 1, { pass: true, record: { pass: true } });
  const ruled = await markedWorld(t, { autoCheck: pass, approverRule: () => "approvers" });
  assert.match(await ruled.plane.release("D"), /^awaiting_approval: /);
  assert.equal(calls, 0, "a row that keeps its approvals to approvers is never checked in their place");

  const held = await markedWorld(t, { autoCheck: pass });
  held.plane.holdReleases({ hold_id: "h1", by: "rev", reason: "suspected" });
  assert.match(await held.plane.release("D"), /^awaiting_approval: an approver put this work's releases on hold/);
  assert.equal(calls, 0, "under an approver's hold only an approver decides");
  assert.equal(held.asked[0].ask.auto_check, null);
});

test("a held release the developer approves lands, and the agent is told it was the developer", async (t) => {
  const w = await markedWorld(t);
  await w.plane.release("D");
  const r = w.asked[0].decide({ decision: "approved", approver: "alice", approver_role: "requester", decided_at: 5 });
  assert.equal(r.outcome, "released");
  assert.match(w.plane.tell(""), /\[staging\] the developer alice approved release [0-9a-f-]+: 1 file\(s\) are now the work's head/);
  const rel = w.events.filter(([k]) => k === "release").at(-1)[1];
  assert.deepEqual([rel.approved_by, rel.approved_role], ["alice", "requester"]);
});

test("onApproved runs only once an approved release landed; when it clears the taint, the record and the agent say so", async (t) => {
  const calls = [];
  const w = await markedWorld(t, { onApproved: (e) => (calls.push(e), { cleared: true }) });
  await w.plane.release("D");
  w.asked[0].decide({ decision: "denied", approver: "bob" });
  await w.plane.release("D");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "changed after\n");
  await w.plane.afterCall("D");
  assert.equal(w.asked[1].decide({ decision: "approved", approver: "alice" }).outcome, "approval_stale");
  assert.equal(calls.length, 0, "denied and stale land nothing, and clear nothing");
  w.plane.tell("");

  await w.plane.release("D");
  const ask = w.asked[2].ask;
  const r = w.asked[2].decide({ decision: "approved", approver: "alice", approver_role: "requester" });
  assert.deepEqual([r.outcome, r.cleared_taint], ["released", true]);
  assert.deepEqual([calls.length, calls[0].approval_id, calls[0].digest, calls[0].decided_by, calls[0].decided_role], [1, ask.approval_id, ask.changes.digest, "alice", "requester"]);
  assert.equal(w.events.filter(([k]) => k === "release").at(-1)[1].cleared_taint, true);
  assert.match(w.plane.tell(""), /are now the work's head \(generation 1\)\. That also cleared the session's taint/);

  const quiet = await markedWorld(t, { onApproved: () => { throw new Error("boom"); } });
  await quiet.plane.release("D");
  assert.equal(quiet.asked[0].decide({ decision: "approved", approver: "alice" }).outcome, "released", "a hook that throws does not undo the release");
  assert.equal(quiet.events.filter(([k]) => k === "release").at(-1)[1].cleared_taint, undefined);
});

test("under dev, with no approver, a held release waits for the developer at the door, who approves it only by its digest", async (t) => {
  const cleared = [];
  const w = await markedWorld(t, { approver: false, developerDecides: true, onApproved: (e) => (cleared.push(e.approval_id), { cleared: true }) });
  const text = await w.plane.release("D");
  const id = w.plane.status().stagings[0].id;
  assert.match(text, new RegExp(`^awaiting_approval: .*tell them it waits for their approval \\(session_door\\.mjs project show ${id}, then project approve ${id} DIGEST\\)`));
  assert.equal(w.plane.head("w1").generation, 0);
  assert.equal(w.events.find(([k]) => k === "release_held")[1].approver, "none");

  const shown = w.plane.showRelease(id);
  assert.deepEqual([shown.outcome, shown.files, shown.counts], ["held", ["a.txt"], { added: 0, modified: 1, deleted: 0 }]);
  assert.match(shown.digest, /^sha256:/);
  assert.match(shown.diff, /-a\n\+dev\n/);
  assert.equal(w.plane.decideRelease(id, { decision: "approved", digest: `sha256:${"0".repeat(64)}`, by: "alice" }).outcome, "wrong_digest");
  assert.equal(w.plane.decideRelease(id, { decision: "approved", by: "alice" }).outcome, "wrong_digest", "never without one");
  assert.equal(w.plane.head("w1").generation, 0);

  const r = w.plane.decideRelease(id, { decision: "approved", digest: shown.digest, by: "alice" });
  assert.deepEqual([r.outcome, r.generation, r.cleared_taint], ["released", 1, true]);
  assert.match(r.text, /^the developer alice approved release/);
  assert.deepEqual(cleared, [shown.approval_id]);
  const rel = w.events.filter(([k]) => k === "release").at(-1)[1];
  assert.notEqual(shown.changes_digest, shown.digest);
  assert.deepEqual([rel.approved_by, rel.approved_role, rel.changes_digest], ["alice", "developer", shown.changes_digest]);
  assert.match(w.plane.tell(""), /\[staging\] the developer alice approved release .*now the work's head \(generation 1\)/);
  assert.equal(w.plane.decideRelease(id, { decision: "approved", digest: shown.digest, by: "alice" }).outcome, "not_held", "once");
});

for (const change of ["contributor", "approver rule"]) {
  test(`C2: a door review cannot decide a same-delta replacement after a change of ${change}`, async (t) => {
    const cleared = [];
    let rule = "self";
    const w = await markedWorld(t, {
      leases: { D: DEV, N: DEV }, developerDecides: true, approverRule: () => rule,
      onApproved: (e) => (cleared.push(e.approval_id), { cleared: true }),
    });
    await w.plane.release("D");
    const id = w.asked[0].ask.staging_id;
    const shown = w.plane.showRelease(id);
    if (change === "contributor") {
      w.write("N", "a.txt", "a\n");
      for (const text of ["different\n", "dev\n"]) {
        await w.plane.beforeCall("N");
        w.write("N", "a.txt", text);
        assert.match(await w.plane.afterCall("N"), /committed 1 file/);
      }
    } else rule = "approvers";
    await w.plane.release("D");
    const again = w.plane.showRelease(id);
    assert.notEqual(again.approval_id, shown.approval_id);
    assert.equal(w.asked[0].ask.changes.digest, w.asked[1].ask.changes.digest);
    assert.equal(again.diff, shown.diff);
    for (const decision of change === "contributor" ? ["approved", "denied"] : ["denied", "approved"]) {
      assert.equal(w.plane.decideRelease(id, { decision, digest: shown.digest, by: "dev" }).outcome, "wrong_digest");
    }
    assert.equal(w.plane.head("w1").generation, 0);
    assert.deepEqual(cleared, []);
    assert.notEqual(again.digest, shown.digest);
    assert.equal(w.plane.showRelease(id).approval_id, again.approval_id);
    assert.equal(w.plane.decideRelease(id, { decision: "approved", digest: again.digest, by: "dev" }).outcome, "released");
    assert.deepEqual(cleared, [again.approval_id]);
  });
}

test("a held release is decided only under the taint and approver rule it was asked under; under another it lands nothing and clears nothing", async (t) => {
  const cleared = [];
  let rule = "self";
  const w = await markedWorld(t, { approverRule: () => rule, onApproved: (e) => (cleared.push(e.approval_id), { cleared: true }) });
  await w.plane.release("D");
  assert.equal(w.asked[0].ask.approver_rule, "self", "the approver is told the rule it is asked under");

  w.taint({ taint_id: "t2", generation: 1, reasons: ["web_fetch"] });
  const tainted = w.asked[0].decide({ decision: "approved", approver: "alice", approver_role: "requester" });
  assert.deepEqual([tainted.outcome, tainted.changed], ["decision_stale", "taint"]);
  assert.match(w.plane.tell(""), /the session's taint changed after it was asked \(decision_stale\): nothing was released\. Call release again/);

  await w.plane.release("D");
  assert.equal(w.asked.length, 2, "asked again under the taint as it is now");
  w.taint({ taint_id: "t2", generation: 2, reasons: ["web_fetch", "web_search"] });
  await w.plane.release("D");
  assert.equal(w.asked.length, 3, "more taint since: not the same hold, asked again");
  assert.equal(w.asked[1].decide({ decision: "approved", approver: "alice" }).outcome, "superseded");

  rule = "approvers";
  const ruled = w.asked[2].decide({ decision: "approved", approver: "alice", approver_role: "requester" });
  assert.deepEqual([ruled.outcome, ruled.changed], ["decision_stale", "approver_rule"]);
  assert.equal(w.plane.head("w1").generation, 0);
  assert.deepEqual(cleared, [], "no stale decision cleared the session's taint");

  await w.plane.release("D");
  const { ask, decide } = w.asked[3];
  assert.equal(ask.approver_rule, "approvers");
  assert.equal(decide({ decision: "approved", approver: "bob" }).outcome, "released");
  assert.deepEqual(cleared, [ask.approval_id], "only the decision taken under the taint it clears");
  assert.deepEqual(w.events.filter(([k]) => k === "release_refused").map(([, f]) => f.reason), ["decision_stale", "decision_stale"]);
});

test("under dev the session door gives every file's whole diff of a held release whose overview is clipped", async (t) => {
  const w = world(t, { leases: { D: DEV }, developerDecides: true });
  const lines = (tag) => Array.from({ length: 1200 }, (_, i) => `${tag} line ${i}`).join("\n") + "\n";
  for (const f of ["a.txt", "b.txt", "c.txt"]) w.write("D", f, lines("old"));
  await w.plane.beforeCall("D");
  w.taint({ taint_id: "t1", generation: 1, reasons: ["web_fetch"] });
  for (const f of ["a.txt", "b.txt", "c.txt"]) w.write("D", f, lines(`new ${f}`));
  await w.plane.afterCall("D");
  w.taint(null);
  await w.plane.release("D");
  const id = w.plane.status().stagings[0].id;
  const shown = w.plane.showRelease(id);
  assert.equal(shown.clipped, true);
  assert.doesNotMatch(shown.diff, /\+new c\.txt line 1199/, "the overview leaves the last file out");
  assert.match(shown.text, new RegExp(`clipped: read every file's whole diff with project show ${id} --all \\(or --file PATH\\) before approving`));
  for (const f of shown.files) {
    assert.equal(w.plane.showRelease(id, { file: f }).outcome, "wrong_digest");
    const one = w.plane.showRelease(id, { file: f, digest: shown.digest });
    assert.deepEqual([one.outcome, one.digest, one.file.path, one.file.shown], ["held", shown.digest, f, "whole"], "every line changed: the file as it is now");
    assert.match(one.file.body, new RegExp(`\\+new ${f.replace(".", "\\.")} line 1199\\n`), `${f}: whole`);
  }
  assert.equal(w.plane.showRelease(id, { file: "nope.txt", digest: shown.digest }).outcome, "no_file");
  assert.equal(w.plane.decideRelease(id, { decision: "approved", digest: shown.digest, by: "alice" }).outcome, "released");
});

test("under dev the developer denies a held release at the door; under production the door decides nothing and no approver refuses it", async (t) => {
  const w = await markedWorld(t, { approver: false, developerDecides: true });
  await w.plane.release("D");
  const id = w.plane.status().stagings[0].id;
  assert.equal(w.plane.decideRelease(id, { decision: "denied", by: "alice" }).outcome, "wrong_digest");
  const r = w.plane.decideRelease(id, { decision: "denied", digest: w.plane.showRelease(id).digest, by: "alice" });
  assert.equal(r.outcome, "denied");
  assert.deepEqual([w.plane.status().stagings[0].tainted, w.plane.status().stagings[0].release.state], [true, "denied"], "kept, still marked");
  assert.equal(w.plane.showRelease(id).outcome, "not_held");
  assert.equal(w.plane.showRelease("nope").outcome, "no_staging");

  const prod = await markedWorld(t, { approver: false });
  assert.match(await prod.plane.release("D"), /^release_refused: .*this gateway has none/);
  const pid = prod.plane.status().stagings[0].id;
  assert.equal(prod.plane.showRelease(pid).outcome, "not_dev");
  assert.equal(prod.plane.decideRelease(pid, { decision: "approved", digest: "x", by: "alice" }).outcome, "not_dev");
});

test("under dev with an approver, whoever decides first decides: the other's decision changes nothing", async (t) => {
  const w = await markedWorld(t, { developerDecides: true });
  await w.plane.release("D");
  const id = w.plane.status().stagings[0].id;
  const { ask, decide } = w.asked[0];
  assert.equal(w.plane.decideRelease(id, { decision: "approved", digest: ask.changes.digest, by: "alice" }).outcome, "wrong_digest");
  assert.equal(w.plane.decideRelease(id, { decision: "approved", digest: w.plane.showRelease(id).digest, by: "alice" }).outcome, "released");
  assert.deepEqual(decide({ decision: "denied", approver: "bob" }), { outcome: "released", already: true });
  assert.equal(w.events.filter(([k]) => k === "release_refused").length, 0);
  assert.equal(w.plane.head("w1").generation, 1);

  const v = await markedWorld(t, { developerDecides: true });
  await v.plane.release("D");
  assert.equal(v.asked[0].decide({ decision: "approved", approver: "bob" }).outcome, "released");
  assert.equal(v.plane.decideRelease(v.plane.status().stagings[0].id, { decision: "denied", by: "alice" }).outcome, "not_held");
});

test("a held release that is denied, or whose staging changed after it was shown, lands nothing", async (t) => {
  const w = await markedWorld(t);
  await w.plane.release("D");
  w.asked[0].decide({ decision: "denied", approver: "bob" });
  assert.match(w.plane.tell(""), /the approver bob denied release .*: nothing was released, and the staging is kept/);
  const [s] = w.plane.status().stagings;
  assert.deepEqual([s.tainted, s.release.state, s.files], [true, "denied", ["a.txt"]], "kept, still marked");
  assert.equal(w.events.filter(([k]) => k === "release_refused").at(-1)[1].reason, "denied");

  await w.plane.release("D");
  assert.equal(w.asked.length, 2, "denied: a new release asks again");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "changed after\n");
  await w.plane.afterCall("D");
  assert.equal(w.asked[1].decide({ decision: "approved", approver: "alice" }).outcome, "approval_stale");
  assert.match(w.plane.tell(""), /changed after the approver was shown it \(approval_stale\): nothing was released\. Call release again/);
  assert.equal(w.plane.head("w1").generation, 0);

  await w.plane.release("D");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "and again\n");
  await w.plane.afterCall("D");
  await w.plane.release("D");
  assert.equal(w.asked.length, 4, "changed since: a new approval replaces the pending one");
  assert.equal(w.asked[2].decide({ decision: "approved" }).outcome, "superseded");
  assert.equal(w.plane.head("w1").generation, 0);
  assert.equal(w.asked[3].decide({ decision: "expired" }).outcome, "expired");
  assert.match(w.plane.tell(""), /nobody decided release .* in time/);
});

test("while the session is tainted, an unmarked staging's release goes to the approver too", async (t) => {
  const w = world(t, { leases: { D: DEV }, approver: true });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "clean\n");
  await w.plane.afterCall("D");
  w.taint({ reasons: ["web_fetch"] });
  assert.match(await w.plane.release("D"), /^awaiting_approval: the session read outside content, so this release/);
  assert.equal(w.asked[0].ask.marked, false);
  assert.equal(w.asked[0].decide({ decision: "approved", approver: "alice" }).outcome, "released");
});

test("the developer's release of a marked staging goes to the approver, and the agent is not told", async (t) => {
  const w = await markedWorld(t);
  w.nextTurn();
  w.plane.turnStarted(2);
  const [parked] = w.plane.status().stagings;
  const r = await w.plane.releaseById(parked.id);
  assert.equal(r.outcome, "awaiting_approval");
  assert.match(r.text, /^awaiting_approval:/);
  assert.equal(w.asked[0].ask.by, "developer");
  assert.equal(w.asked[0].decide({ decision: "approved", approver: "alice" }).outcome, "released");
  assert.equal(w.plane.tell("x"), "x");
  assert.equal(w.plane.head("w1").generation, 1);
});

test("a pull's kept files are listed as diverged until the head's version changes", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.plane.kept([{ path: "a.txt", reason: "changed_in_checkout" }]);
  assert.deepEqual([w.plane.status().diverged, w.plane.status().diverged_count], [[{ path: "a.txt", reason: "changed_in_checkout", generation: 0 }], 1]);
  w.write("D", "a.txt", "dev\n");
  await w.plane.afterCall("D");
  await w.plane.release("D");
  assert.equal(w.plane.status().diverged_count, 0);
});

test("a later turn of the session carries on the unreleased staging; only the session's end parks it", async (t) => {
  const w = world(t, { leases: { D: DEV, D2: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "turn one\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  w.nextTurn();
  w.plane.turnStarted(2);
  const [open] = w.plane.status().stagings;
  assert.deepEqual([open.parked, open.open_here, open.turn, open.files], [false, true, 2, ["a.txt"]]);
  w.write("D2", "a.txt", "a\n");
  assert.equal(await w.plane.beforeCall("D2"), null);
  assert.equal(w.read("D2", "a.txt"), "turn one\n", "the next turn's lease starts from the earlier turn's change");
  assert.match(await w.plane.release("D"), /^released: 1 file/);
  assert.deepEqual(w.events.filter(([k]) => k === "park"), []);
  w.write("D2", "a.txt", "turn two\n");
  await w.plane.afterCall("D2");
  w.plane.sessionEnding();
  assert.deepEqual(w.events.filter(([k]) => k === "park").map(([, f]) => [f.reason, f.turn, f.files]), [["session_end", 2, 1]]);
});

test("a later session's first call, and its release with nothing to release, say a staging is parked", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "left\n");
  await w.plane.afterCall("D");
  w.plane.sessionEnding();
  const [parked] = w.plane.status().stagings;

  const next = createStagingPlane({
    stateRoot: w.stateRoot,
    session: "s2",
    workRoot: () => "w1",
    currentTurn: () => 1,
    leaseInfo: (id) => (id === "D" ? DEV : null),
    runApply: async () => ({ ran: true, result: { code: 0 } }),
    authority: ({ fence }) => ({ ok: true, rule: null, digest: fence?.digest }),
  });
  assert.equal(await next.beforeCall("D"), null);
  assert.equal(w.read("D", "a.txt"), "a\n", "a new session starts from the head");
  const told = await next.afterCall("D");
  assert.match(told, new RegExp(`\\[staging\\] an earlier session left staging ${parked.id} unreleased, with 1 file\\(s\\): a\\.txt\\. Call adopt`));
  assert.equal(await next.afterCall("D"), null, "told once");
  assert.match(await next.release("D"), new RegExp(`^nothing_to_release: .* But an earlier session left staging ${parked.id}`));
  assert.match(next.adopt(null, "D"), /^adopted: /);
  assert.match(await next.release("D"), /^released: 1 file/);
});


test("the agent releases and adopts only while its turn's lease is live; the developer releases after the turn, never after the work is revoked", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "dev\n");
  await w.plane.afterCall("D");
  w.retired.add("D");
  const ended = await w.plane.release("D");
  assert.match(ended, /^release_refused: lease_revoked: this turn's lease is no longer live/);
  assert.match(ended, /the developer can release or discard it at the session door/);
  assert.match(await w.plane.release(null), /^release_refused: lease_revoked/, "no turn lease at all");
  assert.match(w.plane.adopt(null, "D"), /^adopt_refused: lease_revoked/);
  assert.equal(w.plane.head("w1").generation, 0, "nothing landed");
  const [open] = w.plane.status().stagings;
  assert.deepEqual(open.files, ["a.txt"], "the staging is kept");

  w.dead.add("w1");
  const stopped = await w.plane.releaseById(open.id);
  assert.deepEqual([stopped.outcome, stopped.not_live], ["lease_revoked", "work"]);
  assert.match(stopped.text, /the work's authority ended .* Discarding it .* is the only way to clear it\.$/);
  w.dead.delete("w1");
  const recovered = await w.plane.releaseById(open.id);
  assert.deepEqual([recovered.outcome, recovered.generation], ["released", 1], "the developer's release needs the work live, not the turn's lease");
  assert.deepEqual(w.events.filter(([k]) => k === "release_refused").map(([, f]) => [f.by, f.reason, f.not_live]), [
    ["agent", "lease_revoked", "turn"],
    ["agent", "lease_revoked", "turn"],
    ["developer", "lease_revoked", "work"],
  ]);
});

test("without a way to check leases, nothing is released or adopted", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "left\n");
  await w.plane.afterCall("D");
  w.plane.sessionEnding();
  const [parked] = w.plane.status().stagings;
  const next = createStagingPlane({
    stateRoot: w.stateRoot,
    session: "s2",
    workRoot: () => "w1",
    currentTurn: () => 1,
    leaseInfo: (id) => (id === "D" ? DEV : null),
    runApply: async () => ({ ran: true, result: { code: 0 } }),
  });
  assert.match(next.adopt(null, "D"), /^adopt_refused: lease_revoked/);
  assert.equal((await next.releaseById(parked.id)).outcome, "lease_revoked");
});

test("the developer's status, release and discard", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  assert.equal(w.plane.status().generation, null);
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "dev\n");
  await w.plane.afterCall("D");
  w.plane.sessionEnding();
  const [parked] = w.plane.status().stagings;
  assert.deepEqual([parked.parked, parked.files, parked.open_here], [true, ["a.txt"], false]);
  assert.equal((await w.plane.releaseById("nope")).outcome, "no_staging");
  const r = await w.plane.releaseById(parked.id);
  assert.deepEqual([r.outcome, r.generation], ["released", 1]);
  assert.equal(w.events.find(([k]) => k === "release")[1].by, "developer");
  assert.equal(w.plane.head("w1").generation, 1);
  assert.equal(w.plane.discard(parked.id).outcome, "discarded");
  assert.deepEqual(w.plane.status().stagings, []);
});

// A world whose staging holds one change to a.txt, committed by D.
async function committedWorld(t, opts = {}) {
  const w = world(t, { leases: { D: DEV }, ...opts });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "dev\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  return w;
}

test("a stopped backup source blocks held publication and adoption, including by a different live turn", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST, N: DEV }, approver: true });
  w.write("T", "a.txt", "base");
  await w.plane.beforeCall("T");
  w.write("T", "a.txt", "local");
  const id = /backup (b[0-9a-z-]+)/.exec(await w.plane.afterCall("T"))[1];
  const dev = { lease_id: "D", label: DEV.label };
  w.dead.add("D");
  assert.match(w.plane.restore(id, dev), /^restore_refused: lease_revoked/);
  w.dead.delete("D");
  assert.match(w.plane.restore(id, dev), /^restored:/);
  w.plane.holdReleases({ hold_id: "h1" });
  assert.match(await w.plane.release("D"), /^awaiting_approval:/);
  w.dead.add("T");
  const result = w.asked[0].decide({ decision: "approved", approver_role: "approver" });
  assert.deepEqual([result.outcome, result.not_live], ["lease_revoked", "source"]);
  w.plane.sessionEnding();
  const [parked] = w.plane.status().stagings;
  assert.match(w.plane.adopt(parked.id, "N"), /^adopt_refused: lease_revoked/);
  assert.equal((await w.plane.releaseById(parked.id)).not_live, "source");
  assert.equal(w.plane.status().stagings[0].parked, true);
  assert.equal(w.plane.head("w1").generation, 0);
});

test("an approval cannot transfer to the same bytes under a new contributor, even in the same row", async (t) => {
  const w = await markedWorld(t, { leases: { D: DEV, N: DEV } });
  await w.plane.release("D");
  w.write("N", "a.txt", "a\n");
  for (const text of ["different\n", "dev\n"]) {
    await w.plane.beforeCall("N");
    w.write("N", "a.txt", text);
    assert.match(await w.plane.afterCall("N"), /committed 1 file/);
  }
  assert.equal(w.asked[0].decide({ decision: "approved", approver_role: "approver" }).outcome, "approval_stale");
  assert.equal(w.plane.head("w1").generation, 0);
});

test("unattributed legacy staging is kept but cannot be released", async (t) => {
  const w = await committedWorld(t);
  const [staging] = w.plane.status().stagings;
  const path = join(`${w.stateRoot}.staging`, "w1", "turns", `${staging.id}.json`);
  const old = JSON.parse(readFileSync(path, "utf8"));
  delete old.committed_by;
  writeFileSync(path, JSON.stringify(old));
  assert.equal((await w.plane.releaseById(staging.id)).not_live, "source");
  assert.equal(w.plane.head("w1").generation, 0);
  assert.deepEqual(w.plane.status().stagings[0].files, ["a.txt"]);
});

test("a hold sends every release to an approver alone; the developer's approval lands nothing", async (t) => {
  const w = await committedWorld(t, { approver: true });
  assert.equal(w.plane.holdReleases({ hold_id: "h1", by: "rev", reason: "suspected exfiltration", approver_uid: 1001, approver_source: "kernel" }).outcome, "held");
  assert.equal(w.plane.holdReleases({ hold_id: "h2", by: "other" }).outcome, "already_held");
  assert.deepEqual(w.events.filter(([k]) => k === "hold").map(([, f]) => f), [
    { hold_id: "h1", by: "rev", approver_uid: 1001, approver_source: "kernel", reason: "suspected exfiltration" },
  ]);
  assert.deepEqual(w.plane.status().hold, { hold_id: "h1", by: "rev", at: w.plane.status().hold.at }, "the door sees who, not why");

  const text = await w.plane.release("D");
  assert.match(text, /^awaiting_approval: an approver put this work's releases on hold, so this release of 1 file\(s\) waits for an approver \(approval [0-9a-f-]+\), who is shown its changes\. .*tell them it waits for an approver\./);
  const { ask, decide } = w.asked[0];
  assert.deepEqual([ask.held, ask.marked], [true, false]);
  assert.equal(w.events.find(([k]) => k === "release_held")[1].hold_id, "h1");

  assert.equal(decide({ decision: "approved", approver: "dev", approver_role: "requester", decided_at: 5 }).outcome, "held");
  assert.match(w.plane.tell(""), /the developer dev approved release [0-9a-f-]+, but this work's releases are on hold.*\(held\): nothing was released, and the staging is kept/);
  assert.equal(w.plane.head("w1").generation, 0);
  assert.equal(w.events.filter(([k]) => k === "release_refused").at(-1)[1].reason, "held");

  await w.plane.release("D");
  assert.equal(w.asked.length, 2, "decided: a new release asks again");
  assert.equal(w.asked[1].decide({ decision: "approved", approver: "alice", approver_role: "approver", decided_at: 6 }).outcome, "released");
  assert.equal(w.plane.head("w1").generation, 1);
});

test("a release asked before a hold lands nothing, and asking again goes under the hold", async (t) => {
  const w = await markedWorld(t);
  await w.plane.release("D");
  assert.equal(w.asked[0].ask.held, false);
  w.plane.holdReleases({ hold_id: "h1", by: "rev", reason: "suspected" });
  assert.equal(w.asked[0].decide({ decision: "approved", approver: "alice", approver_role: "approver" }).outcome, "held");
  assert.equal(w.plane.head("w1").generation, 0);

  // The same changes asked again: a new approval, under the hold, not the one asked before it.
  await w.plane.release("D");
  await w.plane.release("D");
  assert.equal(w.asked.length, 2);
  assert.equal(w.asked[1].ask.held, true);
  assert.equal(w.asked[1].decide({ decision: "approved", approver: "alice", approver_role: "approver" }).outcome, "released");
  assert.equal(w.plane.head("w1").generation, 1);
});

test("a pending approval asked before a hold is superseded when the release is asked again under it", async (t) => {
  const w = await markedWorld(t);
  await w.plane.release("D");
  w.plane.holdReleases({ hold_id: "h1", by: "rev", reason: "suspected" });
  await w.plane.release("D");
  assert.equal(w.asked.length, 2);
  assert.equal(w.asked[0].decide({ decision: "approved", approver: "alice", approver_role: "approver" }).outcome, "superseded");
  assert.equal(w.plane.head("w1").generation, 0);
});

test("lifting a hold lands nothing; what waits keeps waiting, and later releases are decided as before", async (t) => {
  const w = await committedWorld(t, { approver: true });
  w.plane.holdReleases({ hold_id: "h1", by: "rev", reason: "suspected" });
  await w.plane.release("D");
  assert.equal(w.plane.unholdReleases({ by: "rev", reason: "checked, it is fine" }).outcome, "unheld");
  assert.equal(w.plane.unholdReleases({ by: "rev" }).outcome, "not_held");
  assert.deepEqual(w.events.filter(([k]) => k === "unhold").map(([, f]) => [f.hold_id, f.by, f.held_by, f.reason]), [["h1", "rev", "rev", "checked, it is fine"]]);
  assert.equal(w.plane.head("w1").generation, 0, "lifting it lands nothing by itself");
  assert.equal(w.plane.status().stagings[0].release.state, "pending");
  assert.equal(w.plane.status().hold, null);
  assert.match(await w.plane.release("D"), /^released: 1 file/);
  assert.equal(w.asked[0].decide({ decision: "approved", approver: "alice", approver_role: "approver" }).outcome, "nothing_to_release");
  assert.equal(w.plane.head("w1").generation, 1);
});

test("under dev, a release held by an approver's hold is not the developer's to decide at the session door", async (t) => {
  const w = await committedWorld(t, { approver: true, developerDecides: true });
  w.plane.holdReleases({ hold_id: "h1", by: "rev", reason: "suspected" });
  const text = await w.plane.release("D");
  assert.match(text, /waits for an approver .*tell them it waits for an approver\./);
  assert.doesNotMatch(text, /session_door/);
  const [s] = w.plane.status().stagings;
  assert.deepEqual(w.plane.showRelease(s.id), { outcome: "approver_hold", hold_id: "h1" });
  const digest = w.asked[0].ask.changes.digest;
  assert.equal(w.plane.decideRelease(s.id, { decision: "approved", digest, by: "dev" }).outcome, "approver_hold");
  assert.equal(w.plane.head("w1").generation, 0);
  assert.equal(w.asked[0].decide({ decision: "approved", approver: "alice", approver_role: "approver" }).outcome, "released");
});

test("under dev, an approver's hold with no approver service to ask is refused, not left to the door", async (t) => {
  const w = await committedWorld(t, { developerDecides: true });
  w.plane.holdReleases({ hold_id: "h1", by: "rev" });
  assert.match(await w.plane.release("D"), /^release_refused: an approver put this work's releases on hold, so this release needs an approver/);
  assert.equal(w.plane.head("w1").generation, 0);
});

test("a lease is brought up to another lease's work only once it depends on it, with the commits of that lease it receives", async (t) => {
  const seen = [];
  const w = await committedWorld(t, {
    leases: { D: DEV, T: TEST },
    depend: ({ lease_id, sources }) => {
      seen.push([lease_id, sources, w.read(lease_id, "a.txt")]);
      return { ok: true };
    },
  });
  const commit = w.events.find(([k]) => k === "commit")[1].commit_id;
  w.write("T", "a.txt", "a\n");
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.deepEqual(seen, [["T", [{ lease_id: "D", commits: [commit] }], "a\n"]], "recorded while T's copy held none of D's work");
  assert.equal(w.read("T", "a.txt"), "dev\n");
  assert.deepEqual(w.events.filter(([k, f]) => k === "bring_up" && f.lease_id === "T").map(([, f]) => f.depends_on), [["D"]]);
  assert.equal(await w.plane.beforeCall("D"), null);
  assert.equal(seen.length, 1, "a lease's own work makes no dependency");
});

test("a bring-up past the dependency limit says so, and names no lease as stopped", async (t) => {
  const w = await committedWorld(t, { leases: { D: DEV, T: TEST }, depend: () => ({ ok: false, reason: "dependency_limit", dependency: null }) });
  const out = await w.plane.beforeCall("T");
  assert.deepEqual([out.refused, out.dependency], ["staging_not_brought_up", undefined]);
  assert.match(out.why, /links more than 1024 leases.*AXIS_NEW_WORK/);
});

test("a bring-up to a stopped lease's work is refused before any of it is written, until the developer discards that staging", async (t) => {
  const w = await committedWorld(t, { leases: { D: DEV, T: TEST, R: READ } });
  w.write("T", "a.txt", "a\n");
  w.write("R", "a.txt", "a\n");
  w.stopped.add("D");
  for (const id of ["T", "R"]) {
    const out = await w.plane.beforeCall(id);
    assert.deepEqual([out?.refused, out?.dependency], ["dependency_not_active", "D"], id);
    assert.match(out.why, /holds work of lease D, which was stopped/);
    assert.equal(w.read(id, "a.txt"), "a\n", `${id}: none of D's work reached it`);
  }
  assert.deepEqual(
    w.events.filter(([k, f]) => k === "bring_up" && f.refused).map(([, f]) => [f.lease_id, f.refused, f.dependency]),
    [["T", "dependency_not_active", "D"], ["R", "dependency_not_active", "D"]],
  );
  const [staging] = w.plane.status().stagings;
  assert.equal(w.plane.discard(staging.id).outcome, "discarded");
  assert.equal(await w.plane.beforeCall("T"), null, "a new staging holds nothing of D's");
  assert.equal(w.read("T", "a.txt"), "a\n");
});

test("a bring-up whose dependency cannot be recorded is refused, and so is one to a change that names no lease", async (t) => {
  const writers = [
    ["no writer", () => undefined, "no_dependency_writer"],
    ["the store is unavailable", () => ({ ok: false, reason: "store_unavailable" }), "store_unavailable"],
    ["the writer throws", () => assert.fail("broker gone"), "no_dependency_writer"],
  ];
  for (const [name, depend, reason] of writers) {
    const w = await committedWorld(t, { leases: { D: DEV, T: TEST }, depend });
    w.write("T", "a.txt", "a\n");
    const out = await w.plane.beforeCall("T");
    assert.equal(out?.refused, "staging_not_brought_up", name);
    assert.match(out.why, new RegExp(`could not be recorded \\(${reason}\\)`), name);
    assert.equal(w.read("T", "a.txt"), "a\n", `${name}: none of D's work reached T`);
  }
  const w = await committedWorld(t, { leases: { D: DEV, T: TEST } });
  const [staging] = w.plane.status().stagings;
  const path = join(`${w.stateRoot}.staging`, "w1", "turns", `${staging.id}.json`);
  const old = JSON.parse(readFileSync(path, "utf8"));
  delete old.committed_by;
  writeFileSync(path, JSON.stringify(old));
  w.write("T", "a.txt", "a\n");
  const out = await w.plane.beforeCall("T");
  assert.match(out?.why ?? "", /a change in the staging names no lease that made it/);
  assert.deepEqual(w.depends, [], "nothing recorded");
  assert.equal(w.read("T", "a.txt"), "a\n");
});
