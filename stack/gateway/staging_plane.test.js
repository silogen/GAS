// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { createStagingPlane } from "./staging_plane.js";

function world(t, { leases = {}, live = new Set(), dead = new Set(), sync = () => ({ ok: true }), apply = async () => ({ ran: true, result: { code: 0 } }) } = {}) {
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
  const applied = [];
  let tainted = null;
  let turn = 1;
  const executor = {
    holds: (id) => live.has(id),
    fresh: (id) => !live.has(id),
    syncLease: async (id) => sync(id),
    release: async (id, opts) => {
      released.push([id, opts.reason]);
      live.delete(id);
    },
  };
  const plane = createStagingPlane({
    stateRoot,
    session: "s1",
    workRoot: () => "w1",
    currentTurn: () => turn,
    executor,
    leaseInfo: (id) => leases[id] ?? null,
    taint: () => tainted,
    runApply: async (id, spec) => {
      applied.push([id, spec]);
      return apply(id, spec);
    },
    leaseLive: (id) => !dead.has(id),
    record: (kind, fields) => events.push([kind, fields]),
  });
  return {
    plane,
    dead,
    stateRoot,
    write,
    read: (lease, rel) => (existsSync(join(stateRoot, lease, rel)) ? readFileSync(join(stateRoot, lease, rel), "utf8") : null),
    events,
    released,
    applied,
    live,
    taint: (t) => (tainted = t),
    nextTurn: () => (turn += 1),
  };
}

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
  assert.equal(await w.plane.afterCall("T"), null);
  w.write("D", "a.txt", "dev\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  assert.equal(await w.plane.beforeCall("T"), null);
  assert.equal(w.read("T", "a.txt"), "dev\n", "the staging's version replaces the local one it changed");
  assert.deepEqual(w.events.filter(([k]) => k === "bring_up").map(([, f]) => [f.lease_id, f.via, f.writes]), [["T", "host", 1]]);
});

test("an unnamed call that changed the work's files on a local lease is told they are not kept, and under which row to make them", async (t) => {
  const w = world(t, { leases: { D: DEV, T: TEST } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("T", "a.txt", "a\n");
  await w.plane.beforeCall("T");
  w.write("T", "new.txt", "scratch\n");
  assert.equal(await w.plane.afterCall("T", { unnamed: true, publish: ["Development"] }), null, "a file the work does not hold is the call's own output");
  w.write("T", "a.txt", "fixed with sed\n");
  assert.equal(await w.plane.afterCall("T"), null, "a call that named its row chose it");
  assert.equal(
    await w.plane.afterCall("T", { unnamed: true, publish: ["Development"] }),
    "\n[staging] GAS ran this under Testing, a local row, and it changed 1 file(s) of the work: a.txt. " +
      'A local row\'s changes stay in its own copy and never reach the developer. To keep them, make them again with authority "Development".\n',
  );
  assert.match(await w.plane.afterCall("T", { unnamed: true, publish: [] }), /This turn holds no publish row, so they cannot reach the developer from this turn/);
  assert.equal(await w.plane.afterCall("D", { unnamed: true, publish: ["Development"] }), null, "a publish lease's call commits or says why");
  assert.deepEqual(w.events.filter(([k]) => k === "commit"), [], "nothing of the local lease committed");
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

test("release is refused while the session is tainted, and a staging changed under taint stays refused", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.taint({ reasons: ["web_fetch"] });
  w.write("D", "a.txt", "dev\n");
  assert.match(await w.plane.afterCall("D"), /committed 1 file/);
  const agent = w.plane.release("D");
  assert.match(agent, /^release_refused: the session read outside content/);
  assert.match(agent, /no release lands, the agent's or at the session door\. An approver's clear of the taint lifts that .* Do not call release again unless the developer says the taint was cleared/);
  const [{ id }] = w.plane.status().stagings;
  const door = w.plane.releaseById(id);
  assert.equal(door.outcome, "session_tainted");
  assert.doesNotMatch(door.text, /Do not call release/, "the developer is not told what the agent is");
  w.taint(null);
  const after = w.plane.release("D");
  assert.match(after, /^release_refused: this staging was changed after the session read outside content/);
  assert.match(after, /no release of this staging can land, the agent's or at the session door\. Do not call release again/);
  assert.match(w.plane.releaseById(id).text, /Discarding it \(session_door\.mjs project discard ID\) is the only way to clear it\.$/);
  assert.deepEqual(w.events.filter(([k]) => k === "release_refused").map(([, f]) => [f.reason, f.by]), [
    ["session_tainted", "agent"],
    ["session_tainted", "developer"],
    ["tainted", "agent"],
    ["tainted", "developer"],
  ]);
  assert.equal(w.events.find(([k]) => k === "commit")[1].tainted, true);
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
  assert.match(w.plane.release("D"), /^released: 1 file/);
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
    leaseLive: () => true,
  });
  assert.equal(await next.beforeCall("D"), null);
  assert.equal(w.read("D", "a.txt"), "a\n", "a new session starts from the head");
  const told = await next.afterCall("D");
  assert.match(told, new RegExp(`\\[staging\\] an earlier session left staging ${parked.id} unreleased, with 1 file\\(s\\): a\\.txt\\. Call adopt`));
  assert.equal(await next.afterCall("D"), null, "told once");
  assert.match(next.release("D"), new RegExp(`^nothing_to_release: .* But an earlier session left staging ${parked.id}`));
  assert.match(next.adopt(null, "D"), /^adopted: /);
  assert.match(next.release("D"), /^released: 1 file/);
});

test("the agent releases and adopts only while its turn's lease is live; the developer releases after the turn, never after the work is revoked", async (t) => {
  const w = world(t, { leases: { D: DEV } });
  w.write("D", "a.txt", "a\n");
  await w.plane.beforeCall("D");
  w.write("D", "a.txt", "dev\n");
  await w.plane.afterCall("D");
  w.dead.add("D");
  const ended = w.plane.release("D");
  assert.match(ended, /^release_refused: lease_revoked: this turn's lease is no longer live/);
  assert.match(ended, /the developer can release or discard it at the session door/);
  assert.match(w.plane.release(null), /^release_refused: lease_revoked/, "no turn lease at all");
  assert.match(w.plane.adopt(null, "D"), /^adopt_refused: lease_revoked/);
  assert.equal(w.plane.head("w1").generation, 0, "nothing landed");
  const [open] = w.plane.status().stagings;
  assert.deepEqual(open.files, ["a.txt"], "the staging is kept");

  w.dead.add("w1");
  const stopped = w.plane.releaseById(open.id);
  assert.deepEqual([stopped.outcome, stopped.not_live], ["lease_revoked", "work"]);
  assert.match(stopped.text, /the work's authority ended .* Discarding it .* is the only way to clear it\.$/);
  w.dead.delete("w1");
  const recovered = w.plane.releaseById(open.id);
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
  assert.equal(next.releaseById(parked.id).outcome, "lease_revoked");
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
  assert.equal(w.plane.releaseById("nope").outcome, "no_staging");
  const r = w.plane.releaseById(parked.id);
  assert.deepEqual([r.outcome, r.generation], ["released", 1]);
  assert.equal(w.events.find(([k]) => k === "release")[1].by, "developer");
  assert.equal(w.plane.head("w1").generation, 1);
  assert.equal(w.plane.discard(parked.id).outcome, "discarded");
  assert.deepEqual(w.plane.status().stagings, []);
});
