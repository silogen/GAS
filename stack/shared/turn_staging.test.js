// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import { changedPaths, createStagingStore, gitignoreFor, safeTarget, scanSelected, selected } from "./turn_staging.js";

// These store tests model a live writer except where the guard is under test.
const authorizedStore = (root) => {
  const store = createStagingStore({ root, work: "w1" });
  return { ...store, release: (id, opts) => store.release(id, { authorize: () => ({ ok: true }), ...opts }) };
};

function world(t) {
  const dir = mkdtempSync(join(tmpdir(), "gas-staging-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const lease = (name, files = {}) => {
    const d = join(dir, "state", name);
    mkdirSync(d, { recursive: true });
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(d, rel)), { recursive: true });
      writeFileSync(join(d, rel), text);
    }
    return d;
  };
  const store = authorizedStore(join(dir, "state.staging"));
  return { dir, lease, store };
}

const write = (d, rel, text) => {
  mkdirSync(dirname(join(d, rel)), { recursive: true });
  writeFileSync(join(d, rel), text);
};

/** What a pull of `generation` (the head's, by default) reads at `rel`, or null. */
const headText = (store, rel, generation = store.head().generation) => {
  const f = store.generationFiles(generation)?.[rel];
  return f ? readFileSync(store.objectPath(f.sha256), "utf8") : null;
};

test("selected: work files only, never the lease's own outputs, credentials or .gas-* names", () => {
  for (const rel of ["src/a.js", "README.md", "build.gradle", "docs/build/x.md"]) assert.equal(selected(rel), true, rel);
  for (const rel of [
    "inbox/x", "tmp/y", ".axis-tmp/z", "node_modules/p/index.js", "a/node_modules/p.js", ".venv/bin/python",
    ".venv-test/lib/x.py", "pkg/__pycache__/m.pyc", "build/out.o", "dist/app.js", ".gas-backup/f", "src/.gas-x/y",
    ".env", ".ssh/id_rsa", "key.pem", ".git/config",
  ]) {
    assert.equal(selected(rel), false, rel);
  }
  assert.equal(selected("node_modules", true), false);
  assert.equal(selected(".git", true), false);
  assert.equal(selected("src", true), true);
});

test("without a .gitignore, build output at any depth stays out; with one, it decides instead", () => {
  const none = gitignoreFor(null);
  for (const rel of ["target/debug/app", "crates/c/target/x", ".next/cache/a", "app/.gradle/b", "coverage/lcov.info", "pkg/build/o", "web/dist/app.js"]) {
    assert.equal(selected(rel, false, none), false, rel);
  }
  assert.equal(selected("src/main.rs", false, none), true);
  const own = gitignoreFor("*.log\n");
  assert.equal(selected("crates/c/target/x", false, own), true, "the work's .gitignore says what its build output is");
  assert.equal(selected("a.log", false, own), false);
  assert.equal(selected(".env", false, gitignoreFor("!.env\n")), false, "a .gitignore never takes back a credential");
  assert.equal(selected("node_modules/x.js", false, gitignoreFor("!node_modules/\n")), false);
});

test("the head leaves out what the work's .gitignore does; a lease's edit of it counts once released, and held paths stay", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { ".gitignore": "target/\n*.log\n", "src/a.rs": "a\n", "target/app": "bin\n", "run.log": "x\n", "keep/x.log.txt": "k\n" });
  const head = store.initHead(l1);
  assert.deepEqual(Object.keys(head.files).sort(), [".gitignore", "keep/x.log.txt", "src/a.rs"]);

  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1, new Map(), store.ignore());
  write(l1, "target/app", "bin2\n");
  write(l1, "new.log", "y\n");
  write(l1, "src/a.rs", "a2\n");
  write(l1, ".gitignore", "target/\n*.log\nsrc/\n");
  const after = await scanSelected(l1, new Map(), store.ignore());
  assert.deepEqual(changedPaths(have, after), [".gitignore", "src/a.rs"], "the lease's own .gitignore edit does not hide src/ yet");
  store.commit(st.id, { lease: "l1", dir: l1, have, now: after });
  assert.equal(store.release(st.id).outcome, "released");

  write(l1, "src/b.rs", "b\n");
  const later = await scanSelected(l1, new Map(), store.ignore());
  assert.equal(later["src/a.rs"]?.sha256 !== undefined, true, "a file the head holds stays in");
  assert.equal(later["src/b.rs"], undefined, "a new one under src/ is left out once that .gitignore is the head's");
});

test("a path the developer brought in stays on the first head whatever the .gitignore says, and stays in later scans", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { ".gitignore": "*.log\ntarget/\n", "samples/sample.log": "tracked\n", "target/fixture.bin": "f\n", "src/a.rs": "a\n", "node_modules/x.js": "m\n" });
  write(l1, "run.log", "made since\n");
  const head = store.initHead(l1, { held: [".gitignore", "samples/sample.log", "target/fixture.bin", "src/a.rs", "node_modules/x.js"] });
  assert.deepEqual(
    Object.keys(head.files).sort(),
    [".gitignore", "samples/sample.log", "src/a.rs", "target/fixture.bin"],
    "brought in: kept; made since: left out; a fixed exclusion stays one",
  );
  write(l1, "samples/other.log", "new\n");
  const scan = await scanSelected(l1, new Map(), store.ignore());
  assert.ok(scan["samples/sample.log"] && scan["target/fixture.bin"], "the head's own files are never ignored");
  assert.equal(scan["samples/other.log"], undefined, "a new matching file is");
});

test("a rescan sees an edit whose mtime was set back, the same size", async (t) => {
  const { lease } = world(t);
  const l1 = lease("l1", { "a.txt": "one\n" });
  const old = 1_700_000_000;
  utimesSync(join(l1, "a.txt"), old, old);
  const cache = new Map();
  const before = await scanSelected(l1, cache);
  const was = statSync(join(l1, "a.txt"));
  await new Promise((r) => setTimeout(r, 20));
  write(l1, "a.txt", "two\n");
  utimesSync(join(l1, "a.txt"), old, old);
  const now = statSync(join(l1, "a.txt"));
  assert.deepEqual([now.size, now.mtimeMs, now.ino], [was.size, was.mtimeMs, was.ino], "only the content differs");
  assert.deepEqual(changedPaths(before, await scanSelected(l1, cache)), ["a.txt"]);
});

test("a rescan sees a file made executable, and nothing else changed", { skip: process.platform === "win32" && "no exec bit here" }, async (t) => {
  const { lease } = world(t);
  const l1 = lease("l1", { "run.sh": "echo hi\n" });
  const cache = new Map();
  const before = await scanSelected(l1, cache);
  chmodSync(join(l1, "run.sh"), 0o755);
  const after = await scanSelected(l1, cache);
  assert.deepEqual(changedPaths(before, after), ["run.sh"]);
  assert.equal(after["run.sh"].exec, true);
});

test("head from a lease's copy, staging from the head, commit, then release moves the generation", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "one\n", "src/b.js": "b\n", "node_modules/x.js": "dep\n" });
  const head = store.initHead(l1);
  assert.equal(head.generation, 0);
  assert.deepEqual(Object.keys(head.files).sort(), ["a.txt", "src/b.js"]);
  assert.equal(headText(store, "a.txt"), "one\n");

  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  assert.deepEqual(changedPaths(have, st.files), []);
  write(l1, "a.txt", "two\n");
  write(l1, "src/c.js", "c\n");
  rmSync(join(l1, "src/b.js"));
  const after = await scanSelected(l1);
  const c = store.commit(st.id, { lease: "l1", dir: l1, have, now: after });
  assert.deepEqual(c.committed, ["a.txt", "src/b.js", "src/c.js"]);
  assert.deepEqual(store.changes(store.get(st.id)), ["a.txt", "src/b.js", "src/c.js"]);
  assert.deepEqual(store.tracked("l1", st.id).files, after);

  const r = store.release(st.id);
  assert.equal(r.outcome, "released");
  assert.equal(r.generation, 1);
  assert.equal(store.head().generation, 1);
  assert.equal(headText(store, "a.txt"), "two\n");
  assert.equal(headText(store, "src/b.js"), null);
  assert.equal(store.release(st.id).outcome, "nothing_to_release");

  assert.deepEqual(Object.keys(store.generationFiles(0)).sort(), ["a.txt", "src/b.js"], "each generation's manifest is kept");
  assert.deepEqual(store.generationFiles(0), head.files);
  assert.deepEqual(Object.keys(store.generationFiles(1)).sort(), ["a.txt", "src/c.js"]);
  assert.deepEqual([store.generationFiles(2), store.generationFiles(-1), store.generationFiles("0")], [null, null, null]);
});

test("a release's authority runs under the work's lock on the staging it publishes; a refusal publishes nothing", async (t) => {
  const { dir, lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "first\n");
  store.commit(st.id, { lease: "l1", row: "Development", dir: l1, have, now: await scanSelected(l1) });
  const l2 = lease("l2", { "a.txt": "first\n" });
  const have2 = await scanSelected(l2);
  write(l2, "b.txt", "late\n");
  store.commit(st.id, { lease: "l2", row: "Development", dir: l2, have: have2, now: await scanSelected(l2) });

  const seen = [];
  const refused = store.release(st.id, {
    authorize: ({ state }) => {
      seen.push({ locked: existsSync(join(dir, "state.staging", "w1", "lock")), by: store.stagedBy(state) });
      return { outcome: "lease_revoked", not_live: "agent", revoked: ["l2"] };
    },
  });
  assert.deepEqual(seen, [{
    locked: true,
    by: { sources: [{ lease_id: "l1", row: "Development" }, { lease_id: "l2", row: "Development" }], unattributed: [] },
  }], "it saw the second commit too");
  assert.deepEqual([refused.outcome, refused.not_live, refused.revoked, refused.files], ["lease_revoked", "agent", ["l2"], ["a.txt", "b.txt"]]);
  assert.equal(store.head().generation, 0, "nothing was published");
  assert.equal(store.release(st.id, { authorize: () => ({ ok: true }) }).outcome, "released");
});

test("an authority that allows the review, then refuses the publication, publishes nothing", async (t) => {
  const { dir, lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "later\n");
  store.commit(st.id, { lease: "l1", row: "Development", dir: l1, have, now: await scanSelected(l1) });
  const seen = [];
  const authorize = ({ state, next }) => {
    seen.push({ locked: existsSync(join(dir, "state.staging", "w1", "lock")), files: store.changes(state), publishing: next !== null });
    return next === null ? { ok: true } : { outcome: "lease_revoked", not_live: "agent", revoked: ["l1"] };
  };
  assert.equal(store.release(st.id, { taint: { taint_id: "t1" }, authorize }).outcome, "needs_approval");
  const refused = store.release(st.id, { approved: store.releaseChanges(store.get(st.id)), authorize });
  assert.deepEqual(seen, [
    { locked: true, files: ["a.txt"], publishing: false },
    { locked: true, files: ["a.txt"], publishing: true },
  ]);
  assert.deepEqual([refused.outcome, refused.not_live, refused.revoked], ["lease_revoked", "agent", ["l1"]]);
  assert.equal(store.head().generation, 0, "the second read is the one immediately before the head moves");
});

test("a restore's change is attributed to the restoring lease and to the lease whose backup it was", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  write(l1, "a.txt", "kept\n");
  const b = store.backupLease(st.id, { lease: "local1", row: "Testing", dir: l1, paths: ["a.txt"] });
  store.restore(st.id, b.id, { lease: "dev", row: "Development" });
  assert.deepEqual(store.stagedBy(store.get(st.id)), {
    sources: [{ lease_id: "dev", row: "Development" }, { lease_id: "local1", row: "Testing" }],
    unattributed: [],
  });
});

test("a commit over a path the staging changed since the lease's copy is refused whole, and its versions are kept", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "one\n", "b.txt": "b\n" });
  const l2 = lease("l2", { "a.txt": "one\n", "b.txt": "b\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have1 = await scanSelected(l1);
  const have2 = await scanSelected(l2);
  write(l1, "a.txt", "from l1\n");
  assert.deepEqual(store.commit(st.id, { lease: "l1", dir: l1, have: have1, now: await scanSelected(l1) }).committed, ["a.txt"]);
  write(l2, "a.txt", "from l2\n");
  write(l2, "b.txt", "b2\n");
  const refused = store.commit(st.id, { lease: "l2", dir: l2, have: have2, now: await scanSelected(l2) });
  assert.deepEqual(refused.refused, ["a.txt"]);
  assert.equal(refused.reason, "changed_in_staging");
  assert.match(refused.saved, /^b/);
  const kept = store.getBackup(refused.saved);
  assert.equal(kept.kind, "refused_commit");
  assert.equal(kept.lease_id, "l2");
  assert.deepEqual(Object.keys(kept.files).sort(), ["a.txt", "b.txt"]);
  assert.equal(readFileSync(store.objectPath(kept.files["a.txt"].sha256), "utf8"), "from l2\n");
  assert.equal(readFileSync(store.objectPath(kept.base["a.txt"].sha256), "utf8"), "from l1\n");
  const s = store.get(st.id);
  assert.equal(readFileSync(store.objectPath(s.files["a.txt"].sha256), "utf8"), "from l1\n");
  assert.deepEqual(store.changes(s), ["a.txt"]);
  // The same change as the staging's is no conflict.
  write(l2, "a.txt", "from l1\n");
  assert.deepEqual(store.commit(st.id, { lease: "l2", dir: l2, have: have2, now: await scanSelected(l2) }).committed, ["a.txt", "b.txt"]);
});

test("undo: a local lease's changes to the staging's files are written back and kept; its own new files stay", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "b.txt": "b\n", "c.txt": "c\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "local edit\n");
  rmSync(join(l1, "b.txt"));
  write(l1, "coverage/out.json", "{}\n");
  const after = await scanSelected(l1);
  const plan = store.undoPlan(have, after);
  assert.deepEqual(plan.writes.map((w) => w.path), ["a.txt", "b.txt"]);
  assert.deepEqual(plan.deletes, []);

  const b = store.backupLease(st.id, { lease: "l1", dir: l1, paths: plan.writes.map((w) => w.path) });
  assert.equal(b.kind, "undo");
  assert.equal(readFileSync(store.objectPath(b.files["a.txt"].sha256), "utf8"), "local edit\n");
  assert.equal(b.files["b.txt"], null);
  assert.equal(b.tainted, null);
  store.applyTo(l1, plan);
  assert.equal(readFileSync(join(l1, "a.txt"), "utf8"), "a\n");
  assert.equal(readFileSync(join(l1, "b.txt"), "utf8"), "b\n");
  assert.equal(readFileSync(join(l1, "coverage/out.json"), "utf8"), "{}\n");
  assert.deepEqual(changedPaths(have, await scanSelected(l1)), ["coverage/out.json"]);
  assert.deepEqual(store.backups().map((x) => x.id), [b.id]);
  assert.equal(store.getBackup("../x"), null);
});

test("restore: a backup's versions into the staging where it still holds them, carrying the backup's taint", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "b.txt": "b\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "kept\n");
  rmSync(join(l1, "b.txt"));
  const b = store.backupLease(st.id, { lease: "l1", dir: l1, paths: ["a.txt", "b.txt"] });
  store.applyTo(l1, store.undoPlan(have, await scanSelected(l1)));

  const r = store.restore(st.id, b.id, { lease: "dev" });
  assert.deepEqual(r.restored, ["a.txt", "b.txt"]);
  assert.equal(r.tainted, false);
  const s = store.get(st.id);
  assert.equal(readFileSync(store.objectPath(s.files["a.txt"].sha256), "utf8"), "kept\n");
  assert.equal(s.files["b.txt"], undefined);
  assert.deepEqual(store.restore(st.id, b.id, { lease: "dev" }).restored, []);
  assert.equal(store.restore(st.id, "bnone", { lease: "dev" }).refused, "no_backup");

  // A path the staging changed since, to something else, refuses the whole restore.
  const st2 = store.open({ session: "s", turn: 2 });
  const l2 = lease("l2", { "a.txt": "a\n", "b.txt": "b\n" });
  const have2 = await scanSelected(l2);
  write(l2, "a.txt", "other\n");
  store.commit(st2.id, { lease: "l2", dir: l2, have: have2, now: await scanSelected(l2) });
  const moved = store.restore(st2.id, b.id, { lease: "dev" });
  assert.equal(moved.refused, "changed_in_staging");
  assert.deepEqual(moved.files, ["a.txt"]);
  assert.equal(readFileSync(store.objectPath(store.get(st2.id).files["a.txt"].sha256), "utf8"), "other\n");

  // A backup taken under taint marks the staging it is restored into.
  const st3 = store.open({ session: "s", turn: 3 });
  const l3 = lease("l3", { "a.txt": "a\n", "b.txt": "b\n" });
  write(l3, "a.txt", "tainted edit\n");
  const tb = store.backupLease(st3.id, { lease: "l3", dir: l3, paths: ["a.txt"], taint: { reason: "web_fetch" } });
  assert.deepEqual(tb.tainted, { reason: "web_fetch" });
  const tr = store.restore(st3.id, tb.id, { lease: "dev" });
  assert.equal(tr.tainted, true);
  assert.match(tr.commit_id, /^c/);
  assert.deepEqual(tr.replaced, [{ path: "a.txt", commit: null }]);
  assert.equal(store.get(st3.id).wrote["a.txt"], tr.commit_id);
  assert.equal(store.release(st3.id).outcome, "needs_approval");
  store.park(st3.id);
  assert.equal(store.restore(st3.id, tb.id, { lease: "dev" }).refused, "no_staging");
});

test("a staging keeps the catalog rows that committed into it, a restored backup's own row too", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "b.txt": "b\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  assert.deepEqual(st.rows, undefined);
  const have = await scanSelected(l1);
  write(l1, "a.txt", "from Development\n");
  store.commit(st.id, { lease: "l1", row: "Development", dir: l1, have, now: await scanSelected(l1) });
  assert.deepEqual(store.get(st.id).rows, ["Development"]);

  const l2 = lease("l2", { "a.txt": "a\n", "b.txt": "b\n" });
  const have2 = await scanSelected(l2);
  write(l2, "a.txt", "from Release\n");
  const refused = store.commit(st.id, { lease: "l2", row: "Release", dir: l2, have: have2, now: await scanSelected(l2) });
  assert.equal(refused.reason, "changed_in_staging");
  assert.deepEqual(store.get(st.id).rows, ["Development"], "a refused commit adds no row");
  assert.equal(store.getBackup(refused.saved).row, "Release");

  write(l2, "b.txt", "from Release\n");
  const back = store.backupLease(st.id, { lease: "l2", row: "Release", dir: l2, paths: ["b.txt"] });
  store.restore(st.id, back.id, { lease: "l1", row: "Development" });
  assert.deepEqual(store.get(st.id).rows, ["Development", "Release"], "restoring carries the backup's row");
});

test("restore and adoption retain both source leases for writes and deletions, not just the restoring row", async (t) => {
  const { lease, store } = world(t);
  const dir = lease("l1", { "a.txt": "a\n", "b.txt": "b\n" });
  store.initHead(dir);
  const st = store.open({ session: "s", turn: 1 });
  write(dir, "a.txt", "local\n");
  rmSync(join(dir, "b.txt"));
  const backup = store.backupLease(st.id, { lease: "l1", row: "Testing", dir, paths: ["a.txt", "b.txt"] });
  const restored = store.restore(st.id, backup.id, { lease: "dev", row: "Development" });
  store.park(st.id);
  const { state } = store.adopt(st.id, { session: "next", turn: 2 });
  assert.equal(state.committed_by?.[restored.commit_id]?.backup?.id, backup.id);
  assert.deepEqual(store.stagedBy(state), {
    sources: [{ lease_id: "dev", row: "Development" }, { lease_id: "l1", row: "Testing" }],
    unattributed: [],
  });
  assert.deepEqual(store.stagedBy({ ...state, committed_by: {} }).unattributed, ["a.txt", "b.txt"]);
  const have = await scanSelected(dir);
  write(dir, "a.txt", "replaced\n");
  store.commit(st.id, { lease: "later", row: "Development", dir, have, now: await scanSelected(dir) });
  assert.deepEqual(store.stagedBy(store.get(st.id)).sources.map((s) => s.lease_id), ["dev", "l1", "later"],
    "the deletion still depends on both leases");
});

test("publication requires a synchronous positive decision for the exact locked version", async (t) => {
  const { dir, lease, store } = world(t);
  const root = join(dir, "state.staging");
  const copy = lease("d", { "a.txt": "old" });
  store.initHead(copy);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(copy);
  write(copy, "a.txt", "new");
  const { commit_id } = store.commit(st.id, { lease: "d", row: "Development", dir: copy, have, now: await scanSelected(copy) });
  const guarded = createStagingStore({ root, work: "w1" });
  const seen = [];
  const authorize = ({ state, next }) => {
    seen.push([existsSync(join(root, "w1", "lock")), state.wrote["a.txt"], next.files["a.txt"].sha256, next.generation]);
    return { ok: false, outcome: "lease_revoked", not_live: "source" };
  };
  assert.equal(guarded.release(st.id, { authorize }).outcome, "lease_revoked");
  assert.deepEqual(seen, [[true, commit_id, store.get(st.id).files["a.txt"].sha256, 1]]);
  for (const permit of [undefined, () => null, async () => ({ ok: true })]) {
    assert.equal(guarded.release(st.id, { authorize: permit }).outcome, "lease_revoked");
  }
  assert.equal(headText(store, "a.txt"), "old");
  assert.equal(store.generationFiles(1), null);
  assert.equal(store.get(st.id).base_generation, 0);
});

test("release after the head moved: other paths come in (stale_base), the same path is a conflict", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "b.txt": "b\n" });
  const l2 = lease("l2", { "a.txt": "a\n", "b.txt": "b\n" });
  store.initHead(l1);
  const s1 = store.open({ session: "s1", turn: 1 });
  const s2 = store.open({ session: "s2", turn: 1 });
  const h1 = await scanSelected(l1);
  const h2 = await scanSelected(l2);
  write(l1, "a.txt", "a1\n");
  store.commit(s1.id, { lease: "l1", dir: l1, have: h1, now: await scanSelected(l1) });
  write(l2, "b.txt", "b2\n");
  store.commit(s2.id, { lease: "l2", dir: l2, have: h2, now: await scanSelected(l2) });
  assert.equal(store.release(s1.id).outcome, "released");

  const stale = store.release(s2.id);
  assert.equal(stale.outcome, "stale_base");
  assert.deepEqual(stale.files, ["a.txt"]);
  const rebased = store.get(s2.id);
  assert.equal(rebased.base_generation, 1);
  assert.equal(readFileSync(store.objectPath(rebased.files["a.txt"].sha256), "utf8"), "a1\n");
  const again = store.release(s2.id);
  assert.equal(again.outcome, "released");
  assert.equal(again.generation, 2);
  assert.equal(headText(store, "b.txt"), "b2\n");
  assert.equal(headText(store, "a.txt"), "a1\n");

  const s3 = store.open({ session: "s3", turn: 1 });
  const s4 = store.open({ session: "s4", turn: 1 });
  const l3 = lease("l3");
  store.applyTo(l3, store.bringUpPlan(s3, {}));
  const l4 = lease("l4");
  store.applyTo(l4, store.bringUpPlan(s4, {}));
  const h3 = await scanSelected(l3);
  const h4 = await scanSelected(l4);
  write(l3, "a.txt", "three\n");
  store.commit(s3.id, { lease: "l3", dir: l3, have: h3, now: await scanSelected(l3) });
  write(l4, "a.txt", "four\n");
  store.commit(s4.id, { lease: "l4", dir: l4, have: h4, now: await scanSelected(l4) });
  assert.equal(store.release(s3.id).outcome, "released");
  const conflict = store.release(s4.id);
  assert.equal(conflict.outcome, "conflict");
  assert.deepEqual(conflict.files, ["a.txt"]);
  assert.equal(store.head().generation, 3);
  assert.equal(headText(store, "a.txt"), "three\n");
  assert.equal(store.get(s4.id).base_generation, 2);
});

test("a release that fails leaves the head as it was, and every generation reads as it was released", async (t) => {
  const { dir, lease, store } = world(t);
  const l1 = lease("l1", { "lib/util.js": "u\n", "lib/more.js": "m\n", "a.txt": "a\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  // A directory becomes a file of the same name.
  rmSync(join(l1, "lib"), { recursive: true });
  write(l1, "lib", "now a file\n");
  store.commit(st.id, { lease: "l1", dir: l1, have, now: await scanSelected(l1) });

  const next = join(dir, "state.staging", "w1", "generations", "1.json");
  mkdirSync(join(next, "in the way"), { recursive: true });
  assert.throws(() => store.release(st.id));
  assert.equal(store.head().generation, 0, "the head did not move");
  assert.deepEqual(Object.keys(store.head().files).sort(), ["a.txt", "lib/more.js", "lib/util.js"]);
  assert.equal(headText(store, "lib/util.js"), "u\n", "generation 0 still reads whole");

  rmSync(next, { recursive: true });
  const r = store.release(st.id);
  assert.deepEqual([r.outcome, r.generation], ["released", 1]);
  assert.equal(headText(store, "lib"), "now a file\n");
  assert.equal(headText(store, "lib/util.js"), null);
  assert.equal(headText(store, "lib/util.js", 0), "u\n", "a pull of generation 0 reads it as it was, after the release");
  assert.equal(store.generationFiles(2), null, "a generation the head never had");
  assert.equal(store.generationFiles(-1), null);
});

test("I6: another publisher must reconcile the prior approved merge before replacing its head", async (t) => {
  const { dir, lease, store } = world(t);
  const root = join(dir, "state.staging");
  const a = lease("a"), b = lease("b");
  store.initHead(a);
  const first = store.open({ session: "first", turn: 1 });
  const other = store.open({ session: "other", turn: 1 });
  write(a, "a.txt", "approved");
  store.commit(first.id, { lease: "a", dir: a, have: {}, now: await scanSelected(a), taint: { taint_id: "old" } });
  const prior = store.get(first.id);
  write(b, "b.txt", "concurrent");
  store.commit(other.id, { lease: "b", dir: b, have: {}, now: await scanSelected(b) });
  assert.equal(store.release(other.id).generation, 1);
  assert.equal(store.release(first.id, { approved: store.releaseChanges(prior) }).generation, 2);
  const landed = store.get(first.id);
  const turn = join(root, "w1", "turns", `${first.id}.json`);
  // The on-disk image of a restart between head rename and turn save.
  writeFileSync(turn, JSON.stringify(prior));
  const restarted = authorizedStore(root);
  const later = restarted.open({ session: "later", turn: 1 });
  const c = lease("c");
  restarted.applyTo(c, restarted.bringUpPlan(later, {}));
  write(c, "c.txt", "later");
  restarted.commit(later.id, { lease: "c", dir: c, have: later.files, now: await scanSelected(c) });
  assert.equal(restarted.release(later.id).generation, 3);
  assert.deepEqual(JSON.parse(readFileSync(turn, "utf8")), landed, "base, attribution and cleared mark recovered exactly");
  assert.equal(restarted.release(first.id).outcome, "nothing_to_release");
  assert.equal(headText(restarted, "c.txt", 2), null);
  assert.equal(headText(restarted, "c.txt"), "later");
});

test("I6: an old release must not reconcile over a different staging mark", async (t) => {
  const { dir, lease, store } = world(t);
  const copy = lease("a");
  store.initHead(copy);
  const s = store.open({ session: "first", turn: 1 });
  write(copy, "a.txt", "approved");
  store.commit(s.id, { lease: "a", dir: copy, have: {}, now: await scanSelected(copy), taint: { taint_id: "old" } });
  const before = store.get(s.id);
  assert.equal(store.release(s.id, { approved: store.releaseChanges(before) }).generation, 1);
  const turn = join(dir, "state.staging", "w1", "turns", `${s.id}.json`);
  const mismatch = { ...before, tainted: { taint_id: "different" } };
  writeFileSync(turn, JSON.stringify(mismatch));
  assert.throws(() => store.release(s.id), /reconcil/);
  assert.deepEqual(JSON.parse(readFileSync(turn, "utf8")), mismatch);
  assert.equal(store.head().generation, 1);
  writeFileSync(turn, JSON.stringify(before));
  const have = await scanSelected(copy);
  write(copy, "a.txt", "unreviewed");
  store.commit(s.id, { lease: "a", dir: copy, have, now: await scanSelected(copy), taint: { taint_id: "new" } });
  assert.deepEqual(store.get(s.id).tainted, { taint_id: "new" });
  assert.equal(store.release(s.id).outcome, "needs_approval");
  assert.equal(headText(store, "a.txt"), "approved");
});

test("a change of the exec bit alone commits and releases, with a scan cache that saw the file before", { skip: process.platform === "win32" && "no exec bit" }, async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "run.sh": "echo hi\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const cache = new Map();
  const have = await scanSelected(l1, cache);
  assert.equal(have["run.sh"].exec, false);
  chmodSync(join(l1, "run.sh"), 0o755);
  const after = await scanSelected(l1, cache);
  assert.equal(after["run.sh"].exec, true, "the file's mode now, not the cached one");
  assert.deepEqual(store.commit(st.id, { lease: "l1", dir: l1, have, now: after }).committed, ["run.sh"]);
  const r = store.release(st.id);
  assert.deepEqual([r.outcome, r.files], ["released", ["run.sh"]]);
  assert.equal(store.head().files["run.sh"].exec, true);
});

test("a marked staging, or any while the session is tainted, needs approval; approved, it lands only as shown and the mark clears", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "b.txt": "b\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "x\n");
  store.commit(st.id, { lease: "l1", dir: l1, have, now: await scanSelected(l1), taint: { reason: "web_fetch" } });
  const r = store.release(st.id);
  assert.deepEqual([r.outcome, r.files, r.marked], ["needs_approval", ["a.txt"], true]);
  assert.equal(store.head().generation, 0);
  const shown = store.releaseChanges(store.get(st.id));
  assert.deepEqual(Object.keys(shown), ["a.txt"]);
  assert.equal(shown["a.txt"].before.sha256, store.head().files["a.txt"].sha256);

  // The staging changed after it was shown: the approval lands nothing.
  const have2 = await scanSelected(l1);
  write(l1, "b.txt", "later\n");
  store.commit(st.id, { lease: "l1", dir: l1, have: have2, now: await scanSelected(l1) });
  assert.equal(store.release(st.id, { approved: shown }).outcome, "approval_stale");
  assert.equal(store.head().generation, 0);
  const again = store.releaseChanges(store.get(st.id));
  const landed = store.release(st.id, { approved: again });
  assert.deepEqual([landed.outcome, landed.generation, landed.files, landed.cleared_mark], ["released", 1, ["a.txt", "b.txt"], true]);
  assert.equal(store.get(st.id).tainted, null, "an approved landing clears the mark");
  assert.equal(store.head().released.approved, true);

  // Unmarked, while the session is tainted.
  const st2 = store.open({ session: "s", turn: 2 });
  const l2 = lease("l2", { "a.txt": "x\n", "b.txt": "later\n" });
  const h2 = await scanSelected(l2);
  write(l2, "a.txt", "clean edit\n");
  store.commit(st2.id, { lease: "l2", dir: l2, have: h2, now: await scanSelected(l2) });
  assert.deepEqual([store.release(st2.id, { taint: { reason: "web_fetch" } }).outcome, store.release(st2.id, { taint: { reason: "web_fetch" } }).marked], ["needs_approval", false]);
  assert.equal(store.release(st2.id).outcome, "released", "the session's taint gone, an unmarked staging releases");
});

test("a reviewed change must still be the same commit even if later edits restore its bytes", async (t) => {
  const { lease, store } = world(t);
  const dir = lease("l1", { "a.txt": "initial\n" });
  store.initHead(dir);
  const st = store.open({ session: "s", turn: 1 });
  async function edit(text) {
    const have = await scanSelected(dir);
    write(dir, "a.txt", text);
    store.commit(st.id, { lease: "l1", dir, have, now: await scanSelected(dir), taint: { reason: "web_fetch" } });
  }
  await edit("reviewed\n");
  const shown = store.releaseChanges(store.get(st.id));
  await edit("revised\n");
  await edit("reviewed\n");
  assert.equal(store.release(st.id, { approved: shown }).outcome, "approval_stale");
  assert.equal(store.head().generation, 0);
  assert.equal(store.release(st.id, { approved: store.releaseChanges(store.get(st.id)) }).outcome, "released");
});

test("a hold: every release needs an approver, only an approval under that hold lands, and every store of the work sees it", async (t) => {
  const { dir, lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "x\n");
  store.commit(st.id, { lease: "l1", dir: l1, have, now: await scanSelected(l1) });
  const before = store.releaseChanges(store.get(st.id));

  assert.throws(() => store.hold({ hold_id: "../x" }), /not a hold id/);
  const put = store.hold({ hold_id: "h1", by: "rev", reason: "suspected", session: "s" });
  assert.deepEqual([put.already, put.hold.hold_id, put.hold.by, put.hold.reason], [false, "h1", "rev", "suspected"]);
  assert.deepEqual([store.hold({ hold_id: "h2" }).already, store.held().hold_id], [true, "h1"], "a work on hold keeps its hold");

  // Another gateway's store of the same work reads the same hold.
  const other = authorizedStore(join(dir, "state.staging"));
  const r = other.release(st.id);
  assert.deepEqual([r.outcome, r.marked, r.held.hold_id], ["needs_approval", false, "h1"]);

  // Approved before the hold, under another hold, or by no approver under it: nothing lands.
  assert.equal(store.release(st.id, { approved: before }).outcome, "held");
  assert.equal(store.release(st.id, { approved: before, approvedUnder: "h0" }).outcome, "held");
  assert.equal(store.head().generation, 0);
  const landed = store.release(st.id, { approved: before, approvedUnder: "h1" });
  assert.deepEqual([landed.outcome, landed.generation], ["released", 1]);

  assert.equal(store.unhold().hold_id, "h1");
  assert.equal(store.unhold(), null);
  assert.equal(other.held(), null);
  const st2 = store.open({ session: "s", turn: 2 });
  const l2 = lease("l2", { "a.txt": "x\n" });
  const h2 = await scanSelected(l2);
  write(l2, "a.txt", "y\n");
  store.commit(st2.id, { lease: "l2", dir: l2, have: h2, now: await scanSelected(l2) });
  assert.equal(store.release(st2.id).outcome, "released", "lifted, a release is decided as before");
});

test("unseen: the head keeps the generation a person last saw while checked releases are on it, until a person approves what it holds", async (t) => {
  const { lease, store } = world(t);
  store.initHead(lease("l0", { "a.txt": "a\n" }));
  const taint = { reason: "web_fetch" };
  let n = 0;
  const staged = async (rel, text) => {
    const st = store.open({ session: "s", turn: ++n });
    const l = lease(`l${n}`);
    store.applyTo(l, store.bringUpPlan(st, {}));
    const have = await scanSelected(l);
    write(l, rel, text);
    store.commit(st.id, { lease: `l${n}`, dir: l, have, now: await scanSelected(l), taint });
    assert.equal(store.release(st.id, { taint }).outcome, "needs_approval");
    return { id: st.id, shown: store.releaseChanges(store.get(st.id)), seenThrough: store.head().generation };
  };

  const one = await staged("b.txt", "b\n");
  const r1 = store.release(one.id, { taint, approved: one.shown, checked: true });
  assert.deepEqual([r1.outcome, r1.unseen_since, store.head().unseen_since], ["released", undefined, 0]);
  const two = await staged("c.txt", "c\n");
  store.release(two.id, { taint, approved: two.shown, checked: true });
  assert.equal(store.head().unseen_since, 0, "a second pass keeps the first generation no person saw past");

  // A person shown the head as it was before a later pass: it lands, and the head stays unseen.
  const three = await staged("d.txt", "d\n");
  const four = await staged("e.txt", "e\n");
  store.release(four.id, { taint, approved: four.shown, checked: true });
  const r3 = store.release(three.id, { taint, approved: three.shown, seenThrough: three.seenThrough });
  assert.deepEqual([r3.outcome, r3.unseen_since, store.head().unseen_since], ["released", 0, 0]);

  // A person shown everything the head holds lifts it.
  const five = await staged("f.txt", "f\n");
  const r5 = store.release(five.id, { taint, approved: five.shown, seenThrough: five.seenThrough });
  assert.deepEqual([r5.outcome, r5.unseen_since, store.head().unseen_since], ["released", undefined, undefined]);

  // A release that needed no approval keeps it: nobody saw g.txt for it.
  const six = await staged("g.txt", "g\n");
  store.release(six.id, { taint, approved: six.shown, checked: true });
  assert.equal(store.head().unseen_since, 5);
  const st = store.open({ session: "s", turn: 99 });
  const l = lease("l99");
  store.applyTo(l, store.bringUpPlan(st, {}));
  const have = await scanSelected(l);
  write(l, "h.txt", "h\n");
  store.commit(st.id, { lease: "l99", dir: l, have, now: await scanSelected(l) });
  const r7 = store.release(st.id);
  assert.deepEqual([r7.outcome, r7.unseen_since, store.head().unseen_since], ["released", undefined, 5]);
  const eight = await staged("i.txt", "i\n");
  store.release(eight.id, { taint, approved: eight.shown, seenThrough: eight.seenThrough });
  assert.equal(store.head().unseen_since, undefined);
});

test("an approved release after the head moved lands on the head as it is now, unless a path changed there too", async (t) => {
  const { lease, store } = world(t);
  const base = { "a.txt": "a\n", "b.txt": "b\n" };
  store.initHead(lease("l0", base));
  const s1 = store.open({ session: "s1", turn: 1 });
  const s2 = store.open({ session: "s2", turn: 1 });
  const s3 = store.open({ session: "s3", turn: 1 });
  const edit = async (st, name, rel, text, taint = null) => {
    const l = lease(name, base);
    const have = await scanSelected(l);
    write(l, rel, text);
    return store.commit(st.id, { lease: name, dir: l, have, now: await scanSelected(l), taint });
  };
  const c1 = await edit(s1, "l1", "a.txt", "marked\n", { reason: "web_fetch" });
  assert.equal(store.release(s1.id).outcome, "needs_approval");
  const shown1 = store.releaseChanges(store.get(s1.id));
  await edit(s3, "l3", "a.txt", "mine too\n", { reason: "web_fetch" });
  assert.equal(store.release(s3.id).outcome, "needs_approval");
  const shown3 = store.releaseChanges(store.get(s3.id));
  const c2 = await edit(s2, "l2", "b.txt", "other\n");
  assert.equal(store.release(s2.id).outcome, "released");

  const r = store.release(s1.id, { approved: shown1 });
  assert.deepEqual([r.outcome, r.generation, r.files], ["released", 2, ["a.txt"]]);
  assert.equal(headText(store, "a.txt"), "marked\n");
  assert.equal(headText(store, "b.txt"), "other\n", "the head's own change stays");
  assert.deepEqual(r.attribution, [{ path: "a.txt", commit: c1.commit_id }]);
  assert.deepEqual(store.head().wrote, { "b.txt": c2.commit_id, "a.txt": c1.commit_id });

  const conflict = store.release(s3.id, { approved: shown3 });
  assert.deepEqual([conflict.outcome, conflict.files], ["conflict", ["a.txt"]]);
  assert.equal(store.head().generation, 2);

  // A later staging starts from the head's attribution; its commit names what it replaces.
  const s4 = store.open({ session: "s4", turn: 2 });
  const l4 = lease("l4");
  store.applyTo(l4, store.bringUpPlan(s4, {}));
  const h4 = await scanSelected(l4);
  write(l4, "a.txt", "fourth\n");
  const c4 = store.commit(s4.id, { lease: "l4", dir: l4, have: h4, now: await scanSelected(l4) });
  assert.deepEqual(c4.replaced, [{ path: "a.txt", commit: c1.commit_id }]);
});

test("diverged: a pull's kept paths, until the head's version of them changes", async (t) => {
  const { lease, store } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "b.txt": "b\n" });
  store.initHead(l1);
  store.markDiverged([{ path: "a.txt", reason: "changed_in_checkout" }, { path: ".env", reason: "exists_in_checkout" }]);
  assert.deepEqual(store.diverged().map((d) => [d.path, d.reason, d.generation]), [["a.txt", "changed_in_checkout", 0]]);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "b.txt", "b2\n");
  store.commit(st.id, { lease: "l1", dir: l1, have, now: await scanSelected(l1) });
  store.release(st.id);
  assert.equal(store.diverged().length, 1, "another path's release leaves it diverged");
  const have2 = await scanSelected(l1);
  write(l1, "a.txt", "a2\n");
  store.commit(st.id, { lease: "l1", dir: l1, have: have2, now: await scanSelected(l1) });
  store.release(st.id);
  assert.deepEqual(store.diverged(), [], "the head's version changed: the next pull says again");
});

test("park, adopt and discard", async (t) => {
  const { lease, store } = world(t);
  store.initHead(lease("l1", { "a.txt": "a\n" }));
  const st = store.open({ session: "s", turn: 1 });
  assert.equal(store.adopt(st.id, { session: "s", turn: 2 }).refused, "not_parked");
  assert.equal(store.park(st.id).parked, true);
  assert.throws(() => store.commit(st.id, { lease: "l1", dir: "x", have: {}, now: {} }), /no open staging/);
  const a = store.adopt(st.id, { session: "s2", turn: 4 });
  assert.equal(a.state.parked, false);
  assert.equal(a.state.turn, 4);
  assert.equal(store.discard(st.id).id, st.id);
  assert.equal(store.get(st.id), null);
  assert.equal(store.adopt(st.id, { session: "s", turn: 5 }).refused, "no_staging");
  assert.throws(() => store.get("../x"), /not a staging id/);
});

test("bring-up writes and removes what the staging changed, and never writes through a link", async (t) => {
  const { lease, store, dir } = world(t);
  const l1 = lease("l1", { "a.txt": "a\n", "gone.txt": "g\n" });
  store.initHead(l1);
  const st = store.open({ session: "s", turn: 1 });
  const have = await scanSelected(l1);
  write(l1, "a.txt", "new\n");
  write(l1, "d/e.txt", "e\n");
  rmSync(join(l1, "gone.txt"));
  store.commit(st.id, { lease: "l1", dir: l1, have, now: await scanSelected(l1) });

  const l2 = lease("l2", { "a.txt": "a\n", "gone.txt": "g\n", "mine.txt": "local\n" });
  const plan = store.bringUpPlan(store.get(st.id), await scanSelected(l2));
  assert.deepEqual(plan.writes.map((w) => w.path), ["a.txt", "d/e.txt"]);
  assert.deepEqual(plan.deletes, ["gone.txt", "mine.txt"]);
  store.applyTo(l2, { writes: plan.writes, deletes: ["gone.txt"] });
  assert.equal(readFileSync(join(l2, "a.txt"), "utf8"), "new\n");
  assert.equal(readFileSync(join(l2, "d/e.txt"), "utf8"), "e\n");
  assert.equal(existsSync(join(l2, "gone.txt")), false);

  const outside = join(dir, "outside");
  mkdirSync(outside);
  const l3 = lease("l3");
  try {
    symlinkSync(outside, join(l3, "d"), "dir");
  } catch {
    t.skip("no symlinks here");
    return;
  }
  assert.throws(() => store.applyTo(l3, { writes: plan.writes.filter((w) => w.path === "d/e.txt"), deletes: [] }), /not a directory/);
  assert.equal(existsSync(join(outside, "e.txt")), false);
  assert.throws(() => safeTarget(l3, "../x"), /not a relative path/);
});
