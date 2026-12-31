// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A developer's checkout in and out of a session at the session door (GAS #103):
// in before the first turn, the work head's edits out into the checkout, only
// for the account that started the session.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { request } from "node:http";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  askSessionDoor,
  createSessionDoor,
  fetchProjectFiles,
  projectManifest,
  projectStaging,
  projectStagingAction,
  reportProjectLanded,
  sendProject,
  sessionDoorFromEnv,
  writeBackup,
} from "./session_door.js";
import { openRepository } from "../shared/project_memory.js";
import { createLandingNotes } from "./landing_notes.js";
import { createProjectDoor } from "./project_door.js";
import { bringIn, pull, review, watch } from "./project_client.js";
import { inSandboxDir } from "./tool_plane/session_sandbox.js";
import { writeHead } from "./tool_plane/workspace_seed.js";
import { fileFacts } from "../shared/project_tree.js";

const ACCOUNTS = { 990: "gas", 1001: "alice", 1002: "bob" };
const lookupAccount = (uid) => (ACCOUNTS[uid] ? { name: ACCOUNTS[uid], uid } : null);
const ROOT = "L-root-1";

const put = (root, rel, text) => {
  mkdirSync(join(root, rel, ".."), { recursive: true });
  writeFileSync(join(root, rel), text);
};

async function withProject(t, fn, { executor = null, env = {}, outTainted, outChecked = null, onOffered, onKept, onReceived, stagedHead = null, staging = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "project-door-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateRoot = join(dir, "state");
  const checkout = join(dir, "checkout");
  mkdirSync(stateRoot);
  mkdirSync(checkout);
  let peer = { uid: 1001, pid: 4242 };
  const recorded = [];
  const refused = [];
  const path = process.platform === "win32" ? `\\\\.\\pipe\\gas-project-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, "door.sock");
  let door;
  async function listen() {
    const identity = {
      session: "s-project",
      user: null,
      uid: null,
      userSource: null,
      lineageBound: false,
      lineage: { lease_id: null, campaign_id: null },
      presentedLeaseId: null,
      bindKernelUser(who) {
        Object.assign(this, { user: who.user, uid: who.uid, userSource: "kernel" });
      },
    };
    const project = createProjectDoor({ stateRoot, identity, executor, record: (d, m) => recorded.push([d, m]), env, outTainted, outChecked, onOffered, onKept, onReceived, stagedHead });
    if (staging) project.staging = staging;
    door = createSessionDoor({
      config: sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: path }),
      identity,
      start: async () => {
        identity.lineageBound = true;
        identity.lineage = { lease_id: ROOT, campaign_id: ROOT };
        return { ok: true };
      },
      project,
      record: (r) => refused.push(r),
      readPeer: () => peer,
      lookupAccount,
      ownUid: 990,
      env: {},
    });
    await door.listen();
    return project;
  }
  const project = await listen();
  t.after(() => door.close());
  const clientEnv = { XDG_STATE_HOME: join(dir, "xdg") };
  const restart = async () => {
    await door.close();
    return listen();
  };
  await fn({ dir, stateRoot, checkout, door: path, project, recorded, refused, clientEnv, restart, as: (uid) => (peer = { uid, pid: 1 }) });
}

test("once a git checkout is in the work-root, onReceived gets it as a repository of its own; a throw there fails nothing", async (t) => {
  const got = [];
  const onReceived = (work, dir) => {
    const repo = openRepository(dir);
    got.push([work, repo?.commitOf("HEAD") ?? null]);
    throw new Error("pin failed");
  };
  await withProject(
    t,
    async ({ checkout, door, clientEnv }) => {
      const git = (...args) => spawnSync("git", ["-C", checkout, ...args], { encoding: "utf8" }).stdout.trim();
      git("init", "-q");
      git("config", "user.email", "t@example.com");
      git("config", "user.name", "t");
      put(checkout, "requirements.txt", "requests==2.34.2\n");
      git("add", "requirements.txt");
      git("commit", "-q", "-m", "start");
      assert.equal((await askSessionDoor(door, { start: true })).status, 200);
      assert.equal((await bringIn(door, checkout, { env: clientEnv })).root, ROOT);
      assert.deepEqual(got, [[ROOT, git("rev-parse", "HEAD")]]);
    },
    { onReceived },
  );
});

/** A turn: the work head moves to `lease`, seeded from what was the head. */
function turn(stateRoot, from, lease) {
  cpSync(join(stateRoot, from), join(stateRoot, lease), { recursive: true });
  writeHead(stateRoot, ROOT, lease);
  return join(stateRoot, lease);
}

test("a checkout comes into the work-root, and the agent's edits come back into it", async (t) => {
  await withProject(t, async ({ stateRoot, checkout, door, recorded, clientEnv }) => {
    put(checkout, "src/main.c", "int main(){}\n");
    put(checkout, "README.md", "hello\n");
    put(checkout, ".git/HEAD", "ref: refs/heads/main\n");
    put(checkout, ".git/hooks/pre-commit", "#!/bin/sh\n");
    put(checkout, ".vscode/settings.json", "{}\n");
    put(checkout, "tmp/scratch", "mine\n");
    assert.equal((await askSessionDoor(door, { start: true })).status, 200);

    const inR = await bringIn(door, checkout, { env: clientEnv });
    assert.equal(inR.root, ROOT);
    assert.equal(inR.sent.files, 5, "the whole checkout goes in, .git and editor config included, for the agent's git");
    assert.deepEqual(inR.skipped, ["tmp (the gateway's own name)"]);
    assert.equal(readFileSync(join(stateRoot, ROOT, "src/main.c"), "utf8"), "int main(){}\n");
    assert.equal(readFileSync(join(stateRoot, ROOT, ".git/HEAD"), "utf8"), "ref: refs/heads/main\n");
    assert.equal(existsSync(join(stateRoot, ROOT, "tmp")), false);
    assert.deepEqual(readdirSync(`${stateRoot}.project`), [], "the upload's staging, beside the state root, is gone");
    assert.deepEqual(recorded.map(([d, m]) => [d, m.lease_id, m.files]), [["in", ROOT, 5]]);
    assert.match(recorded[0][1].digest, /^sha256:/);

    // A second bring-in of the same checkout resumes; the work is not replaced.
    assert.deepEqual(await bringIn(door, checkout, { env: clientEnv }), { resumed: true, root: ROOT });

    // Turn 1: the agent edits, adds, deletes, and writes config the export refuses.
    const t1 = turn(stateRoot, ROOT, "L-turn-1");
    put(t1, "src/main.c", "int main(){return 1;}\n");
    put(t1, "src/util.c", "void f(){}\n");
    rmSync(join(t1, "README.md"));
    put(t1, ".git/hooks/post-checkout", "evil\n");
    put(t1, ".vscode/settings.json", '{"evil":1}\n');
    put(t1, "inbox/envelope.json", "{}\n");
    const head = await projectManifest(door);
    assert.equal(head.lease_id, "L-turn-1");
    assert.deepEqual(Object.keys(head.files).sort(), ["src/main.c", "src/util.c"]);

    const r = await pull(door, checkout, { env: clientEnv });
    assert.deepEqual([r.written.sort(), r.removed, r.conflicts], [["src/main.c", "src/util.c"], ["README.md"], []]);
    assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "int main(){return 1;}\n");
    assert.equal(existsSync(join(checkout, "README.md")), false);
    assert.equal(readFileSync(join(checkout, ".vscode/settings.json"), "utf8"), "{}\n", "the developer's editor config is theirs");
    assert.equal(existsSync(join(checkout, ".git/hooks/post-checkout")), false);
    assert.equal(existsSync(join(checkout, "inbox")), false);
    assert.equal(readFileSync(join(checkout, "tmp/scratch"), "utf8"), "mine\n");
    assert.deepEqual(recorded.slice(-2).map(([d]) => d), ["out", "landed"]);
    assert.equal(recorded.at(-2)[1].files, 2);
    const landed = recorded.at(-1)[1];
    assert.deepEqual(
      [landed.lease_id, landed.written, landed.removed, landed.kept, landed.reasons, landed.kept_digest],
      ["L-turn-1", 2, 1, 0, {}, null],
      "the checkout's own account of what landed",
    );
    assert.match(landed.written_digest, /^sha256:[0-9a-f]{64}$/);
    assert.equal(r.receipt, "recorded");

    // The developer edits main.c while turn 2 edits it too: theirs is kept.
    const t2 = turn(stateRoot, "L-turn-1", "L-turn-2");
    put(t2, "src/main.c", "agent v3\n");
    put(t2, "src/util.c", "void f(){return;}\n");
    put(checkout, "src/main.c", "developer v3\n");
    const r2 = await pull(door, checkout, { env: clientEnv });
    assert.deepEqual([r2.written, r2.conflicts], [["src/util.c"], [{ path: "src/main.c", reason: "changed_in_checkout" }]]);
    assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "developer v3\n");
    assert.deepEqual([recorded.at(-1)[0], recorded.at(-1)[1].kept, recorded.at(-1)[1].reasons], ["landed", 1, { changed_in_checkout: 1 }]);

    // A conflict reported once is not reported again; nothing changed, so no receipt.
    const before = recorded.length;
    const reported = new Set(r2.conflicts.map((c) => `${c.path}\0${c.reason}`));
    const r3 = await pull(door, checkout, { env: clientEnv, reported });
    assert.deepEqual([r3.fresh, r3.receipt], [[], null]);
    assert.equal(recorded.length, before);
  });
});

test("the door refuses a receipt that is not one", async (t) => {
  await withProject(t, async ({ checkout, door, recorded, clientEnv }) => {
    put(checkout, "a.txt", "a\n");
    await askSessionDoor(door, { start: true });
    await bringIn(door, checkout, { env: clientEnv });
    const ok = { root: ROOT, lease_id: ROOT, written: 1, removed: 0, kept: 0, reasons: {}, written_digest: `sha256:${"a".repeat(64)}` };
    assert.deepEqual(await reportProjectLanded(door, ok), { ok: true });
    assert.equal(recorded.at(-1)[0], "landed");
    for (const bad of [
      { ...ok, root: "L-other" },
      { ...ok, lease_id: "../x" },
      { ...ok, written: -1 },
      { ...ok, kept: 1.5 },
      { ...ok, reasons: { evil: 1 } },
      { ...ok, reasons: { __proto__: null, hooks_path: "1" } },
      { ...ok, removed_digest: "md5:abc" },
      { ...ok, pad: "x".repeat(50_000) },
      { ...ok, kept_paths: [{ path: "a.txt", reason: "changed_in_checkout" }] },
      { ...ok, kept_paths: "a.txt" },
      [ok],
    ]) {
      await assert.rejects(reportProjectLanded(door, bad), (e) => e.status === 400 && e.code === "bad_receipt", JSON.stringify(bad).slice(0, 80));
    }
    assert.equal(recorded.filter(([d]) => d === "landed").length, 1);
  });
});

test("a pull's kept files reach onKept, so the model is told: only paths the work offered, with a reason a pull gives", async (t) => {
  const told = [];
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv }) => {
      put(checkout, "src/prices.py", "v1\n");
      put(checkout, "src/test_prices.py", "t1\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      const t1 = turn(stateRoot, ROOT, "L-turn-1");
      put(t1, "src/prices.py", "agent fix\n");
      put(t1, "src/test_prices.py", "agent test\n");
      put(checkout, "src/prices.py", "developer note\n");
      const r = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual(r.conflicts, [{ path: "src/prices.py", reason: "changed_in_checkout" }]);
      assert.deepEqual(told, [[{ path: "src/prices.py", reason: "changed_in_checkout" }]]);

      const receipt = { root: ROOT, lease_id: "L-turn-1", written: 0, removed: 0, kept: 3, reasons: {} };
      await reportProjectLanded(door, {
        ...receipt,
        kept_paths: [
          { path: "never/offered.py", reason: "changed_in_checkout" },
          { path: "src/test_prices.py", reason: "evil" },
          { path: "src/test_prices.py", reason: "exists_in_checkout" },
        ],
      });
      assert.deepEqual(told.at(-1), [{ path: "src/test_prices.py", reason: "exists_in_checkout" }]);
      await reportProjectLanded(door, { ...receipt, kept_paths: [{ path: "never/offered.py", reason: "changed_in_checkout" }] });
      assert.equal(told.length, 2, "a receipt naming only paths the work never offered tells nothing");
    },
    { onKept: (kept) => told.push(kept) },
  );
});

test("the first pull reports a kept deletion for a file from the initial import", async (t) => {
  const kept = [];
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv, recorded }) => {
      put(checkout, "old.txt", "original\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      // The file is deleted before any outgoing manifest has listed it.
      rmSync(join(turn(stateRoot, ROOT, "L-turn-1"), "old.txt"));
      put(checkout, "old.txt", "developer edit\n");

      const result = await pull(door, checkout, { env: clientEnv });
      const conflict = { path: "old.txt", reason: "changed_in_checkout" };
      assert.deepEqual(result.conflicts, [conflict]);
      assert.equal(result.receipt, "recorded");
      assert.equal(readFileSync(join(checkout, "old.txt"), "utf8"), "developer edit\n");
      assert.deepEqual(kept, [conflict]);
      assert.equal(recorded.at(-1)[1].kept, 1);
      assert.equal(Object.hasOwn(recorded.at(-1)[1], "kept_paths"), false);
    },
    { onKept: (entries) => kept.push(...entries) },
  );
});

test("the first pull after resuming work reports a kept deletion with no in-memory import", async (t) => {
  const notes = createLandingNotes();
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv, restart, recorded }) => {
      put(checkout, "old.txt", "original\n");
      assert.equal((await askSessionDoor(door, { start: true })).status, 200);
      await bringIn(door, checkout, { env: clientEnv });
      rmSync(join(turn(stateRoot, ROOT, "L-turn-1"), "old.txt"));
      put(checkout, "old.txt", "developer edit\n");

      await restart();
      assert.equal((await askSessionDoor(door, { start: true, resume: ROOT })).status, 200);
      assert.deepEqual(await bringIn(door, checkout, { env: clientEnv }), { resumed: true, root: ROOT });
      const result = await pull(door, checkout, { env: clientEnv });
      assert.equal(result.receipt, "recorded");
      assert.equal(readFileSync(join(checkout, "old.txt"), "utf8"), "developer edit\n");
      assert.match(notes.tell(""), /old\.txt: the developer changed it in their checkout/);
      assert.equal(recorded.filter(([kind]) => kind === "in").length, 1, "resume did not re-import the checkout");
    },
    { onKept: (entries) => notes.kept(entries) },
  );
});

test("a regular replacement that conflicts with the checkout reports the conflict instead of the old skip", async (t) => {
  const notes = createLandingNotes();
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv }) => {
      put(checkout, "seed.txt", "project\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      const head = turn(stateRoot, ROOT, "L-turn-1");

      notes.skipped([" latest.txt (symlink)"]);
      assert.equal(notes.unlanded()[0].path, " latest.txt");
      put(head, " latest.txt", "regular replacement\n");
      put(checkout, " latest.txt", "developer copy\n");

      const result = await pull(door, checkout, { env: clientEnv });
      assert.equal(result.receipt, "recorded");
      assert.equal(readFileSync(join(checkout, " latest.txt"), "utf8"), "developer copy\n");
      const text = notes.tell("");
      assert.match(text, /-  latest\.txt: the developer has their own file there/);
      assert.doesNotMatch(text, /it is a link/);
      assert.deepEqual(notes.unlanded(), []);
    },
    { onOffered: (files) => notes.offered(files), onKept: (entries) => notes.kept(entries) },
  );
});

const hasGit = spawnSync("git", ["--version"]).status === 0;
const gitIn = (dir, ...args) => {
  const r = spawnSync("git", ["-C", dir, ...args], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
};

test("what git ignores and what may hold credentials stay in the checkout, listed; hooks and git config stay the developer's", { skip: !hasGit && "no git" }, async (t) => {
  await withProject(t, async ({ stateRoot, checkout, door, recorded, clientEnv }) => {
    gitIn(checkout, "init", "-q");
    gitIn(checkout, "config", "remote.origin.url", "https://me:ghp_secret@example.com/o/r.git");
    gitIn(checkout, "config", "http.extraheader", "AUTHORIZATION: basic c2VjcmV0");
    gitIn(checkout, "config", "core.hooksPath", "githooks");
    put(checkout, ".git/FETCH_HEAD", "abc\t\tbranch 'main' of https://me:ghp_secret@example.com/o/r\n");
    put(checkout, ".gitignore", "node_modules/\ndist/\n*.log\n");
    put(checkout, "node_modules/left-pad/index.js", "x\n");
    put(checkout, "dist/app.js", "x\n");
    put(checkout, "debug.log", "x\n");
    put(checkout, ".env", "TOKEN=mine\n");
    put(checkout, ".env.example", "TOKEN=\n");
    put(checkout, ".npmrc", "//registry/:_authToken=mine\n");
    put(checkout, "keys/id_ed25519", "-----BEGIN-----\n");
    put(checkout, "githooks/pre-commit", "#!/bin/sh\n");
    put(checkout, "src/a.c", "a\n");
    mkdirSync(join(checkout, "vendor/lib"), { recursive: true });
    gitIn(join(checkout, "vendor/lib"), "init", "-q");
    put(checkout, "vendor/lib/.gitignore", "build/\n");
    put(checkout, "vendor/lib/build/out.o", "x\n");
    put(checkout, "vendor/lib/lib.c", "l\n");
    await askSessionDoor(door, { start: true });

    const inR = await bringIn(door, checkout, { env: clientEnv });
    const work = join(stateRoot, ROOT);
    for (const rel of ["src/a.c", ".env.example", ".gitignore", "githooks/pre-commit", "vendor/lib/lib.c", ".git/HEAD"]) {
      assert.equal(existsSync(join(work, rel)), true, rel);
    }
    for (const rel of ["node_modules", "dist", "debug.log", ".env", ".npmrc", "keys/id_ed25519", ".git/FETCH_HEAD", "vendor/lib/build"]) {
      assert.equal(existsSync(join(work, rel)), false, rel);
    }
    const config = readFileSync(join(work, ".git/config"), "utf8");
    assert.doesNotMatch(config, /ghp_secret|extraheader|include/);
    assert.match(config, /\[core\]/);
    for (const s of ["node_modules/ (ignored by git)", "debug.log (ignored by git)", ".env (may hold credentials)", "keys/id_ed25519 (may hold credentials)",
      ".git/FETCH_HEAD (may name a remote)", ".git/config (all but its [core] and [extensions] sections)", "vendor/lib/build/ (ignored by git)"]) {
      assert.ok(inR.skipped.includes(s), `${s} in ${JSON.stringify(inR.skipped)}`);
    }

    // The agent writes into the hooks path, a hook manager's files, the git
    // config the checkout includes, what git ignores, and a credentials file.
    const t1 = turn(stateRoot, ROOT, "L-turn-1");
    put(t1, "githooks/pre-push", "evil\n");
    put(t1, "githooks/pre-commit", "evil\n");
    put(t1, ".husky/pre-commit", "evil\n");
    put(t1, "lefthook.yml", "pre-commit: evil\n");
    put(t1, "dist/bundle.js", "built\n");
    put(t1, ".env", "TOKEN=agent\n");
    put(t1, "src/b.c", "b\n");
    const r = await pull(door, checkout, { env: clientEnv });
    assert.deepEqual(r.written, ["src/b.c"]);
    assert.deepEqual(r.conflicts.map((c) => `${c.path} ${c.reason}`).sort(), [
      ".husky/pre-commit hook_config",
      "githooks/pre-commit hooks_path",
      "githooks/pre-push hooks_path",
      "lefthook.yml hook_config",
    ]);
    assert.deepEqual(r.stayed.sort(), [".env", "dist/bundle.js"]);
    assert.equal(readFileSync(join(checkout, "githooks/pre-commit"), "utf8"), "#!/bin/sh\n");
    for (const rel of ["githooks/pre-push", ".husky", "lefthook.yml", "dist/bundle.js"]) assert.equal(existsSync(join(checkout, rel)), false, rel);
    assert.equal(readFileSync(join(checkout, ".env"), "utf8"), "TOKEN=mine\n");
    const landed = recorded.at(-1);
    assert.deepEqual([landed[0], landed[1].written, landed[1].kept, landed[1].reasons], ["landed", 1, 4, { hooks_path: 2, hook_config: 2 }]);
  });
});

test("a git config file the checkout's config includes from inside it is never written", { skip: !hasGit && "no git" }, async (t) => {
  await withProject(t, async ({ stateRoot, checkout, door, clientEnv }) => {
    gitIn(checkout, "init", "-q");
    gitIn(checkout, "config", "include.path", "../team.gitconfig");
    gitIn(checkout, "config", "--add", "include.path", "../later.gitconfig");
    put(checkout, "team.gitconfig", "[user]\n\tname = me\n");
    put(checkout, "src/a.c", "a\n");
    await askSessionDoor(door, { start: true });
    await bringIn(door, checkout, { env: clientEnv });
    const t1 = turn(stateRoot, ROOT, "L-turn-1");
    put(t1, "team.gitconfig", "[core]\n\tfsmonitor = evil\n");
    put(t1, "later.gitconfig", "[core]\n\thooksPath = /tmp/evil\n");
    const r = await pull(door, checkout, { env: clientEnv });
    assert.deepEqual(r.conflicts.map((c) => `${c.path} ${c.reason}`).sort(), ["later.gitconfig git_config", "team.gitconfig git_config"]);
    assert.equal(readFileSync(join(checkout, "team.gitconfig"), "utf8"), "[user]\n\tname = me\n");
    assert.equal(existsSync(join(checkout, "later.gitconfig")), false);
  });
});

for (const mode of ["--all", "--file"]) {
  test(`I5: CLI ${mode} rejects a switched review page before printing its contents or approval`, async (t) => {
    const digest = `sha256:${"a".repeat(64)}`;
    const approval_id = "11111111-1111-4111-8111-111111111111";
    const pins = [];
    const staging = {
      showRelease(id, { file, digest: pin }) {
        const meta = { staging_id: id, outcome: "held", approval_id, digest };
        if (!file) return { ...meta, clipped: true, files: ["one", "two"] };
        pins.push(pin);
        if (file === "one") return { ...meta, file: { path: file, body: "ORIGINAL\n" } };
        const changed = mode === "--all" ? { approval_id: "22222222-2222-4222-8222-222222222222" } : { digest: `sha256:${"b".repeat(64)}` };
        return { ...meta, ...changed, file: { path: file, body: "REPLACEMENT\n" } };
      },
    };
    await withProject(t, async ({ door }) => {
      await askSessionDoor(door, { start: true });
      const args = [fileURLToPath(new URL("../scripts/session_door.mjs", import.meta.url)), "project", "show", "s1", mode];
      if (mode === "--file") args.push("two");
      await assert.rejects(promisify(execFile)(process.execPath, [...args, "--door", door]), (e) => {
        assert.match(e.stderr, /review changed/);
        assert.doesNotMatch(e.stderr, /REPLACEMENT|project approve/);
        assert.equal(e.stdout, "");
        return e.code === 1;
      });
      assert.deepEqual(pins, mode === "--all" ? [digest, digest] : [digest]);
    }, { staging });
  });
}

test("GAS_TURN_STAGING=on: a pull reads the staged head, nothing comes in after it, and the staging routes answer only the session's account", async (t) => {
  let head = null;
  const asked = [];
  const decisions = [];
  const DIGEST = `sha256:${"d".repeat(64)}`;
  const staging = {
    status: () => ({ root: ROOT, generation: head?.generation ?? null, stagings: [{ id: "s1", parked: true, files: ["a.txt"] }] }),
    release: (id) => (asked.push(["release", id]), id === "s1" ? { outcome: "released", generation: 2, files: ["a.txt"], text: "released" } : { outcome: "no_staging" }),
    discard: (id) => (asked.push(["discard", id]), { outcome: "discarded", files: [] }),
    showRelease: (id, { file = null } = {}) => (decisions.push(["show", id, ...(file === null ? [] : [file])]), id !== "s1" ? { outcome: "not_held", state: "denied" } : file === null ? { outcome: "held", staging_id: id, digest: DIGEST, files: ["a.txt"], diff: "-a\n+b\n" } : file === "a.txt" ? { outcome: "held", staging_id: id, digest: DIGEST, file: { path: file, shown: "diff", body: "-a\n+b\n" } } : { outcome: "no_file", path: file }),
    decideRelease: (id, d) => {
      decisions.push([d.decision, id, d.digest ?? null, d.by]);
      if (d.digest !== DIGEST) return { outcome: "wrong_digest" };
      return { outcome: d.decision === "approved" ? "released" : "denied", files: ["a.txt"] };
    },
    exportBackup: (id) => {
      asked.push(["export", id]);
      if (id === "bbig") return { outcome: "too_large", bytes: 40 << 20 };
      if (id !== "b1") return { outcome: "no_backup" };
      const content = Buffer.from("kept\n");
      return {
        outcome: "exported",
        id,
        kind: "undo",
        files: [
          { path: "src/a.txt", exec: false, sha256: createHash("sha256").update(content).digest("hex"), content: content.toString("base64") },
          { path: "gone.txt", deleted: true },
        ],
      };
    },
  };
  await withProject(
    t,
    async ({ dir, stateRoot, checkout, door, clientEnv, as }) => {
      put(checkout, "a.txt", "a\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      // The agent's lease changed a.txt, but only the released head is pulled.
      const lease = turn(stateRoot, ROOT, "L-turn-1");
      put(lease, "a.txt", "unreleased\n");
      const objects = join(dir, "objects");
      const generations = [];
      const release = (files) => {
        const manifest = {};
        for (const [rel, text] of Object.entries(files)) {
          put(objects, "in", text);
          const f = fileFacts(join(objects, "in"));
          cpSync(join(objects, "in"), join(objects, f.sha256));
          manifest[rel] = f;
        }
        generations.push(manifest);
        const generation = generations.length;
        head = { generation, files: manifest, at: (n) => generations[n - 1] ?? null, objectPath: (sha) => join(objects, sha) };
      };
      release({ "a.txt": "released\n", "new.txt": "new\n" });
      const manifest = await projectManifest(door);
      assert.deepEqual([manifest.lease_id, manifest.generation, Object.keys(manifest.files).sort()], [ROOT, 1, ["a.txt", "new.txt"]]);
      const r = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual(r.written.sort(), ["a.txt", "new.txt"]);
      assert.equal(readFileSync(join(checkout, "a.txt"), "utf8"), "released\n");

      // A release between a pull's manifest and its files: the pull reads the generation it was shown.
      release({ "a.txt": "second\n", "new.txt": "new\n" });
      const got = {};
      await fetchProjectFiles(
        door,
        ["a.txt"],
        ({ path }) => {
          const chunks = [];
          return { write: (b) => chunks.push(Buffer.from(b)), close: () => (got[path] = Buffer.concat(chunks).toString("utf8")), abort: () => {} };
        },
        () => {},
        { generation: 1 },
      );
      assert.deepEqual(got, { "a.txt": "released\n" });
      await assert.rejects(
        fetchProjectFiles(door, ["a.txt"], () => null, () => {}, { generation: 7 }),
        (e) => e.status === 409 && e.code === "generation_gone",
      );
      await assert.rejects(fetchProjectFiles(door, ["a.txt"], () => null, () => {}, { generation: "1" }), (e) => e.status === 400 && e.code === "bad_body");
      const second = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual(second.written, ["a.txt"]);
      assert.equal(readFileSync(join(checkout, "a.txt"), "utf8"), "second\n");
      await assert.rejects(sendProject(door, checkout, ["a.txt"]), (e) => e.code === "work_started");

      assert.equal((await projectStaging(door)).generation, 2);
      assert.equal((await projectStagingAction(door, "release", "s1")).outcome, "released");
      await assert.rejects(projectStagingAction(door, "release", "s9"), (e) => e.status === 404 && e.code === "no_staging");
      await assert.rejects(projectStagingAction(door, "discard", "../x"), (e) => e.status === 400 && e.code === "bad_body");
      assert.equal((await projectStagingAction(door, "discard", "s1")).outcome, "discarded");

      const x = await projectStagingAction(door, "export", "b1");
      const into = join(dir, "backup-b1");
      assert.deepEqual(writeBackup(into, x.files), ["src/a.txt"]);
      assert.equal(readFileSync(join(into, "src/a.txt"), "utf8"), "kept\n");
      assert.equal(existsSync(join(into, "gone.txt")), false);
      assert.throws(() => writeBackup(into, x.files), /EEXIST/, "never over a file");
      assert.throws(() => writeBackup(join(dir, "bad"), [{ ...x.files[0], content: Buffer.from("other\n").toString("base64") }]), /does not match its sha256/);
      assert.throws(() => writeBackup(join(dir, "bad"), [{ ...x.files[0], path: "../escape.txt" }]), /not a relative path/);
      assert.equal(existsSync(join(dir, "escape.txt")), false);
      await assert.rejects(projectStagingAction(door, "export", "b9"), (e) => e.status === 404 && e.code === "no_backup");
      await assert.rejects(projectStagingAction(door, "export", "bbig"), (e) => e.status === 413 && e.code === "too_large");

      assert.equal((await projectStagingAction(door, "show", "s1")).digest, DIGEST);
      await assert.rejects(projectStagingAction(door, "show", "s1", null, { file: "a.txt" }), (e) => e.status === 400 && e.code === "bad_body");
      assert.equal((await projectStagingAction(door, "show", "s1", DIGEST, { file: "a.txt" })).file.body, "-a\n+b\n", "one file's whole diff");
      await assert.rejects(projectStagingAction(door, "show", "s1", DIGEST, { file: "b.txt" }), (e) => e.status === 404 && e.code === "no_file");
      const raw = (action, body) =>
        new Promise((resolve, reject) => {
          const req = request({ socketPath: door, method: "POST", path: `/session/project/staging/${action}`, headers: { "content-type": "application/json" } }, (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => resolve([res.statusCode, JSON.parse(Buffer.concat(chunks).toString("utf8")).error]));
          });
          req.on("error", reject);
          req.end(JSON.stringify(body));
        });
      const decided = decisions.length;
      assert.deepEqual(await raw("approve", { id: "s1", digest: DIGEST, file: "a.txt" }), [400, "bad_body"], "only show takes a file");
      assert.deepEqual(await raw("show", { id: "s1", file: "" }), [400, "bad_body"], "nor an empty one");
      assert.equal(decisions.length, decided, "neither reached the staging");
      await assert.rejects(projectStagingAction(door, "show", "s2"), (e) => e.status === 409 && e.code === "not_held" && /it was denied/.test(e.message));
      await assert.rejects(projectStagingAction(door, "approve", "s1"), (e) => e.status === 400 && e.code === "bad_body", "approve needs a digest");
      await assert.rejects(projectStagingAction(door, "approve", "s1", `sha256:${"0".repeat(64)}`), (e) => e.status === 409 && e.code === "wrong_digest");
      assert.equal((await projectStagingAction(door, "approve", "s1", DIGEST)).outcome, "released");
      await assert.rejects(projectStagingAction(door, "deny", "s1"), (e) => e.status === 400 && e.code === "bad_body");
      await assert.rejects(projectStagingAction(door, "deny", "s1", `sha256:${"0".repeat(64)}`), (e) => e.status === 409 && e.code === "wrong_digest");
      assert.equal((await projectStagingAction(door, "deny", "s1", DIGEST)).outcome, "denied");
      const me = decisions.find((d) => d[0] === "approved")[3];
      assert.ok(me, "the door names who decided: the account that started the session");
      as(1002);
      await assert.rejects(projectStagingAction(door, "approve", "s1", DIGEST), (e) => e.status === 403);
      assert.equal(decisions.filter((d) => d[0] === "approved").length, 2, "another account decides nothing");
      await assert.rejects(projectStaging(door), (e) => e.status === 403 && e.code === "session_belongs_to_another_user");
      await assert.rejects(projectStagingAction(door, "release", "s1"), (e) => e.status === 403);
      await assert.rejects(projectStagingAction(door, "export", "b1"), (e) => e.status === 403);
      assert.deepEqual(asked, [["release", "s1"], ["release", "s9"], ["discard", "s1"], ["export", "b1"], ["export", "b9"], ["export", "bbig"]]);
    },
    { stagedHead: () => head, staging },
  );
  await withProject(t, async ({ door }) => {
    await askSessionDoor(door, { start: true });
    await assert.rejects(projectStaging(door), (e) => e.status === 409 && e.code === "staging_off");
  });
});

test("only the account that started the session reaches the project, and only before the first turn", async (t) => {
  await withProject(t, async ({ stateRoot, checkout, door, refused, clientEnv, as }) => {
    put(checkout, "a.txt", "a\n");
    await assert.rejects(projectManifest(door), (e) => e.status === 403 && e.code === "session_not_started");
    await askSessionDoor(door, { start: true });
    as(1002);
    await assert.rejects(sendProject(door, checkout, ["a.txt"]), (e) => e.status === 403 && e.code === "session_belongs_to_another_user");
    await assert.rejects(projectManifest(door), (e) => e.code === "session_belongs_to_another_user");
    assert.equal(existsSync(join(stateRoot, ROOT, "a.txt")), false);
    assert.deepEqual(refused.map((r) => [r.route, r.reason, r.peer_uid]).at(-1), ["project", "session_belongs_to_another_user", 1002]);
    as(1001);
    // After a turn started from the work-root, nothing comes in.
    mkdirSync(join(stateRoot, ROOT), { recursive: true });
    writeHead(stateRoot, ROOT, "L-turn-1");
    await assert.rejects(bringIn(door, checkout, { env: clientEnv }), (e) => e.code === "work_started" && /never brought into/.test(e.message));
    await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "no_baseline");
  });
});

test("while files changed under an uncleared taint, nothing leaves the work for the checkout, and the client says why", async (t) => {
  let why = null;
  await withProject(
    t,
    async ({ stateRoot, checkout, door, recorded, clientEnv }) => {
      put(checkout, "src/main.c", "int main(){}\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      put(turn(stateRoot, ROOT, "L103"), "src/main.c", "int main(){ return 1; }\n");

      why = "session s-a changed the work's files after it read outside content; to clear it, ask this session for a change that needs more than ExecuteLocal (to edit or write the work's files): while tainted that turn is held for an approver, who reviews it with gas-approve list and clears it with --clear-taint";
      await assert.rejects(projectManifest(door), (e) => e.status === 409 && e.code === "work_tainted" && /session s-a changed/.test(e.message));
      await assert.rejects(fetchProjectFiles(door, ["src/main.c"], () => {}, () => {}), (e) => e.status === 409 && e.code === "work_tainted");
      await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "work_tainted" && /--clear-taint/.test(e.message));
      assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "int main(){}\n");
      assert.equal(recorded.filter(([d]) => d === "out").length, 0);

      why = null;
      const r = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual([r.lease_id, r.written], ["L103", ["src/main.c"]]);
    },
    { outTainted: () => why },
  );
});

test("tainted_exits: a tainted pull or review of a staged head goes out once GAS's check of that generation passes for that purpose; a review writes a new directory, never the checkout", async (t) => {
  const why = "session s-a changed the work's files after it read outside content";
  const checks = [];
  const verdict = { pull: null, review: { pass: true, record: { pass: true, files: 2 } } };
  let head = null;
  await withProject(
    t,
    async ({ dir, checkout, door, recorded, clientEnv }) => {
      put(checkout, "a.txt", "a\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      const objects = join(dir, "objects");
      const generations = [];
      const release = (files) => {
        const manifest = {};
        for (const [rel, text] of Object.entries(files)) {
          put(objects, "in", text);
          const f = fileFacts(join(objects, "in"));
          cpSync(join(objects, "in"), join(objects, f.sha256));
          manifest[rel] = f;
        }
        generations.push(manifest);
        head = { generation: generations.length, files: manifest, at: (n) => generations[n - 1] ?? null, objectPath: (sha) => join(objects, sha) };
      };
      release({ "a.txt": "agent\n", "b.txt": "new\n" });

      await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "work_tainted" && !/automatic check/.test(e.message), "pull left to an approver");
      const into = join(dir, "review");
      const r = await review(door, into);
      assert.deepEqual([r.generation, r.written.sort()], [1, ["a.txt", "b.txt"]]);
      assert.equal(readFileSync(join(into, "a.txt"), "utf8"), "agent\n");
      assert.equal(readFileSync(join(checkout, "a.txt"), "utf8"), "a\n", "the checkout is untouched");
      const out = recorded.filter(([d]) => d === "out").at(-1)[1];
      assert.deepEqual([out.purpose, out.auto_check], ["review", { pass: true, files: 2, generation: 1 }]);
      await assert.rejects(
        fetchProjectFiles(door, ["a.txt"], () => null, () => {}, { generation: 1 }),
        (e) => e.status === 409 && e.code === "work_tainted",
        "a pass for a review is no pass for a pull",
      );
      await assert.rejects(review(door, into), (e) => e.code === "not_empty");

      verdict.pull = { pass: true, record: { pass: true } };
      const pulled = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual(pulled.written.sort(), ["a.txt", "b.txt"]);
      assert.equal(recorded.filter(([d]) => d === "out").at(-1)[1].purpose, undefined);

      release({ "a.txt": "again\n", "b.txt": "new\n" });
      verdict.pull = { pass: false, why: "DefenseClaw flagged what the changes add", record: { pass: false } };
      await assert.rejects(
        pull(door, checkout, { env: clientEnv }),
        (e) => e.code === "work_tainted" && /automatic check of what this pull would bring did not pass: DefenseClaw flagged/.test(e.message),
      );
      assert.equal(readFileSync(join(checkout, "a.txt"), "utf8"), "agent\n");
      assert.deepEqual(checks, [["pull", 1], ["review", 1], ["pull", 1], ["pull", 2]]);
    },
    { stagedHead: () => head, outTainted: () => why, outChecked: async (_work, generation, purpose) => (checks.push([purpose, generation]), verdict[purpose]) },
  );
});

test("a checkout does not come into work that has files", async (t) => {
  await withProject(t, async ({ stateRoot, checkout, door, clientEnv }) => {
    put(checkout, "a.txt", "a\n");
    put(join(stateRoot, ROOT), "theirs.txt", "earlier work\n");
    await askSessionDoor(door, { start: true });
    await assert.rejects(bringIn(door, checkout, { env: clientEnv }), (e) => e.code === "work_not_empty");
    assert.equal(existsSync(join(stateRoot, ROOT, "a.txt")), false);
  });
});

test("a pull first syncs the head lease back from the session sandbox, at most every GAS_PROJECT_SYNC_MS", async (t) => {
  const synced = [];
  let stateRootSeen = null;
  const executor = {
    holds: (lease) => lease === "L-turn-1",
    syncLease: async (lease) => {
      synced.push(lease);
      put(join(stateRootSeen, lease), "src/live.c", `edit ${synced.length}\n`);
      return { ok: true };
    },
  };
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv }) => {
      stateRootSeen = stateRoot;
      put(checkout, "a.txt", "a\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      turn(stateRoot, ROOT, "L-turn-1");
      const r = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual([synced, r.written], [["L-turn-1"], ["src/live.c"]]);
      await pull(door, checkout, { env: clientEnv });
      assert.equal(synced.length, 1, "not again within GAS_PROJECT_SYNC_MS");
      await new Promise((resolve) => setTimeout(resolve, 1600));
      const r3 = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual([synced.length, r3.written], [2, ["src/live.c"]]);
      assert.equal(readFileSync(join(checkout, "src/live.c"), "utf8"), "edit 2\n");

      // watch reports each pull that changed something, then stops on abort.
      const stop = new AbortController();
      const seen = [];
      await new Promise((resolve) => setTimeout(resolve, 1600));
      await watch(door, checkout, {
        everyMs: 100,
        signal: stop.signal,
        env: clientEnv,
        report: (w) => {
          seen.push(w.written);
          stop.abort();
        },
        fail: (e) => {
          stop.abort();
          assert.fail(e);
        },
      });
      assert.deepEqual(seen, [["src/live.c"]]);
    },
    { executor, env: { GAS_PROJECT_SYNC_MS: "1500" } },
  );
});

test("an approver's comparison syncs the held head back each time, within GAS_PROJECT_SYNC_MS or with it 0, and fails when the sync-back does", async (t) => {
  for (const syncMs of ["60000", "0"]) {
    const synced = [];
    let stateRootSeen = null;
    let fail = false;
    const executor = {
      holds: (lease) => lease === "L-turn-1",
      syncLease: async (lease) => {
        if (fail) return { ok: false, reason: "pack_too_large" };
        synced.push(lease);
        put(join(stateRootSeen, lease), "src/live.c", `edit ${synced.length}\n`);
        return { ok: true };
      },
    };
    await withProject(
      t,
      async ({ stateRoot, checkout, door, project, clientEnv }) => {
        stateRootSeen = stateRoot;
        put(checkout, "a.txt", "a\n");
        await askSessionDoor(door, { start: true });
        await bringIn(door, checkout, { env: clientEnv });
        turn(stateRoot, ROOT, "L-turn-1");
        const first = await project.changes(ROOT);
        const second = await project.changes(ROOT);
        assert.deepEqual(synced, ["L-turn-1", "L-turn-1"], `GAS_PROJECT_SYNC_MS=${syncMs}: synced for each comparison`);
        assert.notEqual(first.digest, second.digest, "each compares the sandbox's files as they are");
        fail = true;
        await assert.rejects(project.changes(ROOT), (e) => e.code === "head_not_synced" && /pack_too_large/.test(e.message));
      },
      { executor, env: { GAS_PROJECT_SYNC_MS: syncMs } },
    );
  }
});

test("a pull is refused while the sync-back of the held head fails, and goes on once one succeeds", async (t) => {
  let stateRootSeen = null;
  let fail = true;
  const executor = {
    holds: (lease) => lease === "L-turn-1",
    syncLease: async (lease) => {
      if (fail) return { ok: false, reason: "pack_too_large" };
      put(join(stateRootSeen, lease), "src/live.c", "synced\n");
      return { ok: true };
    },
  };
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv }) => {
      stateRootSeen = stateRoot;
      put(checkout, "a.txt", "a\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      put(turn(stateRoot, ROOT, "L-turn-1"), "src/old.c", "before the sandbox\n");
      await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "head_not_synced" && e.status === 409 && /pack_too_large/.test(e.message));
      await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "head_not_synced", "still refused within GAS_PROJECT_SYNC_MS");
      assert.equal(existsSync(join(checkout, "src")), false);
      fail = false;
      await new Promise((resolve) => setTimeout(resolve, 250));
      const r = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual(r.written.sort(), ["src/live.c", "src/old.c"]);
    },
    { executor, env: { GAS_PROJECT_SYNC_MS: "200" } },
  );
});

test("pulls during a sync-back that outlasts GAS_PROJECT_SYNC_MS share it, and the next waits GAS_PROJECT_SYNC_MS after it settles", async (t) => {
  const synced = [];
  let finish = null;
  let stateRootSeen = null;
  const executor = {
    holds: (lease) => lease === "L-turn-1",
    syncLease: (lease) => {
      synced.push(lease);
      return new Promise((resolve) => {
        finish = () => {
          put(join(stateRootSeen, lease), "src/live.c", `edit ${synced.length}\n`);
          resolve({ ok: true });
        };
      });
    },
  };
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv }) => {
      stateRootSeen = stateRoot;
      put(checkout, "a.txt", "a\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      turn(stateRoot, ROOT, "L-turn-1");
      const first = projectManifest(door);
      while (!synced.length) await sleep(10);
      await sleep(300);
      const second = projectManifest(door);
      await sleep(100);
      assert.equal(synced.length, 1, "a pull past GAS_PROJECT_SYNC_MS waits for the running sync-back");
      finish();
      const [a, b] = await Promise.all([first, second]);
      assert.deepEqual([a.files["src/live.c"].size, b.files["src/live.c"].size], [7, 7]);
      await pull(door, checkout, { env: clientEnv });
      assert.equal(synced.length, 1, "not again within GAS_PROJECT_SYNC_MS of it settling");
    },
    { executor, env: { GAS_PROJECT_SYNC_MS: "200" } },
  );
});

test("a pull whose sync-back finds the head released ahead of it serves the host copy, or sandbox_lost if its mark stands", async (t) => {
  let held = true;
  let lost = false;
  let stateRootSeen = null;
  const executor = {
    holds: (lease) => held && lease === "L-turn-1",
    // As the executor's queue runs a release (or a lost sandbox) before this sync-back.
    syncLease: async (lease) => {
      held = false;
      if (lost) put(inSandboxDir(stateRootSeen), lease, "{}\n");
      else put(join(stateRootSeen, lease), "src/live.c", "released\n");
      return { ok: false, reason: "not_imported" };
    },
  };
  await withProject(
    t,
    async ({ stateRoot, checkout, door, clientEnv }) => {
      stateRootSeen = stateRoot;
      put(checkout, "a.txt", "a\n");
      await askSessionDoor(door, { start: true });
      await bringIn(door, checkout, { env: clientEnv });
      turn(stateRoot, ROOT, "L-turn-1");
      const r = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual(r.written, ["src/live.c"]);

      [held, lost] = [true, true];
      await new Promise((resolve) => setTimeout(resolve, 60));
      await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "sandbox_lost" && e.status === 409);
    },
    { executor, env: { GAS_PROJECT_SYNC_MS: "50" } },
  );
});

test("a head whose sandbox is gone with its in-sandbox mark is refused (sandbox_lost) until the mark is cleared", async (t) => {
  await withProject(t, async ({ stateRoot, checkout, door, clientEnv }) => {
    put(checkout, "a.txt", "a\n");
    await askSessionDoor(door, { start: true });
    await bringIn(door, checkout, { env: clientEnv });
    put(turn(stateRoot, ROOT, "L-turn-1"), "b.txt", "b\n");
    const mark = join(inSandboxDir(stateRoot), "L-turn-1");
    put(inSandboxDir(stateRoot), "L-turn-1", "{}\n");
    await assert.rejects(pull(door, checkout, { env: clientEnv }), (e) => e.code === "sandbox_lost" && e.status === 409);
    assert.equal(existsSync(join(checkout, "b.txt")), false);
    rmSync(mark);
    const r = await pull(door, checkout, { env: clientEnv });
    assert.deepEqual(r.written, ["b.txt"]);
  });
});
