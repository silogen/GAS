// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A developer's checkout in and out of a session at the session door (GAS #103):
// in before the first turn, the work head's edits out into the checkout, only
// for the account that started the session.

import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { askSessionDoor, createSessionDoor, projectManifest, sendProject, sessionDoorFromEnv } from "./session_door.js";
import { createProjectDoor } from "./project_door.js";
import { bringIn, pull, watch } from "./project_client.js";
import { writeHead } from "./tool_plane/workspace_seed.js";

const ACCOUNTS = { 990: "gas", 1001: "alice", 1002: "bob" };
const lookupAccount = (uid) => (ACCOUNTS[uid] ? { name: ACCOUNTS[uid], uid } : null);
const ROOT = "L-root-1";

const put = (root, rel, text) => {
  mkdirSync(join(root, rel, ".."), { recursive: true });
  writeFileSync(join(root, rel), text);
};

async function withProject(t, fn, { executor = null, env = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "project-door-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateRoot = join(dir, "state");
  const checkout = join(dir, "checkout");
  mkdirSync(stateRoot);
  mkdirSync(checkout);
  let peer = { uid: 1001, pid: 4242 };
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
  const recorded = [];
  const refused = [];
  const project = createProjectDoor({ stateRoot, identity, executor, record: (d, m) => recorded.push([d, m]), env });
  const path = process.platform === "win32" ? `\\\\.\\pipe\\gas-project-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, "door.sock");
  const door = createSessionDoor({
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
  t.after(() => door.close());
  const clientEnv = { XDG_STATE_HOME: join(dir, "xdg") };
  await fn({ dir, stateRoot, checkout, door: path, recorded, refused, clientEnv, as: (uid) => (peer = { uid, pid: 1 }) });
}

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
    assert.deepEqual(recorded.at(-1).slice(0, 1), ["out"]);
    assert.equal(recorded.at(-1)[1].files, 2);

    // The developer edits main.c while turn 2 edits it too: theirs is kept.
    const t2 = turn(stateRoot, "L-turn-1", "L-turn-2");
    put(t2, "src/main.c", "agent v3\n");
    put(t2, "src/util.c", "void f(){return;}\n");
    put(checkout, "src/main.c", "developer v3\n");
    const r2 = await pull(door, checkout, { env: clientEnv });
    assert.deepEqual([r2.written, r2.conflicts], [["src/util.c"], [{ path: "src/main.c", reason: "changed_in_checkout" }]]);
    assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "developer v3\n");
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
      await new Promise((resolve) => setTimeout(resolve, 250));
      const r3 = await pull(door, checkout, { env: clientEnv });
      assert.deepEqual([synced.length, r3.written], [2, ["src/live.c"]]);
      assert.equal(readFileSync(join(checkout, "src/live.c"), "utf8"), "edit 2\n");

      // watch reports each pull that changed something, then stops on abort.
      const stop = new AbortController();
      const seen = [];
      await new Promise((resolve) => setTimeout(resolve, 250));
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
    { executor, env: { GAS_PROJECT_SYNC_MS: "200" } },
  );
});
