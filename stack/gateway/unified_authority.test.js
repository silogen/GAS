// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Live-A shape without Claude: catalog children, ordinal on run, bind-for-call,
// revoke Testing, sibling continues, process holder restored, bodies not in mcpText.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway, leaseChannelSock } from "./unified_server.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { catalogSessionView } from "../shared/run_authority.js";
import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";
import { readHead } from "./tool_plane/workspace_seed.js";
import { askSessionDoor, projectManifest } from "./session_door.js";
import { bringIn, pull } from "./project_client.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const JEV_REPLAY = join(HERE, "../demos/jev_broker_poster/jev.replay.json");
const CATALOG = join(HERE, "../catalog/deskside.catalog.json");

const okExec = async () => ({
  code: 0,
  stdout: "SECRET_FROM_TESTING",
  stderr: "",
  stderrRaw: "",
  stdoutRaw: "",
  timedOut: false,
  durationMs: 1,
});

test("unified: catalog ordinal binds for the call; revoke Testing; Investigation continues", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "sibling-revoke",
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    GAS_POLICY_ENGINES: "none",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await gw.ensureSession();
    const minted = (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
    assert.deepEqual(
      minted.map((a) => `${a.role_id}:${a.label}:${a.lease_id}`).sort(),
      ["0:Investigation:L102", "1:Testing:L103"],
    );
    const holder = gw.identity.lineage.lease_id;
    assert.notEqual(holder, "L102");
    assert.notEqual(holder, "L103");

    const testing = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(testing.ran, true);
    assert.equal(testing.event.lease_id, "L103");
    assert.equal(testing.mcpText.includes("SECRET_FROM_TESTING"), false, "a bound call returns hashes, not output");
    assert.equal(gw.identity.lineage.lease_id, holder);
    const unbound = await gw.runTool("echo notes");
    assert.ok(unbound.mcpText.includes("SECRET_FROM_TESTING"), "an unbound call returns its output");

    const revoked = gw.sink.applyLeaseCommand({
      command_id: "revoke:L103",
      op: LEASE_OP.revoke,
      lease_id: "L103",
    });
    assert.equal(revoked.ok, true);

    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 1);
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");
    assert.equal(after.event.lease_id, "L103");
    assert.equal(after.durable.sqliteOk, true);
    assert.equal(gw.identity.lineage.lease_id, holder);

    const inv = await gw.runTool("ls", undefined, null, 0);
    assert.equal(inv.ran, true);
    assert.equal(inv.event.lease_id, "L102");
    assert.equal(gw.identity.lineage.lease_id, holder);

    const mislabeled = await gw.runTool("ls", undefined, null, "Testing");
    assert.equal(mislabeled.ran, true);
    assert.equal(mislabeled.event.lease_id, "L102");

    const catalog = loadCatalogFile(defaultCatalogPath());
    const view = catalogSessionView(
      gw.identity.catalogAdmit,
      (id) => gw.sink.leases().get(id),
      catalog,
    );
    const testingRow = view.authorities.find((a) => a.role_id === 1);
    assert.equal(testingRow.state, "DRAINING");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const mismatch = db.prepare(`SELECT COUNT(*) AS n FROM events WHERE event='axis.lineage.authority_mismatch'`).get().n;
    assert.ok(mismatch >= 1);
    const refused = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.lease_id')='L103'
         AND json_extract(data,'$.admission.reason')='lease_revoked'`,
      )
      .get().n;
    assert.equal(refused, 1);
    db.close();
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified: with LEMON_CLASSIFY=off, the catalog children work on the checkout and Testing's edits come back to it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "project-catalog",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GATEWAY_SESSION_DOOR:
      process.platform === "win32" ? `\\\\.\\pipe\\gas-project-catalog-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, "door.sock"),
  };
  // `cat <rel>` reads and `edit <rel> <text>` writes the call's directory.
  const fileExec = async (command, ctx = {}) => {
    const [verb, rel, ...text] = command.split(" ");
    const path = join(ctx.cwd, rel);
    if (verb === "edit") writeFileSync(path, `${text.join(" ")}\n`);
    const stdout = existsSync(path) ? readFileSync(path, "utf8") : "";
    return { code: stdout ? 0 : 1, stdout, stderr: "", stderrRaw: "", stdoutRaw: stdout, timedOut: false, durationMs: 1 };
  };
  const gw = createUnifiedGateway({
    env,
    exec: fileExec,
    sessionDoor: { readPeer: () => ({ uid: 1001, gid: 1001, pid: 4242 }), lookupAccount: (uid) => (uid === 1001 ? { name: "alice", uid } : null) },
  });
  const checkout = join(dir, "checkout");
  mkdirSync(join(checkout, "src"), { recursive: true });
  writeFileSync(join(checkout, "src/main.c"), "int main(void) { return 0; }\n");
  const clientEnv = { XDG_STATE_HOME: join(dir, "xdg") };
  try {
    await gw.door.listen();
    assert.equal((await askSessionDoor(gw.door.path, { start: true })).status, 200);
    await bringIn(gw.door.path, checkout, { env: clientEnv });
    const root = gw.identity.lineage.lease_id;
    assert.equal(readFileSync(join(env.AXIS_STATE_ROOT, root, "src/main.c"), "utf8"), "int main(void) { return 0; }\n");

    const inv = await gw.runTool("cat src/main.c", undefined, null, 0);
    assert.equal(inv.ran, true);
    assert.equal(inv.event.lease_id, "L102");
    assert.equal(inv.result.stdout, "int main(void) { return 0; }\n");
    assert.equal(readHead(env.AXIS_STATE_ROOT, root), null, "a ReadOnly child does not take the head");
    const testing = await gw.runTool("edit src/main.c int main(void) { return 1; }", undefined, null, 1);
    assert.equal(testing.event.lease_id, "L103");
    assert.equal(testing.result.stdout, "int main(void) { return 1; }\n", "Testing started from the checkout's files");
    assert.equal(readHead(env.AXIS_STATE_ROOT, root), "L103", "Testing, the one child that may change files, holds the work's edits");
    const unclaimed = await gw.runTool("cat src/main.c");
    assert.equal(unclaimed.event.lease_id, "L102");
    assert.equal(unclaimed.result.stdout, "int main(void) { return 0; }\n", "a child is a copy taken at its first call");

    const pulled = await pull(gw.door.path, checkout, { env: clientEnv });
    assert.deepEqual([pulled.lease_id, pulled.written], ["L103", ["src/main.c"]]);
    assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "int main(void) { return 1; }\n");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const seeds = db
      .prepare("SELECT data FROM events WHERE event='axis.workspace_seed' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data));
    db.close();
    assert.deepEqual(
      seeds.map((s) => [s.lease_id, s.source_lease_id, s.files, s.head_advanced]),
      [["L102", root, 1, false], ["L103", root, 1, true]],
    );

    // A session whose AXIS_TASK minted two children that may change files.
    const admit = gw.identity.catalogAdmit;
    admit.authorities = [...admit.authorities, { label: "Remediation", mint: true, lease_id: "L104", envelope: "WriteCapable" }];
    await assert.rejects(pull(gw.door.path, checkout, { env: clientEnv }), (e) => e.status === 409 && e.code === "work_ambiguous" && /L103, L104/.test(e.message));
    assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "int main(void) { return 1; }\n");
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified: a second desk user's checkout comes into work of their own and back to them; the first desk user reaches none of it, then or after a restart", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-desk-user-"));
  const deskUsers = join(dir, "desk-users");
  writeFileSync(deskUsers, "alice\nbob\n");
  const base = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_USER: "alice",
    GATEWAY_DESK_USERS_FILE: deskUsers,
    LEMON_CLASSIFY: "off",
    GAS_POLICY_ENGINES: "none",
    GAS_LAYOUT: "user",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
  };
  const doorPath = (name) =>
    process.platform === "win32" ? `\\\\.\\pipe\\gas-${name}-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, `${name}.sock`);
  const accounts = { 1001: "alice", 1002: "bob" };
  let peer = null;
  const as = (uid) => (peer = { uid, gid: uid, pid: 4000 + uid });
  const sessionDoor = { readPeer: () => peer, lookupAccount: (uid) => (accounts[uid] ? { name: accounts[uid], uid } : null) };
  const fileExec = async (command, ctx = {}) => {
    const [verb, rel, ...text] = command.split(" ");
    const path = join(ctx.cwd, rel);
    if (verb === "edit") writeFileSync(path, `${text.join(" ")}\n`);
    const stdout = existsSync(path) ? readFileSync(path, "utf8") : "";
    return { code: stdout ? 0 : 1, stdout, stderr: "", stderrRaw: "", stdoutRaw: stdout, timedOut: false, durationMs: 1 };
  };
  const checkoutOf = (who, text) => {
    const checkout = join(dir, `${who}-checkout`);
    mkdirSync(join(checkout, "src"), { recursive: true });
    writeFileSync(join(checkout, "src/main.c"), text);
    return checkout;
  };
  const bobCheckout = checkoutOf("bob", "int main(void) { return 0; }\n");
  const aliceCheckout = checkoutOf("alice", "int alice(void) { return 0; }\n");
  const bobEnv = { XDG_STATE_HOME: join(dir, "bob-xdg") };
  const aliceEnv = { XDG_STATE_HOME: join(dir, "alice-xdg") };
  const open = [];
  try {
    // bob, the desk user the installer did not name, starts the session first.
    const gw = createUnifiedGateway({
      env: {
        ...base,
        AXIS_SESSION: "desk-bob",
        AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
        AXIS_JEV_REPLAY: JEV_REPLAY,
        AXIS_CATALOG: CATALOG,
        AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
        GATEWAY_SESSION_DOOR: doorPath("desk-bob"),
      },
      exec: fileExec,
      sessionDoor,
    });
    open.push(gw);
    await gw.door.listen();
    as(1002);
    const started = await askSessionDoor(gw.door.path, { start: true });
    assert.equal(started.status, 200);
    assert.deepEqual([started.body.user, started.body.uid], ["bob", 1002]);
    const bobIn = await bringIn(gw.door.path, bobCheckout, { env: bobEnv });
    const bobRoot = gw.identity.lineage.lease_id;
    assert.equal(bobIn.root, bobRoot);
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobRoot, "src/main.c"), "utf8"), "int main(void) { return 0; }\n");

    // alice is a desk user too, and AXIS_USER names her, but this session is bob's.
    as(1001);
    await assert.rejects(projectManifest(gw.door.path), (e) => e.status === 403 && e.code === "session_belongs_to_another_user");
    await assert.rejects(bringIn(gw.door.path, aliceCheckout, { env: aliceEnv }), (e) => e.code === "session_belongs_to_another_user");
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobRoot, "src/main.c"), "utf8"), "int main(void) { return 0; }\n");

    as(1002);
    const edited = await gw.runTool("edit src/main.c int main(void) { return 1; }", undefined, null, 1);
    assert.equal(edited.event.lease_id, "L103");
    assert.equal(readHead(base.AXIS_STATE_ROOT, bobRoot), "L103");
    const pulled = await pull(gw.door.path, bobCheckout, { env: bobEnv });
    assert.deepEqual([pulled.lease_id, pulled.written, pulled.receipt], ["L103", ["src/main.c"], "recorded"]);
    assert.equal(readFileSync(join(bobCheckout, "src/main.c"), "utf8"), "int main(void) { return 1; }\n");
    assert.equal(readFileSync(join(aliceCheckout, "src/main.c"), "utf8"), "int alice(void) { return 0; }\n");
    open.splice(open.indexOf(gw), 1);
    await gw.close();

    // After a restart on the same state and ledger, alice starts first.
    const gw2 = createUnifiedGateway({ env: { ...base, AXIS_SESSION: "desk-alice", GATEWAY_SESSION_DOOR: doorPath("desk-alice") }, exec: fileExec, sessionDoor });
    open.push(gw2);
    await gw2.door.listen();
    as(1001);
    const listed = await askSessionDoor(gw2.door.path, { work: true });
    assert.deepEqual(listed.body.you, { uid: 1001, user: "alice" });
    assert.ok(!listed.body.work.some((w) => w.lease_id === bobRoot), "bob's work is not offered to alice");
    const resumed = await askSessionDoor(gw2.door.path, { start: true, resume: bobRoot });
    assert.deepEqual([resumed.body.user, resumed.body.lease_id, resumed.body.unbound?.code], ["alice", null, "principal_mismatch"]);
    await assert.rejects(bringIn(gw2.door.path, aliceCheckout, { env: aliceEnv }), (e) => e.status === 409 && e.code === "no_work");
    const fresh = await askSessionDoor(gw2.door.path, { start: true, newWork: true });
    const aliceRoot = fresh.body.lease_id;
    assert.ok(aliceRoot && aliceRoot !== bobRoot, "alice's own new work");
    const aliceIn = await bringIn(gw2.door.path, aliceCheckout, { env: aliceEnv });
    assert.equal(aliceIn.root, aliceRoot);
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, aliceRoot, "src/main.c"), "utf8"), "int alice(void) { return 0; }\n");
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, bobRoot, "src/main.c"), "utf8"), "int main(void) { return 0; }\n", "bob's work-root is untouched");
    assert.deepEqual(Object.keys((await projectManifest(gw2.door.path)).files), ["src/main.c"]);
    assert.equal(readFileSync(join(base.AXIS_STATE_ROOT, "L103", "src/main.c"), "utf8"), "int main(void) { return 1; }\n", "nor are bob's edits");
    open.splice(open.indexOf(gw2), 1);
    await gw2.close();

    const db = new Database(base.AUDIT_DB, { readonly: true });
    const owner = (id) => {
      const r = db.prepare("SELECT principal_user, principal_uid, principal_source FROM leases WHERE lease_id = ?").get(id);
      return [r.principal_user, r.principal_uid, r.principal_source];
    };
    assert.deepEqual(owner(bobRoot), ["bob", 1002, "kernel"], "bob's root is his, not AXIS_USER's");
    assert.deepEqual(owner("L103"), ["bob", 1002, "kernel"]);
    assert.deepEqual(owner(aliceRoot), ["alice", 1001, "kernel"]);
    const project = db
      .prepare("SELECT event, data FROM events WHERE event IN ('axis.project_in', 'axis.project_out', 'axis.project_landed') ORDER BY id")
      .all()
      .map((r) => ({ event: r.event, ...JSON.parse(r.data) }));
    assert.deepEqual(
      project.map((e) => [e.event, e.lease_id, e.identity.user, e.identity.uid, e.identity.user_source]),
      [
        ["axis.project_in", bobRoot, "bob", 1002, "kernel"],
        ["axis.project_out", "L103", "bob", 1002, "kernel"],
        ["axis.project_landed", "L103", "bob", 1002, "kernel"],
        ["axis.project_in", aliceRoot, "alice", 1001, "kernel"],
      ],
    );
    const refused = db
      .prepare("SELECT data FROM events WHERE event = 'axis.session_door' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data).refused)
      .filter((r) => r?.route === "project");
    assert.deepEqual(
      refused.map((r) => [r.reason, r.peer_uid, r.peer_user]),
      [["session_belongs_to_another_user", 1001, "alice"], ["session_belongs_to_another_user", 1001, "alice"]],
    );
    db.close();
  } finally {
    for (const g of open) await g.close().catch(() => {});
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

test("unified: a turn that rebinds the session mid-call neither changes the call's lease nor is undone by it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-race-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "rebind-race",
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    GAS_POLICY_ENGINES: "none",
  };
  let gw;
  const nextTurn = { lease_id: "L-NEXT-TURN", parent_lease_id: null, lease_epoch: 1, envelope: "ReadOnly" };
  const rebindingExec = async () => {
    gw.identity.bindLease(nextTurn);
    return okExec();
  };
  gw = createUnifiedGateway({ env, exec: rebindingExec });
  try {
    await gw.ensureSession();
    const out = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(out.event.lease_id, "L103", "the call keeps the lease it started with");
    assert.equal(gw.identity.lineage.lease_id, "L-NEXT-TURN", "the call's catalog bind does not undo the new turn");
    assert.equal(gw.identity.lineage.envelope, "ReadOnly");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("HARNESS_IN_VM session channel ignores guest authority; lease socket forces bind", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-lease-ch-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "lease-channel",
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    HARNESS_IN_VM: "1",
    GAS_POLICY_ENGINES: "none",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await gw.ensureSession();
    const forged = await gw.runTool("echo SESSION_CLAIM", undefined, null, 1);
    assert.equal(forged.ran, true);
    assert.equal(forged.event.lease_id, "L102", "session socket must not honor guest Testing ordinal");
    const testing = await gw.runTool("echo ON_L103", undefined, null, 0, "L103");
    assert.equal(testing.ran, true);
    assert.equal(testing.event.lease_id, "L103");
    const missing = await gw.runTool("echo NOPE", undefined, null, 1, "L999");
    assert.equal(missing.ran, false);
    assert.equal(missing.event.block_reason, "unknown_lease");
    if (process.platform !== "win32") {
      const ch = join(dir, "channel");
      mkdirSync(ch, { recursive: true, mode: 0o700 });
      await gw.bindLeaseChannels(ch);
      assert.equal(existsSync(leaseChannelSock(ch, "L102")), true);
      assert.equal(existsSync(leaseChannelSock(ch, "L103")), true);
    }
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("in-flight Testing finishes after revoke; next admit is lease_revoked (not a stop button)", { timeout: 15_000 }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-inflight-"));
  let releaseExec;
  const started = new Promise((resolve) => {
    releaseExec = resolve;
  });
  const delayedExec = async () => {
    releaseExec();
    await new Promise((r) => setTimeout(r, 400));
    return {
      code: 0,
      stdout: "INFLIGHT_DONE",
      stderr: "",
      stderrRaw: "",
      stdoutRaw: "INFLIGHT_DONE",
      timedOut: false,
      durationMs: 400,
    };
  };
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "inflight-revoke",
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    GAS_POLICY_ENGINES: "none",
  };
  const gw = createUnifiedGateway({ env, exec: delayedExec });
  try {
    await gw.ensureSession();
    const running = gw.runTool("sleep-inflight", undefined, null, 1);
    await started;
    const revoked = gw.sink.applyLeaseCommand({
      command_id: "revoke:L103:inflight",
      op: LEASE_OP.revoke,
      lease_id: "L103",
    });
    assert.equal(revoked.ok, true);
    const inflight = await running;
    assert.equal(inflight.ran, true, "in-flight AXIS must finish after revoke");
    assert.equal(inflight.event.lease_id, "L103");
    assert.equal(inflight.event.block_reason, null);

    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 1);
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");

    const sibling = await gw.runTool("echo SIBLING_OK", undefined, null, 0);
    assert.equal(sibling.ran, true);
    assert.equal(sibling.event.lease_id, "L102");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

function classifiedEnv(dir, session, extra = {}) {
  return {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    GAS_POLICY_ENGINES: "none",
    ...extra,
  };
}

test("a classified Testing turn keeps its own row on the turn lease, and a revoked child refuses", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-turn-row-"));
  const gw = createUnifiedGateway({ env: classifiedEnv(dir, "turn-row"), exec: okExec });
  try {
    await gw.classifyRequest({ messages: [{ role: "user", content: "run the pytest suite and build the project" }] });
    const turnLease = gw.identity.turnLeaseId;
    assert.ok(turnLease);
    assert.notEqual(turnLease, "L103");

    const claim = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(claim.ran, true);
    assert.equal(claim.event.lease_id, turnLease, "the turn's own row acts on the turn lease");
    assert.ok(claim.mcpText.includes("SECRET_FROM_TESTING"), "the turn lease returns its output");

    const channel = await gw.runTool("echo ON_L103", undefined, null, 1, "L103");
    assert.equal(channel.ran, true);
    assert.equal(channel.event.lease_id, "L103", "the lease channel stays on its minted child");
    assert.equal(channel.mcpText.includes("SECRET_FROM_TESTING"), false, "a child returns hashes, not output");

    const revoked = gw.sink.applyLeaseCommand({ command_id: "revoke:L103:turn", op: LEASE_OP.revoke, lease_id: "L103" });
    assert.equal(revoked.ok, true);

    const afterClaim = await gw.runTool("echo SHOULD_STOP", undefined, null, 1);
    assert.equal(afterClaim.ran, false);
    assert.equal(afterClaim.event.block_reason, "lease_revoked");
    assert.equal(afterClaim.event.lease_id, "L103");
    const afterChannel = await gw.runTool("echo SHOULD_STOP", undefined, null, 1, "L103");
    assert.equal(afterChannel.ran, false);
    assert.equal(afterChannel.event.block_reason, "lease_revoked");
    assert.equal(afterChannel.event.lease_id, "L103");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("HARNESS_IN_VM classified turn: the lease channel stays on its child", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-turn-row-vm-"));
  const gw = createUnifiedGateway({
    env: classifiedEnv(dir, "turn-row-vm", { HARNESS_IN_VM: "1" }),
    exec: okExec,
  });
  try {
    await gw.classifyRequest({ messages: [{ role: "user", content: "run the pytest suite and build the project" }] });
    const channel = await gw.runTool("echo ON_L103", undefined, null, 1, "L103");
    assert.equal(channel.ran, true);
    assert.equal(channel.event.lease_id, "L103");
    assert.equal(channel.mcpText.includes("SECRET_FROM_TESTING"), false);
    const revoked = gw.sink.applyLeaseCommand({ command_id: "revoke:L103:vm", op: LEASE_OP.revoke, lease_id: "L103" });
    assert.equal(revoked.ok, true);
    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 1, "L103");
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");
    assert.equal(after.event.lease_id, "L103");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
