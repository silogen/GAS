// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A work's files across turns, idle closes, restarts and new works, through
// the unified gateway. The helper is faked with a filesystem of its own, so
// a file a command writes is on the host only once it is synced back.

import { test } from "node:test";
import assert from "node:assert/strict";
import { perCallPin, perCallEvidence } from "../shared/testing/sandbox_evidence.js";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { commitLineageStart } from "./tool_plane/broker.js";
import { LEASE_OP, LEASE_STATE, walkForPublish } from "../shared/lease_authority.js";
import { ZERO_OID } from "../shared/publish.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";
import { conversationsDir, readBinding } from "../shared/work_conversation.js";
import { startBrokerProcess } from "../broker/test_support.js";
import { inSandboxDir } from "./tool_plane/session_sandbox.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });
// "run the build" and "run the tests" ask for one authority, which keeps the
// lease; a test of the hand-off from one turn lease to the next asks for one per turn.
const perTurn = { GAS_TURN_LEASE: "turn" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** `write FILE TEXT` and `read FILE` in `cwd`, standing in for bash. */
function run(command, cwd) {
  const [verb, file, ...rest] = command.replace(/^(ulimit [^;]*; )+/, "").split(" ");
  const path = join(cwd, file);
  const done = (code, stdout, stderr = "") => ({ code, stdout, stderr, stdoutRaw: stdout, stderrRaw: stderr, timedOut: false });
  if (verb === "write") {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `${rest.join(" ")}\n`);
    return done(0, "");
  }
  if (verb === "read") return existsSync(path) ? done(0, readFileSync(path, "utf8")) : done(1, "", `${file}: missing`);
  return done(127, "", `unknown command ${verb}`);
}

/** A session-sandbox helper whose sandboxes keep their own copy of each
 *  imported lease directory, as the real one does. */
function emulatedHelper(stateRoot) {
  const disks = mkdtempSync(join(tmpdir(), "emulated-vm-"));
  const calls = [];
  let gate = null;
  /** Hold the next sync-back: `reached` resolves when it waits, `release` lets it go. */
  const hold = () => {
    let reach;
    let open;
    const reached = new Promise((r) => (reach = r));
    gate = { reach, opened: new Promise((r) => (open = r)) };
    return {
      reached,
      release: () => {
        gate = null;
        open();
      },
    };
  };
  /** `fail.sync`: every sync-back fails, as a corrupt export does. */
  const fail = { sync: false };
  let n = 0;
  const create = async () => {
    const id = `sbx-${++n}`;
    const disk = join(disks, id);
    mkdirSync(disk);
    calls.push({ op: "create", id });
    return {
      handle: { ...perCallPin, sandbox_id: id },
      bindInfo: () => ({ ...perCallPin, sandbox_id: id, backend: "emulated", assurance: "high", boot_ms: 1, enforcing: true }),
      importPath: async (path) => {
        calls.push({ op: "import", id, path });
        cpSync(join(stateRoot, path), join(disk, path), { recursive: true, force: true });
      },
      exec: async ({ command, cwd, leaseId, policy }) => {
        calls.push({ op: "exec", id, cwd });
        return { ...perCallEvidence(leaseId, policy), ...await run(command, join(disk, cwd)) };
      },
      releaseLease: async (leaseId) => calls.push({ op: "release_lease", id, leaseId }),
      syncBack: async ({ path, keep }) => {
        calls.push({ op: "sync_back", id, path });
        if (fail.sync) throw new Error("extract: archive arrived with another sha256");
        if (gate) {
          const held = gate;
          held.reach();
          await held.opened;
        }
        const host = join(stateRoot, path);
        const fresh = `${host}.sync`;
        cpSync(join(disk, path), fresh, { recursive: true });
        for (const k of keep) {
          rmSync(join(fresh, k), { recursive: true, force: true });
          if (existsSync(join(host, k))) cpSync(join(host, k), join(fresh, k), { recursive: true });
        }
        rmSync(host, { recursive: true, force: true });
        renameSync(fresh, host);
        return { files: 1, bytes: 0, skipped: [] };
      },
      close: async () => {
        calls.push({ op: "destroy", id });
        rmSync(disk, { recursive: true, force: true });
      },
    };
  };
  return { create, calls, hold, fail, cleanup: () => rmSync(disks, { recursive: true, force: true }) };
}

async function fixture(extra = {}) {
  const dir = await mkdtemp(join(tmpdir(), "uni-work-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-work-1",
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
    // The head pointer's hand-off from turn to turn; with staging, only a release moves the head.
    GAS_TURN_STAGING: "off",
    ...extra,
  };
  const events = (name) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  const hostFile = (lease, file) => {
    const path = join(env.AXIS_STATE_ROOT, lease, file);
    return existsSync(path) ? readFileSync(path, "utf8") : null;
  };
  return { dir, env, events, hostFile, cleanup: () => rm(dir, { recursive: true, force: true }) };
}

test("sandbox: turn 2 sees turn 1's files, synced back first; restart + AXIS_LEASE_ID still sees them; a new work does not", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock", ...perTurn });
  const helpers = [];
  const gateway = (env) => {
    const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
    helpers.push(helper);
    return { gw: createUnifiedGateway({ env, createSandbox: helper.create }), helper };
  };
  try {
    const { gw, helper } = gateway({ ...f.env });
    await gw.classifyRequest(newTurn("run the build"));
    const wrote = await gw.runTool("write notes.txt hello from turn 1");
    assert.equal(wrote.ran, true);
    const t1 = wrote.event.lease_id;
    assert.equal(f.hostFile(t1, "notes.txt"), null, "still only in the sandbox");

    await gw.classifyRequest(newTurn("run the tests"));
    const read = await gw.runTool("read notes.txt");
    const t2 = read.event.lease_id;
    assert.notEqual(t2, t1);
    assert.equal(read.result.stdout, "hello from turn 1\n");
    const at = (op, path) => helper.calls.findIndex((c) => c.op === op && c.path === path);
    assert.ok(at("sync_back", t1) >= 0 && at("sync_back", t1) < at("import", t2), "turn 1 synced back before turn 2 is imported");
    assert.equal(f.hostFile(t1, "notes.txt"), "hello from turn 1\n");
    const root = gw.identity.lineage.campaign_id;
    await gw.close();

    const seeds = f.events("axis.workspace_seed");
    assert.deepEqual(
      seeds.map((s) => [s.lease_id, s.source_lease_id, s.source_synced, s.files]),
      [[t1, null, null, 0], [t2, t1, true, 1]],
    );
    assert.equal(seeds[1].campaign_id, root);
    const releases = f.events("axis.sandbox_release").map((r) => [r.lease_id, r.reason, r.synced]);
    assert.deepEqual(releases, [[t1, "turn_end", true], [t2, "session_end", true]]);

    // A restart: a new gateway and a new sandbox, resumed explicitly.
    const resumed = gateway({ ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root });
    await resumed.gw.classifyRequest(newTurn("run the tests again"));
    const again = await resumed.gw.runTool("read notes.txt");
    assert.equal(again.ran, true);
    assert.equal(again.event.campaign_id, root);
    assert.equal(again.result.stdout, "hello from turn 1\n");
    await resumed.gw.close();
    assert.deepEqual(f.events("axis.workspace_seed").at(-1).source_lease_id, t2);

    // AXIS_NEW_WORK, per invocation as the broker takes it: a clean root.
    const fresh = gateway({ ...f.env, AXIS_SESSION: "uni-work-3" });
    const started = commitLineageStart(fresh.gw.sink, { identity: fresh.gw.identity, env: { ...f.env, AXIS_NEW_WORK: "1" } });
    assert.equal(started.ok, true);
    await fresh.gw.classifyRequest(newTurn("run the tests"));
    const none = await fresh.gw.runTool("read notes.txt");
    assert.notEqual(none.event.campaign_id, root);
    assert.equal(none.result.code, 1);
    assert.equal(none.result.stdout, "");
    await fresh.gw.close();
    assert.equal(f.events("axis.workspace_seed").at(-1).source_lease_id, null);
  } finally {
    for (const h of helpers) h.cleanup();
    await f.cleanup();
  }
});

/** A held turn, a stand-in approver the test decides for, and a gateway per session. */
async function heldTurn(f, helpers) {
  let decide = null;
  const approvals = { request: () => new Promise((resolve) => (decide = resolve)), onStop: () => {}, close: () => {} };
  const gateway = (env, extra = {}) => {
    const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
    helpers.push(helper);
    return { gw: createUnifiedGateway({ env, createSandbox: helper.create, ...extra }), helper };
  };
  const first = gateway({ ...f.env }, { approvals });
  await first.gw.classifyRequest(newTurn("run the build"));
  assert.equal((await first.gw.runTool("write notes.txt hello from turn 1")).ran, true);
  await first.gw.classifyRequest(newTurn("apply the fix and patch the production file"));
  const held = first.gw.identity.turnLeaseId;
  assert.ok(held && decide, "the turn acts on a held lease while the approver decides");
  return { ...first, held, approve: () => decide({ decision: "approved", approver: "bob" }), gateway };
}

test("sandbox: a call an approval overtook on the held lease runs once more on the approved lease, and the next session resumes from it", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helpers = [];
  try {
    const { gw, helper, held, approve, gateway } = await heldTurn(f, helpers);
    // The turn's first call is still settling turn 1 into the held lease when the approver decides.
    const settling = helper.hold();
    const call = gw.runTool("read notes.txt");
    await settling.reached;
    approve();
    for (let i = 0; i < 200 && gw.identity.turnLeaseId === held; i++) await sleep(5);
    const approved = gw.identity.turnLeaseId;
    assert.notEqual(approved, held);
    settling.release();
    const out = await call;
    await gw.approvalsSettled();
    assert.deepEqual([out.ran, out.event.lease_id, out.result.stdout], [true, approved, "hello from turn 1\n"]);
    const onHeld = f.events("axis.toolcall").filter((e) => e.lease_id === held);
    assert.deepEqual(onHeld.map((e) => e.block_reason), ["lease_revoked"], "the overtaken call is on the record, refused");
    const root = gw.identity.lineage.campaign_id;
    await gw.close();

    const resumed = gateway({ ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root });
    await resumed.gw.classifyRequest(newTurn("run the tests again"));
    assert.equal((await resumed.gw.runTool("read notes.txt")).result.stdout, "hello from turn 1\n");
    await resumed.gw.close();
  } finally {
    for (const h of helpers) h.cleanup();
    await f.cleanup();
  }
});

test("sandbox: after an approval, the next session resumes the work from the approved lease, even when the turn ran nothing after it", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helpers = [];
  try {
    const { gw, held, approve, gateway } = await heldTurn(f, helpers);
    const before = await gw.runTool("read notes.txt");
    assert.deepEqual([before.event.lease_id, before.result.stdout], [held, "hello from turn 1\n"]);
    approve();
    await gw.approvalsSettled();
    assert.notEqual(gw.identity.turnLeaseId, held);
    const root = gw.identity.lineage.campaign_id;
    await gw.close();

    const resumed = gateway({ ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root });
    await resumed.gw.classifyRequest(newTurn("run the tests again"));
    assert.equal((await resumed.gw.runTool("read notes.txt")).result.stdout, "hello from turn 1\n");
    const seeded = f.events("axis.workspace_seed").at(-1);
    assert.ok(!seeded.refused, `the resumed work is seeded: ${JSON.stringify(seeded)}`);
    await resumed.gw.close();
  } finally {
    for (const h of helpers) h.cleanup();
    await f.cleanup();
  }
});

test("sandbox: a call that names its turn's own authority acts on the turn's workspace and returns its output; another row's binds its sibling", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: helper.create });
  try {
    await gw.classifyRequest(newTurn("run the build and the tests, then read the logs"));
    const wrote = await gw.runTool("write notes.txt hello from the turn");
    const turnLease = wrote.event.lease_id;
    const minted = Object.fromEntries((gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint).map((a) => [a.label, a]));
    assert.ok(minted.Testing && minted.Investigation, "the turn's own row and a sibling are minted");
    assert.equal(minted.Testing.lease_id, turnLease, "the turn's own row is the turn lease");
    assert.equal(minted.Testing.turn_row, true);
    assert.notEqual(minted.Investigation.lease_id, turnLease);
    const leases = gw.sink.leases();
    assert.equal(leases.get(minted.Investigation.lease_id).parent_lease_id, leases.get(turnLease).parent_lease_id, "the sibling stands beside the turn lease");

    const own = await gw.runTool("read notes.txt", undefined, null, minted.Testing.role_id);
    assert.deepEqual([own.event.lease_id, own.result.stdout], [turnLease, "hello from the turn\n"]);
    assert.match(own.mcpText, /hello from the turn/);

    const sibling = await gw.runTool("read notes.txt", undefined, null, minted.Investigation.role_id);
    assert.equal(sibling.event.lease_id, minted.Investigation.lease_id);
    assert.match(sibling.mcpText, /\[stdout_sha256 [0-9a-f]{64}\]/, "a sibling's call returns hashes");
    assert.match(sibling.mcpText, /\[output hidden: this ran under row "Investigation", not this turn's own row "Testing"/, "and says why");
    assert.doesNotMatch(own.mcpText, /output hidden/);
  } finally {
    await gw.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("sandbox: an idle sandbox is synced back and destroyed before the helper could reap it", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock", SANDBOX_IDLE_CLOSE_MS: "60" });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: helper.create });
  try {
    await gw.classifyRequest(newTurn("run the build"));
    const wrote = await gw.runTool("write out/report.txt built");
    const lease = wrote.event.lease_id;
    assert.equal(f.hostFile(lease, "out/report.txt"), null);
    await sleep(250);
    assert.equal(f.hostFile(lease, "out/report.txt"), "built\n");
    assert.deepEqual(helper.calls.filter((c) => c.op === "destroy").map((c) => c.id), ["sbx-1"]);
    const [release] = f.events("axis.sandbox_release");
    assert.equal(release.lease_id, lease);
    assert.equal(release.reason, "idle");
    assert.equal(release.synced, true);
    assert.equal(release.sync_error, null);
    // The next call boots a new sandbox on the synced copy.
    const read = await gw.runTool("read out/report.txt");
    assert.equal(read.result.stdout, "built\n");
    assert.equal(read.event.sandbox.id, "sbx-2");
  } finally {
    await gw.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("sandbox: a turn whose previous turn did not sync back runs nothing; once it syncs, the next turn has its files", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock", ...perTurn });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: helper.create });
  try {
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = (await gw.runTool("write notes.txt hello from turn 1")).event.lease_id;
    const root = gw.identity.lineage.campaign_id;
    const head = () => JSON.parse(readFileSync(join(`${f.env.AXIS_STATE_ROOT}.heads`, `${root}.json`), "utf8")).lease_id;

    helper.fail.sync = true;
    await gw.classifyRequest(newTurn("run the tests"));
    const refused = await gw.runTool("write other.txt from turn 2");
    const t2 = refused.event.lease_id;
    assert.deepEqual([refused.ran, refused.event.decision, refused.event.block_reason], [false, "block", "workspace_not_seeded"]);
    assert.match(refused.mcpText, /^\[blocked\] workspace not seeded.*: source_not_synced: .*another sha256.*command was not run/);
    assert.equal(helper.calls.some((c) => c.op === "exec" && c.cwd === t2), false, "nothing ran on turn 2's lease");
    assert.equal(head(), t1);
    const seed = f.events("axis.workspace_seed").at(-1);
    assert.deepEqual(
      [seed.lease_id, seed.source_lease_id, seed.refused, seed.head_before, seed.head_advanced],
      [t2, t1, "source_not_synced", t1, false],
    );
    assert.match(seed.sync_error, /another sha256/);

    helper.fail.sync = false;
    await gw.classifyRequest(newTurn("run the tests again"));
    const read = await gw.runTool("read notes.txt");
    assert.equal(read.result.stdout, "hello from turn 1\n");
    const reseeded = f.events("axis.workspace_seed").at(-1);
    assert.deepEqual([reseeded.source_lease_id, reseeded.head_before, reseeded.head_advanced], [t1, t1, true]);
    assert.equal(head(), read.event.lease_id);
  } finally {
    await gw.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("sandbox: a turn lease whose seed was refused is not kept; the next turn of the same authority seeds a new one", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: helper.create });
  try {
    await gw.classifyRequest(newTurn("run the build"));
    await gw.runTool("write notes.txt hello from turn 1");
    helper.fail.sync = true;
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    const refused = await gw.runTool("read notes.txt");
    assert.equal(refused.event.block_reason, "workspace_not_seeded");
    helper.fail.sync = false;
    await gw.classifyRequest(newTurn("investigate the bug again and read more of the logs"));
    const read = await gw.runTool("read notes.txt");
    assert.equal(read.result?.stdout, "hello from turn 1\n");
    assert.notEqual(read.event.lease_id, refused.event.lease_id);
    assert.equal(f.events("axis.turn_lease_kept").length, 0);
  } finally {
    await gw.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("sandbox: after a gateway that ran the work dies, its next session does not copy the stale host files", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helpers = [emulatedHelper(f.env.AXIS_STATE_ROOT), emulatedHelper(f.env.AXIS_STATE_ROOT)];
  const dead = createUnifiedGateway({ env: { ...f.env }, createSandbox: helpers[0].create });
  let resumed = null;
  try {
    await dead.classifyRequest(newTurn("run the build"));
    const t1 = (await dead.runTool("write notes.txt only in the sandbox")).event.lease_id;
    const root = dead.identity.lineage.campaign_id;
    // No close: the process died with turn 1 still in its sandbox.
    resumed = createUnifiedGateway({
      env: { ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root },
      createSandbox: helpers[1].create,
    });
    await resumed.classifyRequest(newTurn("run the tests"));
    const refused = await resumed.runTool("read notes.txt");
    assert.equal(refused.event.block_reason, "workspace_not_seeded");
    assert.match(refused.mcpText, /: source_lost: .*AXIS_NEW_WORK/);
    assert.equal(helpers[1].calls.some((c) => c.op === "exec"), false);
    const seed = f.events("axis.workspace_seed").at(-1);
    assert.deepEqual([seed.source_lease_id, seed.refused, seed.sync_error], [t1, "source_lost", "sandbox_lost"]);
  } finally {
    await resumed?.close();
    await dead.close();
    for (const h of helpers) h.cleanup();
    await f.cleanup();
  }
});

test("sandbox, with the broker: a turn whose previous turn did not sync back runs nothing", async (t) => {
  const broker = await startBrokerProcess(t);
  // The broker's ledger is the only one: the gateway has no AUDIT_DB of its own.
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock", GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET, ...perTurn });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: helper.create });
  try {
    await gw.classifyRequest(newTurn("run the build"));
    await gw.runTool("write notes.txt hello from turn 1");
    helper.fail.sync = true;
    await gw.classifyRequest(newTurn("run the tests"));
    const refused = await gw.runTool("write other.txt from turn 2");
    assert.deepEqual([refused.ran, refused.event.decision, refused.event.block_reason], [false, "block", "workspace_not_seeded"]);
    assert.match(refused.mcpText, /: source_not_synced: .*another sha256.*command was not run/);
    assert.equal(helper.calls.some((c) => c.op === "exec" && c.cwd === refused.event.lease_id), false, "nothing ran on turn 2's lease");
  } finally {
    await gw.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("sandbox: a sync-back that failed and a gateway that died after it still leave the next session no stale lease to run on", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock", ...perTurn });
  const helpers = [emulatedHelper(f.env.AXIS_STATE_ROOT), emulatedHelper(f.env.AXIS_STATE_ROOT)];
  const dead = createUnifiedGateway({ env: { ...f.env }, createSandbox: helpers[0].create });
  let resumed = null;
  try {
    await dead.classifyRequest(newTurn("run the build"));
    const t1 = (await dead.runTool("write notes.txt only in the sandbox")).event.lease_id;
    const root = dead.identity.lineage.campaign_id;
    const head = () => JSON.parse(readFileSync(join(`${f.env.AXIS_STATE_ROOT}.heads`, `${root}.json`), "utf8")).lease_id;
    helpers[0].fail.sync = true;
    await dead.classifyRequest(newTurn("run the tests"));
    assert.equal((await dead.runTool("read notes.txt")).event.block_reason, "workspace_not_seeded");
    assert.equal(head(), t1);
    // No close: the process died with turn 1's files only in its sandbox.
    resumed = createUnifiedGateway({
      env: { ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root },
      createSandbox: helpers[1].create,
    });
    await resumed.classifyRequest(newTurn("run the tests again"));
    const refused = await resumed.runTool("read notes.txt");
    assert.deepEqual([refused.ran, refused.event.block_reason], [false, "workspace_not_seeded"]);
    assert.match(refused.mcpText, /: source_lost: .*AXIS_NEW_WORK/);
    assert.equal(helpers[1].calls.some((c) => c.op === "exec"), false);
    assert.equal(head(), t1, "the head stays on the lease whose files are in the lost sandbox");
    const seed = f.events("axis.workspace_seed").at(-1);
    assert.deepEqual([seed.source_lease_id, seed.refused, seed.head_advanced], [t1, "source_lost", false]);
  } finally {
    await resumed?.close();
    await dead.close();
    for (const h of helpers) h.cleanup();
    await f.cleanup();
  }
});

test("sandbox: a first import that fails is tried again on the lease's next call, not read as a lost sandbox", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  let failNext = true;
  const create = async () => {
    const sandbox = await helper.create();
    const importPath = sandbox.importPath;
    sandbox.importPath = async (path) => {
      if (failNext && !path.endsWith("/inbox")) {
        failNext = false;
        throw new Error("pack failed: transient");
      }
      return importPath(path);
    };
    return sandbox;
  };
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: create });
  try {
    await gw.classifyRequest(newTurn("run the build"));
    const first = await gw.runTool("write a.txt one");
    assert.equal(first.result.code, 125, "the call whose import failed is refused by the sandbox");
    assert.match(first.result.stderr, /pack failed: transient/);
    const lease = first.event.lease_id;
    assert.equal(existsSync(join(inSandboxDir(f.env.AXIS_STATE_ROOT), lease)), false, "no command ran, so no mark");

    const second = await gw.runTool("write b.txt two");
    assert.equal(second.ran, true, "the next call imports again and runs");
    assert.equal(helper.calls.filter((c) => c.op === "import" && c.path.endsWith(lease)).length >= 1, true);
  } finally {
    await gw.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("an export keeps its turn's lease ACTIVE past the turn, so a push in a later turn is granted; its children and other turns' leases end", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock", ...perTurn });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const gw = createUnifiedGateway({ env: { ...f.env }, createSandbox: helper.create });
  const db = new Database(f.env.AUDIT_DB, { readonly: true });
  const row = (id) => db.prepare("SELECT lease_id, parent_lease_id, state FROM leases WHERE lease_id = ?").get(id) ?? null;
  try {
    await gw.classifyRequest(newTurn("run the build"));
    const wrote = await gw.runTool("write notes.txt exported from turn 1");
    assert.equal(wrote.ran, true);
    const t1 = wrote.event.lease_id;
    const exported = await gw.runTool("export notes.txt");
    assert.equal(exported.ran, true);
    assert.equal(exported.result.code, 0, exported.result.stderr);
    const minted = gw.sink.applyLeaseCommand({ command_id: "mint:t1-child", op: LEASE_OP.mint, lease_id: "t1-child", parent_lease_id: t1 });
    assert.equal(minted.ok, true, minted.error || minted.code);

    await gw.classifyRequest(newTurn("run the tests"));
    const other = await gw.runTool("write other.txt not exported");
    const t2 = other.event.lease_id;
    assert.notEqual(row("t1-child").state, LEASE_STATE.ACTIVE, "a lease under the exporting turn's ends with the turn");
    const ended = db.prepare("SELECT data FROM events WHERE event = 'axis.turn_end'").all().map((r) => JSON.parse(r.data).turn_end);
    assert.equal(ended.length, 1);
    assert.equal(ended[0].lease_id, t1);
    assert.deepEqual(ended[0].kept, [t1]);
    assert.ok(ended[0].revoked.includes("t1-child") && !ended[0].revoked.includes(t1), JSON.stringify(ended[0].revoked));
    for (const id of ended[0].revoked) assert.notEqual(row(id).state, LEASE_STATE.ACTIVE, id);

    await gw.classifyRequest(newTurn("run the tests again"));
    assert.equal((await gw.runTool("read notes.txt")).result.stdout, "exported from turn 1\n");
    assert.equal(row(t1).state, LEASE_STATE.ACTIVE, "the exporting turn's lease outlives its turn");
    assert.equal(walkForPublish(row, t1).ok, true, "a push from that writer is granted");
    assert.notEqual(row(t2).state, LEASE_STATE.ACTIVE, "a turn that exported nothing still ends with its turn");

    await gw.close();
    assert.notEqual(row(t1).state, LEASE_STATE.ACTIVE, "the session's end retires the exported lease");
  } finally {
    await gw.close().catch(() => {});
    db.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("a turn narrowed for taint after its export keeps the export's writer, so a push in a later turn is granted", async () => {
  const f = await fixture({ SANDBOX_SOCKET: "/nonexistent/helper.sock" });
  const helper = emulatedHelper(f.env.AXIS_STATE_ROOT);
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  const tokenFile = join(f.dir, "dc.token");
  writeFileSync(tokenFile, dc.token);
  const upstream = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ type: "message", role: "assistant", content: [{ type: "text", text: "ok" }], stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 } }));
    });
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const env = {
    ...f.env,
    GATEWAY_APPROVER: "ops",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
    LEMON_UPSTREAM: `http://127.0.0.1:${upstream.address().port}`,
    LEMON_TRANSLATE_LOCAL: "0",
  };
  const gw = createUnifiedGateway({ env, createSandbox: helper.create });
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const post = async (messages) => {
    const res = await fetch(`http://127.0.0.1:${gw.httpServer.address().port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "m", max_tokens: 16, messages }),
    });
    await res.text();
    return res.status;
  };
  const db = new Database(f.env.AUDIT_DB, { readonly: true });
  const row = (id) => db.prepare("SELECT lease_id, parent_lease_id, state FROM leases WHERE lease_id = ?").get(id) ?? null;
  const fix = { role: "user", content: "apply the fix and patch the production file" };
  const outside = [
    { role: "assistant", content: [{ type: "tool_use", id: "toolu_q", name: "mcp__qa__ask", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_q", content: "Anchor the regex at both ends." }] },
  ];
  try {
    assert.equal(await post([fix]), 200);
    const wrote = await gw.runTool("write notes.txt exported before the taint");
    assert.equal(wrote.event.envelope, "WriteCapable");
    const t1 = wrote.event.lease_id;
    const exported = await gw.runTool("export notes.txt");
    assert.equal(exported.ran, true);
    assert.equal(exported.result.code, 0, exported.result.stderr);

    assert.equal(await post([fix, ...outside]), 200);
    const [taint] = db.prepare("SELECT data FROM events WHERE event = 'axis.taint'").all().map((r) => JSON.parse(r.data).taint);
    assert.equal(taint.narrowed.from.lease_id, t1);
    assert.deepEqual(taint.narrowed.kept, [t1]);
    const narrowed = await gw.runTool("read notes.txt");
    assert.equal(narrowed.event.envelope, "ReadOnly");
    assert.notEqual(narrowed.event.lease_id, t1);
    assert.equal(row(t1).state, LEASE_STATE.ACTIVE, "narrowing does not revoke the export's writer");

    const later = [fix, ...outside, { role: "assistant", content: [{ type: "text", text: "done" }] }, { role: "user", content: "run the tests" }];
    assert.equal(await post(later), 200);
    const t2 = (await gw.runTool("read notes.txt")).event.lease_id;
    assert.notEqual(t2, narrowed.event.lease_id);
    assert.notEqual(row(narrowed.event.lease_id).state, LEASE_STATE.ACTIVE, "the narrowed lease ends with its turn");
    assert.equal(row(t1).state, LEASE_STATE.ACTIVE);

    const campaign = gw.identity.lineage.campaign_id;
    const frozen = gw.sink.campaignPublishExport(campaign);
    assert.equal(frozen.ok, true, frozen.reason);
    assert.equal(frozen.writer_lease_id, t1);
    const publisher = gw.sink.applyLeaseCommand({
      command_id: "mint:publisher",
      op: LEASE_OP.mint,
      lease_id: "publisher",
      parent_lease_id: campaign,
      envelope: "WriteCapable",
      egress: [{ audience: "github", scopes: ["repo.push"], repo: "amd/foo", remote: "origin", ref: "main" }],
    });
    assert.equal(publisher.ok, true, publisher.error || publisher.code);
    const grant = gw.sink.recordPublishGrant({
      command_id: "push-after-taint",
      publish_lease_id: "publisher",
      writer_lease_id: frozen.writer_lease_id,
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      manifest: frozen.manifest,
      commit_sha: "b".repeat(40),
      precondition: ZERO_OID,
    });
    assert.equal(grant.ok, true, grant.reason);

    await gw.close();
    assert.notEqual(row(t1).state, LEASE_STATE.ACTIVE, "the session's end retires the kept writer");
  } finally {
    await new Promise((r) => gw.httpServer.close(r));
    await gw.close().catch(() => {});
    db.close();
    await dc.close();
    upstream.close();
    helper.cleanup();
    await f.cleanup();
  }
});

test("host AXIS: turn 2 and a resumed session see turn 1's files", async () => {
  const f = await fixture(perTurn);
  const exec = async (command, ctx = {}) => run(command, ctx.cwd);
  try {
    const gw = createUnifiedGateway({ env: { ...f.env }, exec });
    await gw.classifyRequest(newTurn("run the build"));
    const wrote = await gw.runTool("write notes.txt on the host");
    await gw.classifyRequest(newTurn("run the tests"));
    const read = await gw.runTool("read notes.txt");
    assert.notEqual(read.event.lease_id, wrote.event.lease_id);
    assert.equal(read.result.stdout, "on the host\n");
    const root = gw.identity.lineage.campaign_id;
    await gw.close();
    const resumed = createUnifiedGateway({ env: { ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root }, exec });
    await resumed.classifyRequest(newTurn("run the tests again"));
    assert.equal((await resumed.runTool("read notes.txt")).result.stdout, "on the host\n");
    await resumed.close();
  } finally {
    await f.cleanup();
  }
});

test("the launcher's conversation is bound to the root the broker granted, and only to it", async () => {
  const f = await fixture();
  const id = "0f8fad5b-d9cb-469f-a165-70867728950e";
  const exec = async (command, ctx = {}) => run(command, ctx.cwd);
  try {
    const gw = createUnifiedGateway({ env: { ...f.env, GAS_HARNESS_CONVERSATION_ID: id }, exec });
    await gw.ensureSession();
    const root = gw.identity.lineage.campaign_id;
    await gw.close();
    const dir = conversationsDir(f.env.AUDIT_DB, f.env);
    assert.deepEqual(readBinding(dir, root), { harness: "claude-code", conversation_id: id });

    const resumed = createUnifiedGateway({
      env: { ...f.env, AXIS_SESSION: "uni-work-2", AXIS_LEASE_ID: root, GAS_HARNESS_CONVERSATION_ID: id },
      exec,
    });
    await resumed.ensureSession();
    await resumed.close();

    const refused = createUnifiedGateway({
      env: { ...f.env, AXIS_SESSION: "uni-work-3", AXIS_LEASE_ID: "no-such-root", GAS_HARNESS_CONVERSATION_ID: id },
      exec,
    });
    await refused.ensureSession();
    await refused.close();
    assert.equal(readBinding(dir, "no-such-root"), null);

    const bound = f.events("axis.harness.conversation");
    assert.deepEqual(
      bound.map((e) => [e.campaign_id, e.conversation_id, e.resumed]),
      [[root, id, false], [root, id, true]],
    );
    assert.deepEqual(Object.keys(bound[0]).filter((k) => /prompt|text|message|content/.test(k)), []);
  } finally {
    await f.cleanup();
  }
});
