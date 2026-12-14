// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code's own file tools across turns through the unified gateway
// (GAS_NATIVE_FILE_TOOLS=staged): the view filled from each turn's lease
// before that turn's first native call, a GAS call's changes copied back
// into it, and the commit at a sync point under the lease it holds. The
// helper is faked; the runner's side is view_turns_e2e.mjs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { nativeBaselinePath } from "../shared/native_baseline.js";
import { digestFile } from "../shared/policy_digest.js";
import { execArgv, execDigest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { perCallPin, perCallEvidence } from "../shared/testing/sandbox_evidence.js";
import { commandDigest } from "./tool_plane/native_bash.js";

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });
const READ = { id: "toolu_r1", name: "Read", input: { file_path: "/work/project/notes.txt" } };

function fakeHelper() {
  const calls = [];
  const execs = [];
  const create = async () => ({
    handle: { ...perCallPin, sandbox_id: "sbx-1" },
    bindInfo: () => ({ ...perCallPin, sandbox_id: "sbx-1", backend: "fake", assurance: "high", boot_ms: 1, enforcing: true, receipts: true }),
    importPath: async (p) => calls.push(["import", p]),
    exec: async ({ cwd, leaseId, policy, command, receipt, timeoutMs }) => (
      calls.push(["exec", cwd]),
      execs.push({ command, receipt, timeoutMs }),
      { ...perCallEvidence(leaseId, policy), code: 0, stdout: "built", stderr: "", stdoutRaw: "built", stderrRaw: "", timedOut: false }
    ),
    releaseLease: async (id) => calls.push(["release_lease", id]),
    syncBack: async ({ path }) => (calls.push(["sync_back", path]), { files: 0, bytes: 0, skipped: [] }),
    viewFill: async ({ lease }) => (calls.push(["view_fill", lease]), { files: 0, bytes: 0, written: 0, removed: 0, hashed: 0, skipped: [], duration_ms: 0 }),
    viewCopyBack: async ({ lease }) => (
      calls.push(["view_copy_back", lease]),
      { files: 1, hashed: 1, changes: [{ path: "notes.txt", after: { hash: "h:n", size: 3, executable: false } }], skipped: [], duration_ms: 0 }
    ),
    viewScan: async () => (calls.push(["view_scan"]), { scan_id: 1, files: 1, bytes: 3, changes: [], irregular: [], duration_ms: 0 }),
    viewRead: async () => [],
    viewApply: async () => ({ applied: [], conflicts: [], baseline: [], duration_ms: 0 }),
    close: async () => calls.push(["destroy"]),
  });
  return { create, calls, execs };
}

const stagedEnv = (dir, session) => ({
  AUDIT_DB: join(dir, "audit.db"),
  GAS_POLICY_ENGINES: "none",
  AXIS_WORKSPACE: dir,
  AXIS_STATE_ROOT: join(dir, "state"),
  AXIS_SESSION: session,
  AXIS_USER: "alice",
  GAS_SELECTOR: "keyword",
  DEVICE_SAMPLE_INTERVAL_MS: "0",
  GPU_TELEMETRY: "off",
  SANDBOX_SOCKET: "/nonexistent/helper.sock",
  GAS_NATIVE_FILE_TOOLS: "staged",
});

test("staged: a native Bash call runs once, down run's path on the turn's lease, with a receipt bound to its id and command, and native_bash hands its result back once", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-bash-"));
  const env = stagedEnv(dir, "uni-native-bash");
  const helper = fakeHelper();
  const gw = createUnifiedGateway({ env, createSandbox: helper.create, startGate: false });
  let closed = false;
  try {
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = gw.identity.turnLeaseId;
    const b1 = { id: "toolu_b1", name: "Bash", input: { command: "make build", description: "Build", timeout: 5000 } };
    const b2 = { id: "toolu_b2", name: "Bash", input: { command: "make test" } };
    const [v1, v2] = await Promise.all([gw.native.bash(b1), gw.native.bash(b2)]);
    for (const [v, command] of [[v1, "make build"], [v2, "make test"]]) {
      assert.equal(v.allow, true);
      assert.equal(v.ran, true);
      assert.equal(v.command_sha256, commandDigest(command));
      assert.ok(v.command_id);
    }
    assert.equal(helper.execs.length, 2, "each ran once");
    assert.ok(helper.execs[0].command.endsWith("make build") && helper.execs[1].command.endsWith("make test"));
    assert.deepEqual(helper.execs.map((e) => e.receipt), [v1.command_id, v2.command_id], "each with its own receipt");
    assert.equal(helper.execs[0].timeoutMs, 5000, "its timeout");
    assert.deepEqual(
      helper.calls.filter((c) => c[0] === "exec" || c[0] === "view_copy_back").map((c) => c[0]),
      ["exec", "view_copy_back", "exec", "view_copy_back"],
      "the second starts after the first's copy back into the view",
    );
    assert.equal(gw.native.view.lease, t1);

    assert.deepEqual(gw.native.bashResults.take("toolu_b1", "make build && curl x"), { ok: false, text: "native_bash answers only with the command GAS ran for this call, and this is another." });
    const back = gw.native.bashResults.take("toolu_b1", "make build");
    assert.equal(back.ok, true);
    assert.equal(back.isError, false);
    assert.match(back.text, /built/);
    assert.equal(gw.native.bashResults.take("toolu_b1", "make build").ok, false, "once");

    const refused = await gw.native.bash({ id: "toolu_b3", name: "Bash", input: { command: "sleep 9", run_in_background: true } });
    assert.equal(refused.allow, false);
    assert.match(refused.reason, /run_in_background is not available/);
    assert.equal(helper.execs.length, 2, "a refused call never runs");
    assert.equal(gw.native.bashResults.has("toolu_b3"), false);

    await gw.close();
    closed = true;
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db.prepare("SELECT event, data FROM events WHERE event IN ('axis.toolcall.intent', 'axis.toolcall') ORDER BY id").all().map((r) => ({ event: r.event, ...JSON.parse(r.data) }));
    db.close();
    const intents = rows.filter((r) => r.event === "axis.toolcall.intent");
    assert.deepEqual(
      intents.map((r) => r.native),
      [
        { tool: "Bash", tool_use_id: "toolu_b1", command_sha256: commandDigest("make build"), argv_sha256: execDigest(execArgv(helper.execs[0].command)) },
        { tool: "Bash", tool_use_id: "toolu_b2", command_sha256: commandDigest("make test"), argv_sha256: execDigest(execArgv(helper.execs[1].command)) },
      ],
      "the receipt binds the argv exactly as the helper ran it",
    );
    assert.deepEqual(rows.filter((r) => r.event === "axis.toolcall").map((r) => r.lease_id), [t1, t1], "on the turn's lease");
  } finally {
    if (!closed) await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("staged: each turn's first native call fills the view from its lease, a GAS call is copied back into it, and a sync point commits under it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-native-1",
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
    SANDBOX_SOCKET: "/nonexistent/helper.sock",
    GAS_NATIVE_FILE_TOOLS: "staged",
    GAS_TURN_LEASE: "turn",
  };
  const helper = fakeHelper();
  const gw = createUnifiedGateway({ env, createSandbox: helper.create, startGate: false });
  const at = (...call) => helper.calls.findIndex((c) => c.join(" ") === call.join(" "));
  let closed = false;
  try {
    assert.ok(gw.native?.judge && gw.native.sync, "staged with a session sandbox has the view");
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = gw.identity.turnLeaseId;
    assert.equal((await gw.native.judge(READ)).allow, true);
    assert.ok(at("import", t1) >= 0 && at("import", t1) < at("view_fill", t1), "the turn's lease is brought in, then filled into the view");
    assert.equal(gw.native.view.lease, t1);

    const wrote = await gw.runTool("write notes.txt hi");
    assert.equal(wrote.event.lease_id, t1);
    assert.ok(at("view_copy_back", t1) > at("exec", t1), "a GAS call on the view's lease is copied back into the view");

    const synced = await gw.native.sync({ tools: [{ name: "Read" }], messages: [{ role: "user", content: "go on" }] });
    assert.deepEqual(synced, { changed: false }, "committed under the turn lease's own policy, which passes its pin");
    assert.ok(at("view_scan") > at("view_copy_back", t1), "a sync point commits");

    await gw.classifyRequest(newTurn("run the tests"));
    const t2 = gw.identity.turnLeaseId;
    assert.notEqual(t2, t1);
    assert.equal((await gw.native.judge({ ...READ, id: "toolu_r2" })).allow, true);
    assert.ok(at("sync_back", t1) >= 0 && at("sync_back", t1) < at("import", t2) && at("import", t2) < at("view_fill", t2), "the last turn synced back, the new one seeded, brought in, filled");
    assert.equal(gw.native.view.lease, t2);
    const seeds = helper.calls.filter((c) => c[0] === "view_fill").map((c) => c[1]);
    assert.deepEqual(seeds, [t1, t2], "one fill per turn");
    await gw.close();
    closed = true;
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const [start] = db.prepare("SELECT data FROM events WHERE event = 'axis.session_start'").all().map((r) => JSON.parse(r.data));
    db.close();
    const baseline = nativeBaselinePath(defaultCatalogPath());
    assert.deepEqual(start.native_file_tools, { mode: "staged", baseline_digest: digestFile(baseline), baseline_entries: 1 }, "the session names the baseline it took");
  } finally {
    if (!closed) await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("staged: a turn that keeps the lease keeps its view, filled once and not synced back between the turns", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-kept-"));
  const helper = fakeHelper();
  const gw = createUnifiedGateway({ env: stagedEnv(dir, "uni-native-kept"), createSandbox: helper.create, startGate: false });
  try {
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = gw.identity.turnLeaseId;
    assert.equal((await gw.native.judge(READ)).allow, true);
    await gw.classifyRequest(newTurn("run the tests"));
    assert.equal(gw.identity.turnLeaseId, t1);
    assert.equal((await gw.native.judge({ ...READ, id: "toolu_r2" })).allow, true);
    assert.equal(gw.native.view.lease, t1);
    assert.deepEqual(helper.calls.filter((c) => c[0] === "view_fill").map((c) => c[1]), [t1]);
    assert.equal(helper.calls.some((c) => c[0] === "sync_back"), false);
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("staged refuses to start on a baseline that is not the catalog owner's, or fails its pin", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-"));
  try {
    const catalog = join(dir, "x.catalog.json");
    await writeFile(catalog, await readFile(defaultCatalogPath()));
    const env = { AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"), AXIS_CATALOG: catalog, GAS_NATIVE_FILE_TOOLS: "staged" };
    const create = () => createUnifiedGateway({ env, startGate: false });
    assert.throws(create, /ENOENT|no such file/, "no baseline beside the catalog");
    const doc = { schema: "gas.native-baseline/v1", source: "someone-else", entries: [] };
    await writeFile(join(dir, "x.native-baseline.json"), JSON.stringify(doc));
    assert.throws(create, /catalog owner's to keep/);
    await writeFile(join(dir, "x.native-baseline.json"), JSON.stringify({ ...doc, source: "enterprise-catalog" }));
    await writeFile(join(dir, "x.native-baseline.digest"), `sha256:${"0".repeat(64)}\n`);
    assert.throws(create, /pin mismatch/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a gateway made as a library runs staged's start checks, as one started from the command line does", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-gate-"));
  try {
    assert.throws(() => createUnifiedGateway({ env: stagedEnv(dir, "uni-native-gate") }), /GAS_NATIVE_FILE_TOOLS=staged needs HARNESS_TTY=1/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
