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

const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });
const READ = { id: "toolu_r1", name: "Read", input: { file_path: "/work/project/notes.txt" } };

function fakeHelper() {
  const calls = [];
  const create = async () => ({
    handle: { sandbox_id: "sbx-1" },
    bindInfo: () => ({ sandbox_id: "sbx-1", backend: "fake", assurance: "high", boot_ms: 1, enforcing: true }),
    importPath: async (p) => calls.push(["import", p]),
    exec: async ({ cwd }) => (calls.push(["exec", cwd]), { code: 0, stdout: "", stderr: "", stdoutRaw: "", stderrRaw: "", timedOut: false }),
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
  return { create, calls };
}

test("staged: each turn's first native call fills the view from its lease, a GAS call is copied back into it, and a sync point commits under it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-native-1",
    AXIS_USER: "alice",
    LEMON_CLASSIFY: "on",
    LEMON_CLASSIFY_MODE: "keyword",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
    SANDBOX_SOCKET: "/nonexistent/helper.sock",
    GAS_NATIVE_FILE_TOOLS: "staged",
  };
  const helper = fakeHelper();
  const gw = createUnifiedGateway({ env, createSandbox: helper.create });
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

test("staged refuses to start on a baseline that is not the catalog owner's, or fails its pin", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-native-"));
  try {
    const catalog = join(dir, "x.catalog.json");
    await writeFile(catalog, await readFile(defaultCatalogPath()));
    const env = { AUDIT_DB: join(dir, "audit.db"), GAS_POLICY_ENGINES: "none", AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"), AXIS_CATALOG: catalog, GAS_NATIVE_FILE_TOOLS: "staged" };
    assert.throws(() => createUnifiedGateway({ env }), /ENOENT|no such file/, "no baseline beside the catalog");
    const doc = { schema: "gas.native-baseline/v1", source: "someone-else", entries: [] };
    await writeFile(join(dir, "x.native-baseline.json"), JSON.stringify(doc));
    assert.throws(() => createUnifiedGateway({ env }), /catalog owner's to keep/);
    await writeFile(join(dir, "x.native-baseline.json"), JSON.stringify({ ...doc, source: "enterprise-catalog" }));
    await writeFile(join(dir, "x.native-baseline.digest"), `sha256:${"0".repeat(64)}\n`);
    assert.throws(() => createUnifiedGateway({ env }), /pin mismatch/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
