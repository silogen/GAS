// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway with SANDBOX_SOCKET: one session sandbox, each turn's
// lease in its own directory under its own envelope policy. The helper is
// faked (createSandbox) so this verifies the wiring; the real microVM is
// covered by the Halo e2e.

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { callLimits } from "./tool_plane/session_sandbox.js";
import { policyPathForEnvelope, selectPolicyForLease, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { loadLeaseLimits } from "../shared/lease_limits.js";
import { digestFile } from "../shared/policy_digest.js";
import { perCallPin, perCallEvidence } from "../shared/testing/sandbox_evidence.js";
import { workspacePath } from "../shared/state_namespace.js";
import { createStagingStore, scanSelected } from "../shared/turn_staging.js";

const HALO = fileURLToPath(new URL("../platforms/halo/", import.meta.url));
const NATIVE = join(HALO, "axis-policy-native.yaml");
const LIMITS = loadLeaseLimits(HALO).limits;
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

function fakeHelper({ skipped = [] } = {}) {
  const calls = [];
  const create = async (opts) => {
    calls.push({ op: "create", ...opts });
    return {
      handle: { ...perCallPin, sandbox_id: "sbx-1" },
      bindInfo: () => ({ ...perCallPin, sandbox_id: "sbx-1", backend: "firecracker", assurance: "high", boot_ms: 1, enforcing: true }),
      importPath: async (path) => calls.push({ op: "import", path }),
      exec: async ({ cwd, leaseId, policy, limits }) => {
        calls.push({ op: "exec", cwd, policy, limits });
        return { ...perCallEvidence(leaseId, policy), code: 0, stdout: "ok", stderr: "", stdoutRaw: "ok", stderrRaw: "", timedOut: false };
      },
      releaseLease: async (leaseId) => calls.push({ op: "release_lease", leaseId }),
      syncBack: async ({ path, keep }) => {
        calls.push({ op: "sync_back", path, keep });
        return { files: 0, bytes: 0, skipped };
      },
      close: async () => calls.push({ op: "destroy" }),
    };
  };
  return { create, calls };
}

async function withGateway(fn, extraEnv = {}, helperOpts = {}) {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    GAS_POLICY_ENGINES: "none",
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "uni-sbx",
    AXIS_USER: "alice",
    GAS_SELECTOR: "keyword",
    SANDBOX_SOCKET: join(dir, "helper.sock"),
    // The sandbox's own sync-backs; with staging, every call's lease is synced back to commit.
    GAS_TURN_STAGING: "off",
    ...extraEnv,
  };
  const helper = fakeHelper(helperOpts);
  const gw = createUnifiedGateway({ env, createSandbox: helper.create });
  try {
    await fn({ gw, env, helper });
  } finally {
    await gw.close();
    await rm(dir, { recursive: true, force: true });
  }
}

test("unified + sandbox: two turns share one sandbox, each lease in its dir under its policy", async () => {
  await withGateway(async ({ gw, env, helper }) => {
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    const a = await gw.runTool("ls -la");
    await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    const b = await gw.runTool("pytest -q");
    assert.notEqual(a.event.lease_id, b.event.lease_id);

    const creates = helper.calls.filter((c) => c.op === "create");
    assert.equal(creates.length, 1);
    assert.equal(creates[0].emptyWorkspace, true);
    assert.equal(creates[0].workspaceSource, env.AXIS_STATE_ROOT);
    const execs = helper.calls.filter((c) => c.op === "exec");
    assert.deepEqual(execs.map((c) => c.cwd), [a.event.lease_id, b.event.lease_id]);
    assert.equal(execs[0].policy, await readFile(policyPathForEnvelope("ReadOnly", env), "utf8"));
    // The shipped catalog grants Testing the rocm capability: ExecuteLocal composed with it.
    const testing = selectPolicyForLease({ envelope: "ExecuteLocal", axis: ["rocm"] }, env);
    assert.equal(execs[1].policy, await readFile(testing.policy, "utf8"));
    assert.match(execs[1].policy, /\/opt\/rocm/);
    assert.deepEqual(a.event.sandbox, { id: "sbx-1", backend: "firecracker", assurance: "high", reported_by: "sandbox" });
    // Each call carries its lease's limits to the sandbox, and the ledger records them.
    assert.deepEqual([a.event.limits, b.event.limits], [LIMITS.get("ReadOnly"), LIMITS.get("ExecuteLocal")]);
    assert.deepEqual(
      execs.map((c) => c.limits),
      [callLimits(LIMITS.get("ReadOnly")), callLimits(LIMITS.get("ExecuteLocal"))],
    );

    // Turn 1's lease is synced back and released before turn 2's runs, which
    // starts from its files; turn 2's at session end.
    const syncA = helper.calls.findIndex((c) => c.op === "sync_back" && c.path === a.event.lease_id);
    const execB = helper.calls.findIndex((c) => c.op === "exec" && c.cwd === b.event.lease_id);
    assert.ok(syncA >= 0 && syncA < execB);
    await gw.close();
    const synced = helper.calls.filter((c) => c.op === "sync_back").map((c) => c.path);
    assert.deepEqual(synced, [a.event.lease_id, b.event.lease_id]);
    assert.equal(helper.calls.at(-1).op, "destroy");
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const rows = db
      .prepare("SELECT json_extract(data,'$.lease_id') l, json_extract(data,'$.reason') r, json_extract(data,'$.synced') s FROM events WHERE event='axis.sandbox_release' ORDER BY id")
      .all();
    const started = db
      .prepare("SELECT json_extract(data,'$.attestation.lease_limits_digest') d FROM events WHERE event='axis.session_start'")
      .get();
    db.close();
    assert.deepEqual(rows, [
      { l: a.event.lease_id, r: "turn_end", s: 1 },
      { l: b.event.lease_id, r: "session_end", s: 1 },
    ]);
    assert.equal(started.d, digestFile(join(HALO, "lease-limits.yaml")));
  });
});

test("unified + sandbox: what a sync-back left in the session is told in the next tool result, once, and not what GAS keeps there by design", async () => {
  await withGateway(
    async ({ gw }) => {
      await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
      const first = await gw.runTool("ls -la");
      assert.doesNotMatch(first.mcpText, /not in the developer's checkout/, "nothing synced back yet");
      await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
      const next = await gw.runTool("pytest -q");
      assert.match(next.mcpText, /\[GAS: not in the developer's checkout; tell them, and do not say these changes landed:\n- \.envrc: GAS never brings it out of the session\n- docs\/latest: it is a link, and GAS brings back regular files only\]\n$/);
      assert.doesNotMatch(next.mcpText, /\.venv|node_modules|\.claude/);
      const again = await gw.runTool("pytest -q");
      assert.doesNotMatch(again.mcpText, /not in the developer's checkout/, "told once");
    },
    {},
    { skipped: [".envrc (refused)", ".venv/lib/site.py (refused)", "node_modules/x/index.js (refused)", ".claude/settings.local.json (refused)", "docs/latest (symlink)"] },
  );
});

test("unified + sandbox: the outgoing manifest retires a skip when it offers a regular replacement", async () => {
  const skipped = ["latest.txt (symlink)", ".envrc (refused)"];
  await withGateway(
    async ({ gw, env, helper }) => {
      await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
      await gw.runTool("ls -la");
      const first = await gw.projectDoor.manifest();
      assert.equal(Object.hasOwn(first.files, "latest.txt"), false);
      assert.ok(helper.calls.some((c) => c.op === "sync_back"), "the first pull saw the skipped paths");

      skipped.shift();
      const dir = workspacePath(env.AXIS_STATE_ROOT, first.lease_id);
      await writeFile(join(dir, "latest.txt"), "regular replacement\n");
      const next = await gw.projectDoor.manifest();
      assert.ok(next.files["latest.txt"], "a pull can now fetch the replacement");

      const { mcpText } = await gw.runTool("ls -la");
      assert.match(mcpText, /- \.envrc:/, "a different skip is still reported");
      assert.doesNotMatch(mcpText, /latest\.txt/, "the obsolete skip is no longer reported");
    },
    { GAS_PROJECT_SYNC_MS: "1" },
    { skipped },
  );
});

test("unified + sandbox: a file a pull kept as the developer's is told in the next tool result, once", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    await gw.runTool("ls -la");
    const head = await gw.projectDoor.manifest();
    const dir = workspacePath(env.AXIS_STATE_ROOT, head.lease_id);
    await mkdir(join(dir, "src"), { recursive: true });
    await writeFile(join(dir, "src/prices.py"), "agent fix\n");
    assert.ok((await gw.projectDoor.manifest()).files["src/prices.py"]);
    gw.projectDoor.landed({
      root: head.root,
      lease_id: head.lease_id,
      written: 0,
      removed: 0,
      kept: 1,
      reasons: { changed_in_checkout: 1 },
      kept_paths: [{ path: "src/prices.py", reason: "changed_in_checkout" }],
    });
    const next = await gw.runTool("pytest -q");
    assert.match(next.mcpText, /- src\/prices\.py: the developer changed it in their checkout, so your change was not applied\]\n$/);
    assert.doesNotMatch((await gw.runTool("pytest -q")).mcpText, /src\/prices\.py/, "told once");
  });
});

test("unified + sandbox + staging: a file of the head a pull kept as the developer's is told in the next tool result, once, and is diverged", async () => {
  await withGateway(async ({ gw, env }) => {
    await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    await gw.runTool("ls -la");
    const root = gw.identity.lineage.campaign_id || gw.identity.lineage.lease_id;
    const store = createStagingStore({ root: `${env.AXIS_STATE_ROOT}.staging`, work: root });
    const src = await mkdtemp(join(tmpdir(), "uni-sbx-src-"));
    await mkdir(join(src, "src"), { recursive: true });
    await writeFile(join(src, "src/prices.py"), "agent fix\n");
    const s = store.open({ session: env.AXIS_SESSION, turn: 1 });
    store.commit(s.id, { lease: gw.identity.turnLeaseId, dir: src, have: {}, now: await scanSelected(src) });
    assert.equal(store.release(s.id, { authorize: () => ({ ok: true }) }).outcome, "released");
    await rm(src, { recursive: true, force: true });

    const head = await gw.projectDoor.manifest();
    assert.deepEqual([head.lease_id, head.generation, Boolean(head.files["src/prices.py"])], [root, 1, true]);
    gw.projectDoor.landed({
      root: head.root,
      lease_id: head.lease_id,
      written: 0,
      removed: 0,
      kept: 1,
      reasons: { changed_in_checkout: 1 },
      kept_paths: [{ path: "src/prices.py", reason: "changed_in_checkout" }],
    });
    const next = await gw.runTool("pytest -q");
    assert.match(next.mcpText, /- src\/prices\.py: the developer changed it in their checkout, so your change was not applied\]/);
    assert.doesNotMatch((await gw.runTool("pytest -q")).mcpText, /src\/prices\.py/, "told once");
    assert.deepEqual(store.diverged().map((d) => [d.path, d.reason, d.generation]), [["src/prices.py", "changed_in_checkout", 1]]);
  }, { GAS_TURN_STAGING: "on" });
});

async function catalogWithLimits(dir, label, limits) {
  const raw = JSON.parse(await readFile(defaultCatalogPath(), "utf8"));
  raw.schema_version = 2;
  raw.rows = raw.rows.map((r) => (r.label === label ? { ...r, limits } : r));
  const path = join(dir, "catalog.json");
  await writeFile(path, JSON.stringify(raw, null, 2));
  return path;
}

test("unified + sandbox: a row's limits lower its lease's, and another row's call keeps the platform's", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-lim-"));
  try {
    const catalog = await catalogWithLimits(dir, "Testing", { cpus: 2, memory_mb: 4096 });
    await withGateway(
      async ({ gw, helper }) => {
        await gw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
        const a = await gw.runTool("ls -la");
        await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
        const b = await gw.runTool("pytest -q");
        const lowered = { ...LIMITS.get("ExecuteLocal"), cpus: 2, memory_mb: 4096 };
        assert.deepEqual([a.event.limits, b.event.limits], [LIMITS.get("ReadOnly"), lowered]);
        const execs = helper.calls.filter((c) => c.op === "exec");
        assert.deepEqual(execs.map((c) => c.limits), [callLimits(LIMITS.get("ReadOnly")), callLimits(lowered)]);
      },
      { AXIS_CATALOG: catalog },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified + sandbox: a row that asks more than the platform gives is refused and nothing runs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-lim-"));
  try {
    const catalog = await catalogWithLimits(dir, "Testing", { memory_mb: LIMITS.get("ExecuteLocal").memory_mb + 1 });
    await withGateway(
      async ({ gw, helper }) => {
        await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
        const r = await gw.runTool("pytest -q");
        assert.equal(r.event.limits, undefined);
        assert.match(JSON.stringify(r), /limits_unavailable.*catalog Testing limits memory_mb/);
        assert.equal(helper.calls.filter((c) => c.op === "exec").length, 0);
      },
      { AXIS_CATALOG: catalog },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified + sandbox: with classification off, the root lease runs under ReadOnly, not AXIS_POLICY", async () => {
  await withGateway(
    async ({ gw, env, helper }) => {
      const r = await gw.runTool("ls -la");
      assert.equal(r.ran, true);
      assert.equal(r.event.envelope, undefined);
      const execs = helper.calls.filter((c) => c.op === "exec");
      assert.equal(execs.length, 1);
      assert.equal(execs[0].policy, await readFile(policyPathForEnvelope("ReadOnly", env), "utf8"));
      assert.equal(r.event.policy_digest, verifyEnvelopePolicyDigest("ReadOnly", env).actual);
      assert.equal(r.event.policy_digest_reason, undefined, "ReadOnly is the policy of a lease without an envelope, not a fallback");
      assert.deepEqual(r.event.limits, LIMITS.get("ReadOnly"));
    },
    { AXIS_POLICY: NATIVE },
  );
});

test("unified + sandbox: a call with no policy matching its pin is refused and nothing runs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "uni-sbx-pol-"));
  try {
    await copyFile(join(HALO, "axis-policy-readonly.digest"), join(dir, "axis-policy-readonly.digest"));
    await writeFile(join(dir, "axis-policy-readonly.yaml"), "version: 1\nname: tampered\n");
    await withGateway(
      async ({ gw, helper }) => {
        const r = await gw.runTool("echo should-not-run");
        assert.equal(r.event.outcome, "sandbox_error");
        assert.equal(r.event.policy_digest, undefined);
        assert.equal(r.event.policy_digest_reason, "mismatch");
        assert.equal(helper.calls.filter((c) => c.op === "exec").length, 0);
      },
      { AXIS_POLICY_DIR: dir, AXIS_POLICY: NATIVE },
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified + sandbox: a revoked lease is synced back on its refused call, the sandbox stays", async () => {
  await withGateway(async ({ gw, helper }) => {
    await gw.classifyRequest(newTurn("run the build"));
    const ok = await gw.runTool("echo before");
    assert.equal(ok.ran, true);
    const child = ok.event.lease_id;
    gw.sink.applyLeaseCommand({ command_id: "rev", op: LEASE_OP.revoke, lease_id: child });
    const blocked = await gw.runTool("echo after");
    assert.equal(blocked.ran, false);
    assert.deepEqual(
      helper.calls.filter((c) => c.op !== "import").map((c) => [c.op, c.path ?? c.cwd ?? c.leaseId ?? null]),
      [["create", null], ["exec", child], ["release_lease", child], ["sync_back", child]],
    );
  });
});
