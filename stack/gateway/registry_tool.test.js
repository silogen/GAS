// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of the registry hop, with the sandbox, the policy
// authority and the approver faked: which lease it acts under, the receipt
// before anything is fetched, the work's pinned lockfile, the consult.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress } from "../shared/catalog.js";
import { openRepository, pinPath, writePin } from "../shared/project_memory.js";
import { FACTS_COMMAND, FACTS_MARKER, INSTALLED_MARKER } from "../shared/registry/hop.js";
import { fakeIndex, sha256Hex, wheel } from "../shared/registry/test_fixtures.js";
import { ensureLeaseWorkspace } from "../shared/state_namespace.js";
import { harnessConfigDir } from "../shared/work_conversation.js";
import { createRegistryTool } from "./registry_tool.js";
import { SessionIdentity } from "./tool_plane/identity.js";

const PROJECTS = {
  requests: [wheel("requests", "2.34.2", ["idna<4,>=2.5", "certifi>=2017.4.17"])],
  idna: [wheel("idna", "3.20")],
  certifi: [wheel("certifi", "2026.10.23")],
  pip: [wheel("pip", "26.3")],
};
const sha = (p) => sha256Hex(PROJECTS[p][0].bytes);
const LOCK = ["requests==2.34.2", "idna==3.20", "certifi==2026.10.23"]
  .map((pin, i) => `${pin} --hash=sha256:${sha(["requests", "idna", "certifi"][i])}`)
  .join("\n");

async function world(fn, { tainted = false, scopes = [], judge = async () => ({}), leases: extra = [], turnEnvelope = "ExecuteLocal" } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "registry-tool-"));
  try {
    const [claim] = normalizeEgress([
      {
        audience: "registry",
        slot: "pypi",
        ecosystem: "pypi",
        index: "https://pypi.test/simple/",
        file_hosts: ["files.test"],
        installer: { name: "pip", version: "26.3", sha256: sha("pip") },
        allow: ["requests", "idna", "certifi"],
        scopes,
      },
    ]);
    const leases = new Map([
      ["L-turn", { lease_id: "L-turn", state: "ACTIVE", envelope: turnEnvelope, egress: [] }],
      ["L-test", { lease_id: "L-test", state: "ACTIVE", egress: [] }],
      ["L-dep", { lease_id: "L-dep", state: "ACTIVE", egress: [claim] }],
      ...extra,
    ]);
    const identity = new SessionIdentity({ AXIS_SESSION: "s1", AXIS_USER: "alice" });
    identity.lineage = { lease_id: "L-turn", campaign_id: "root1", lease_epoch: 1 };
    identity.lineageBound = true;
    identity.turnLeaseId = "L-turn";
    identity.taint = tainted ? { taint_id: "t1", cleared: null } : null;
    identity.catalogAdmit = {
      authorities: [
        { mint: true, lease_id: "L-test", role_id: 1 },
        { mint: true, lease_id: "L-dep", role_id: 2 },
      ],
    };
    const events = [];
    const runs = [];
    const approvals = [];
    const stateRoot = join(dir, "state");
    const env = { GAS_REGISTRY_HOP: "on", GAS_CONVERSATIONS_DIR: join(dir, "conversations"), GAS_REGISTRY_CACHE: join(dir, "cache") };
    const idx = fakeIndex(PROJECTS);
    const tool = createRegistryTool({
      env,
      auditDb: join(dir, "audit.db"),
      stateRoot,
      sink: { ok: () => true, emit: (e) => events.push(e), leases: () => leases },
      fallback: { health: () => ({ dropped: 0 }), emit: () => {} },
      identity,
      admission: { judge },
      approver: {
        request: async (a) => {
          approvals.push(a);
          return { decision: "approved", approver: "bob", decided_at: Date.now() / 1000 };
        },
      },
      isTainted: () => tainted,
      currentTurn: () => 3,
      taintSummary: (t) => (t ? { taint_id: t.taint_id } : null),
      emitApproval: () => {},
      fetchImpl: idx.fetch,
      runTool: async (command, _exec, _harness, _authority, leaseId) => {
        runs.push({ command, leaseId });
        if (command === FACTS_COMMAND) {
          const facts = `${FACTS_MARKER}${JSON.stringify({ version: [3, 12, 3], machine: "x86_64", libc: "glibc 2.39", release: "6.1" })}`;
          return { ran: true, result: { code: 0, stdout: facts, stdoutRaw: `[axis] trace: exec\n${facts}\n[axis] trace: exit 0\n` } };
        }
        const drop = /--find-links (\S+) /.exec(command)[1];
        const lines = readFileSync(join(ensureLeaseWorkspace(stateRoot, leaseId ?? identity.turnLeaseId), drop, "requirements.txt"), "utf8").trim().split("\n");
        const installed = lines.map((l) => {
          const [, name, version, digest] = /^(\S+)==(\S+) --hash=sha256:([0-9a-f]{64})$/.exec(l);
          return { name, version, sha256: digest };
        });
        return { ran: true, result: { code: 0, stdout: `${INSTALLED_MARKER}${JSON.stringify(installed)}\n` } };
      },
    });
    const rows = () => events.filter((e) => e.event === "axis.registry_call").map((e) => e.registry);
    await fn({ dir, env, tool, runs, rows, approvals, idx });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test("install_packages fetches on the registry claim of the turn's catalog lease, installs into the turn's own lease, and records the receipt before anything is fetched", async () => {
  await world(async ({ tool, runs, rows, idx }) => {
    const text = await tool.installPackages({ packages: ["requests"] });
    assert.match(text, /^installed into \.venv, with no network: requests==2\.34\.2, idna==3\.20, certifi==2026\.10\.23/);
    assert.deepEqual(runs.map((r) => [r.command === FACTS_COMMAND ? "facts" : "install", r.leaseId]), [
      ["facts", undefined],
      ["install", undefined],
    ], "both run under the turn's lease: no lease named");
    const [receipt, done] = rows();
    assert.deepEqual([receipt.stage, done.stage, done.decision, done.lease_id, done.turn_lease_id], ["receipt", "done", "installed", "L-dep", "L-turn"]);
    assert.equal(receipt.receipt, done.receipt);
    assert.ok(idx.calls.some((u) => u.endsWith(".whl")), "the wheels were fetched");
    await tool.installPackages({ packages: ["idna"] });
    assert.equal(runs.filter((r) => r.command === FACTS_COMMAND).length, 1, "the sandbox's facts are asked once a session");
  });
});

test("a read-only turn cannot install: refused before anything is fetched", async () => {
  await world(
    async ({ tool, rows, idx }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /this turn is ReadOnly, and an install changes the workspace/);
      assert.deepEqual(rows().map((r) => [r.decision, r.reason, r.lease_id]), [["refused", "read_only_turn", "L-dep"]]);
      assert.deepEqual(idx.calls, []);
    },
    { turnEnvelope: "ReadOnly" },
  );
});

test("no lease with a registry claim: refused, and recorded", async () => {
  await world(
    async ({ tool, rows }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /no lease this turn carries a registry route/);
      assert.deepEqual(rows().map((r) => [r.decision, r.reason]), [["refused", "no_registry_lease"]]);
    },
    { leases: [["L-dep", { lease_id: "L-dep", state: "REVOKED", egress: [] }]] },
  );
});

test("a tainted session installs the lockfile at the work's pinned commit, not the workspace's copy", async () => {
  await world(
    async ({ dir, env, tool, rows }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /installs only the work's pinned lockfile/);
      assert.match(await tool.installPackages({ lockfile: "requirements.txt" }), /no pinned commit/);

      const repo = join(dir, "repo");
      mkdirSync(repo);
      const git = (...args) => execFileSync("git", ["-C", repo, ...args], { stdio: "pipe" }).toString().trim();
      git("init", "-q");
      git("config", "user.email", "t@example.com");
      git("config", "user.name", "t");
      writeFileSync(join(repo, "requirements.txt"), `${LOCK}\n`);
      git("add", "requirements.txt");
      git("commit", "-q", "-m", "pin");
      const commit = git("rev-parse", "HEAD");
      writeFileSync(join(repo, "requirements.txt"), `evil==1.0 --hash=sha256:${"e".repeat(64)}\n`);
      const conversation = randomUUID();
      mkdirSync(env.GAS_CONVERSATIONS_DIR, { recursive: true });
      writeFileSync(join(env.GAS_CONVERSATIONS_DIR, "root1.json"), JSON.stringify({ harness: "claude-code", conversation_id: conversation }));
      writePin(pinPath(harnessConfigDir(env.GAS_CONVERSATIONS_DIR, conversation)), { commit, repository: openRepository(repo).root });

      const text = await tool.installPackages({ lockfile: "requirements.txt" });
      assert.match(text, /^installed into \.venv/, text);
      const done = rows().filter((r) => r.stage === "done").pop();
      assert.deepEqual(done.requested, ["requests==2.34.2", "idna==3.20", "certifi==2026.10.23"], "the pinned file, not the edited one");
      assert.equal(done.tainted, true);
    },
    { tainted: true, scopes: ["lockfile"] },
  );
});

test("the policy authority: no answer refuses; an alert holds the request for the approver", async () => {
  await world(
    async ({ tool, rows }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /refused it: guard_unavailable/);
      assert.equal(rows().pop().reason, "consult_refused");
    },
    { judge: async () => ({ admissionEngine: { name: "defenseclaw", reachable: false, verdict: "refuse", rule_ids: [] } }) },
  );
  await world(
    async ({ tool, approvals }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/);
      assert.deepEqual(approvals.map((a) => [a.kind, a.stage, a.registry, a.turn]), [["packages", "consult", "pypi", 3]]);
    },
    { judge: async () => ({ admissionEngine: { name: "defenseclaw", reachable: true, verdict: "admit", reason: "alert", rule_ids: ["PKG-TYPO"] } }) },
  );
});
