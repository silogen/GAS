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
import { LEASE_OP } from "../shared/lease_authority.js";
import { openRepository, pinPath, writePin } from "../shared/project_memory.js";
import { FACTS_COMMAND, FACTS_MARKER, INSTALLED_MARKER } from "../shared/registry/hop.js";
import { fakeIndex, sha256Hex, wheel } from "../shared/registry/test_fixtures.js";
import { ensureLeaseWorkspace } from "../shared/state_namespace.js";
import { harnessConfigDir } from "../shared/work_conversation.js";
import { createRegistryTool, ecosystemOf, packageApprovalKey, restoreArgs } from "./registry_tool.js";
import { SessionIdentity } from "./tool_plane/identity.js";
import { SqliteEventSink } from "./tool_plane/sqlite_events.js";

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

/** The ledger's registryHistory over `ledger`, as the sink answers it for an ACTIVE root1. */
const historyOf = (ledger) => (root) =>
  root !== "root1"
    ? []
    : ledger
        .filter(
          (e) =>
            (e.event === "axis.registry_call" && e.registry.stage === "done" && e.registry.decision === "installed") ||
            ((e.event === "axis.approval.pending" || e.event === "axis.approval.decided") && e.approval.kind === "packages"),
        )
        .map((e) => ({ event: e.event, session: e.identity.session, ...(e.registry ? { registry: e.registry } : { approval: e.approval }) }));

async function world(
  fn,
  { usable = null, tainted = false, scopes = [], judge = async () => ({}), leases: extra = [], turnEnvelope = "ExecuteLocal", env: extraEnv = {}, ledger = [], session = "s1", history = historyOf(ledger), projects = PROJECTS, route = null, onApprove = () => {} } = {},
) {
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
    const identity = new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: "alice" });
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
    const events = ledger;
    const runs = [];
    const approvals = [];
    const stateRoot = join(dir, "state");
    const env = { GAS_REGISTRY_HOP: "on", GAS_CONVERSATIONS_DIR: join(dir, "conversations"), GAS_REGISTRY_CACHE: join(dir, "cache"), ...extraEnv };
    const idx = fakeIndex(projects);
    // As the gateway runs a call: the rebuild first, then the call brings the turn's lease into the sandbox.
    const inSandbox = new Set();
    const gateway = async () => {
      await tool.restore();
      inSandbox.add(identity.turnLeaseId);
    };
    const call = async (command) => {
      await gateway();
      runs.push({ command, turnLeaseId: identity.turnLeaseId });
    };
    const leave = (id) => {
      inSandbox.delete(id);
      tool.released(id);
    };
    const tool = createRegistryTool({
      env,
      auditDb: join(dir, "audit.db"),
      stateRoot,
      sink: { ok: () => true, emit: (e) => events.push(e), leases: () => leases, registryHistory: history },
      fallback: { health: () => ({ dropped: 0 }), emit: () => {} },
      identity,
      admission: { judge },
      approver: {
        request: async (a) => {
          approvals.push(a);
          onApprove(leases);
          return { decision: "approved", approver: "bob", decided_at: Date.now() / 1000 };
        },
      },
      isTainted: () => tainted,
      currentTurn: () => 3,
      taintSummary: (t) => (t ? { taint_id: t.taint_id } : null),
      emitApproval: (kind, approval) => events.push({ event: `axis.approval.${kind}`, identity: { session }, approval }),
      fetchImpl: idx.fetch,
      fresh: (id) => !inSandbox.has(id),
      ...(usable ? { usable } : {}),
      ...(route ? { route: (itemOf, authority) => route(itemOf, leases, authority) } : {}),
      runTool: async (command, _exec, _harness, _authority, leaseId) => {
        await gateway();
        runs.push({ command, leaseId, turnLeaseId: identity.turnLeaseId });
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
    const rows = () => events.filter((e) => e.event === "axis.registry_call" && e.identity.session === session).map((e) => e.registry);
    const carried = () => events.filter((e) => e.event === "axis.approval.carried" && e.identity.session === session).map((e) => e.approval);
    await fn({ dir, env, tool, runs, rows, carried, approvals, idx, identity, leases, call, leave, inSandbox });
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

test("with the gateway's routing, the claim comes from the lease it routes to, recorded with how it was chosen", async () => {
  const asked = [];
  await world(
    async ({ tool, rows }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed into \.venv/);
      const done = rows().find((r) => r.stage === "done");
      assert.deepEqual([done.decision, done.lease_id, done.turn_lease_id], ["installed", "L-dep", "L-turn"]);
      assert.deepEqual(done.route, { by: "routed", label: "Dependencies" });
      assert.deepEqual(asked, ["L-turn", "L-test", "L-dep"], "every lease of the turn is offered to the router");
    },
    {
      route: (itemOf, leases) => {
        asked.length = 0;
        let pick = null;
        for (const id of ["L-turn", "L-test", "L-dep"]) {
          asked.push(id);
          const item = itemOf({ lease_id: id, lease: leases.get(id) });
          if (item && !pick) pick = { lease_id: id, item, route: { by: "routed", label: "Dependencies" } };
        }
        return pick;
      },
    },
  );
});

test("with the gateway's routing, two leases with registry claims neither below the other: refused before anything is fetched", async () => {
  await world(
    async ({ tool, rows, idx }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /none is the least privileged/);
      assert.deepEqual(rows().map((r) => [r.decision, r.reason]), [["refused", "name_a_row"]]);
      assert.deepEqual(idx.calls, []);
    },
    { route: () => ({ refused: "name_a_row", labels: ["A", "B"] }) },
  );
});

const LABELS = { "L-dep": "Dependencies", "L-dep2": "Mirror", "L-npm": "Web", "L-npm2": "WebMirror" };
/** The gateway's routing in small: the row `authority` names, else the one
 *  lease with a claim, else name_a_row when several have one. */
const byName = (itemOf, leases, authority) => {
  const held = [...leases.values()]
    .map((lease) => ({ lease_id: lease.lease_id, label: LABELS[lease.lease_id], item: itemOf({ lease_id: lease.lease_id, lease }) }))
    .filter((c) => c.item);
  if (authority != null) {
    const c = held.find((h) => h.label === authority);
    return c ? { lease_id: c.lease_id, item: c.item, route: { by: "named", label: c.label } } : { refused: "row_not_held" };
  }
  if (held.length > 1) return { refused: "name_a_row", labels: held.map((h) => h.label) };
  return held.length ? { lease_id: held[0].lease_id, item: held[0].item, route: { by: "routed", label: held[0].label } } : null;
};

test("install_packages takes authority: two registry leases refuse an unnamed install, and the named one installs, and its rebuild keeps the row", async () => {
  await world(
    async ({ tool, rows, idx, identity, leases, call }) => {
      leases.set("L-dep2", { ...leases.get("L-dep"), lease_id: "L-dep2" });
      assert.match(await tool.installPackages({ packages: ["requests"] }), /none is the least privileged; name one with authority/);
      assert.deepEqual(rows().map((r) => [r.decision, r.reason]), [["refused", "name_a_row"]]);
      assert.deepEqual(idx.calls, [], "nothing fetched for the unnamed install");

      assert.match(await tool.installPackages({ packages: ["requests"], authority: "Mirror" }), /^installed into \.venv/);
      const done = rows().filter((r) => r.stage === "done").pop();
      assert.deepEqual([done.decision, done.lease_id, done.route], ["installed", "L-dep2", { by: "named", label: "Mirror" }]);

      assert.match(await tool.installPackages({ packages: ["requests"], authority: "Nobody" }), /holds no lease for that row/);

      identity.turnLeaseId = "L-next";
      await call("python -c 'import requests'");
      const rebuilt = rows().filter((r) => r.restore && r.stage === "done");
      assert.deepEqual(
        rebuilt.map((r) => [r.decision, r.lease_id, r.turn_lease_id, r.route]),
        [["installed", "L-dep2", "L-next", { by: "named", label: "Mirror" }]],
        "the rebuild names the row the install named",
      );
    },
    { leases: [["L-next", { lease_id: "L-next", state: "ACTIVE", envelope: "ExecuteLocal", egress: [] }]], route: byName },
  );
});

test("a rebuild routes each install for its own ecosystem: an npm install no row is below the others for is refused, and the PyPI one still rebuilt", async () => {
  const ledger = [];
  await world(async ({ tool }) => assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/), { ledger, route: byName });
  ledger.push({
    event: "axis.registry_call",
    identity: { session: "s1" },
    registry: { stage: "done", decision: "installed", ecosystem: "npm", kind: "names", requested: ["is-odd@^3"], npm: { top: ["is-odd@3.0.1"], files: [] } },
  });
  const npmClaim = { audience: "registry", slot: "npm", ecosystem: "npm", index: "https://npm.test/", file_hosts: ["npm.test"] };
  await world(
    async ({ rows, call }) => {
      await call("python -c 'import requests'");
      assert.deepEqual(
        rows().filter((r) => r.restore && r.stage === "done").map((r) => [r.ecosystem ?? "pypi", r.decision, r.reason ?? null]),
        [
          ["pypi", "installed", null],
          ["npm", "refused", "name_a_row"],
        ],
      );
    },
    {
      ledger,
      session: "s2",
      route: byName,
      leases: [
        ["L-npm", { lease_id: "L-npm", state: "ACTIVE", egress: [npmClaim] }],
        ["L-npm2", { lease_id: "L-npm2", state: "ACTIVE", egress: [npmClaim] }],
      ],
    },
  );
});

test("a package-lock.json goes to the turn's npm registry claim, never the PyPI one", async () => {
  assert.deepEqual(
    [
      { lockfile: "web/package-lock.json" },
      { lockfile: "package-lock.json" },
      { lockfile: "requirements.txt" },
      { packages: ["requests"] },
      { ecosystem: "npm", packages: ["is-odd"] },
      { ecosystem: "pypi", lockfile: "package-lock.json" },
      { ecosystem: "cargo", packages: ["serde"] },
    ].map(ecosystemOf),
    ["npm", "npm", "pypi", "pypi", "npm", "pypi", "unknown"],
  );
  await world(async ({ tool, rows, idx }) => {
    assert.match(await tool.installPackages({ lockfile: "package-lock.json" }), /no lease this turn carries a registry route for npm/);
    assert.match(await tool.installPackages({ ecosystem: "npm", packages: ["is-odd"] }), /no lease this turn carries a registry route for npm/);
    assert.match(await tool.installPackages({ ecosystem: "cargo", packages: ["serde"] }), /no lease this turn carries a registry route for unknown/);
    assert.deepEqual(rows().map((r) => [r.decision, r.reason, r.ecosystem]), [
      ["refused", "no_registry_lease", "npm"],
      ["refused", "no_registry_lease", "npm"],
      ["refused", "no_registry_lease", "unknown"],
    ]);
    assert.deepEqual(idx.calls, []);
  });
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

test("with no launcher (an installed desk), the work is pinned when its checkout comes in, and a later commit does not move the pin", async () => {
  await world(
    async ({ dir, tool, rows }) => {
      const untainted = await tool.installPackages({ lockfile: "requirements.txt" });
      assert.match(untainted, /no pinned commit/);
      assert.doesNotMatch(untainted, /name the packages/, "a tainted session may not install by name");

      const work = join(dir, "state", "root1");
      mkdirSync(join(dir, "state", "outer"), { recursive: true });
      execFileSync("git", ["-C", join(dir, "state"), "init", "-q"]);
      mkdirSync(join(dir, "state", "plain"));
      assert.equal(tool.pinStart("root1", join(dir, "state", "plain")).reason, "not_a_repository", "never the repository above it");

      mkdirSync(work);
      const git = (...args) => execFileSync("git", ["-C", work, ...args], { stdio: "pipe" }).toString().trim();
      git("init", "-q");
      git("config", "user.email", "t@example.com");
      git("config", "user.name", "t");
      writeFileSync(join(work, "requirements.txt"), `${LOCK}\n`);
      git("add", "requirements.txt");
      git("commit", "-q", "-m", "pin");
      const commit = git("rev-parse", "HEAD");
      assert.deepEqual(tool.pinStart("root1", work), { commit, pinned_by: "work_start" });

      writeFileSync(join(work, "requirements.txt"), `evil==1.0 --hash=sha256:${"e".repeat(64)}\n`);
      git("commit", "-q", "-am", "the sandbox's commit");
      assert.deepEqual(tool.pinStart("root1", work), { commit, pinned_by: "work" }, "the first pin stays");

      const text = await tool.installPackages({ lockfile: "requirements.txt" });
      assert.match(text, /^installed into \.venv/, text);
      assert.deepEqual(rows().filter((r) => r.stage === "done").pop().requested, ["requests==2.34.2", "idna==3.20", "certifi==2026.10.23"]);
    },
    { tainted: true, scopes: ["lockfile"] },
  );
  await world(async ({ tool }) => {
    assert.match(await tool.installPackages({ lockfile: "requirements.txt" }), /no pinned commit .*; name the packages to install instead/);
  });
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

test("a lease no call could run on any more once the approver decided, though still ACTIVE: refused, nothing fetched or delivered", async () => {
  for (const gone of ["L-turn", "L-dep"]) {
    await world(
      async ({ tool, rows, idx, approvals }) => {
        assert.match(await tool.installPackages({ packages: ["requests"] }), /holds work from a lease that was stopped, so nothing is fetched or delivered/, gone);
        assert.equal(approvals.length, 1, gone);
        assert.deepEqual(rows().map((r) => [r.decision, r.reason]), [["refused", "lease_revoked"]], gone);
        assert.equal(idx.calls.filter((u) => u.endsWith(".whl")).length, 0, gone);
      },
      { judge: async () => ALERT, usable: (id) => id !== gone },
    );
  }
});

test("a lease revoked or past its expiry while the approver decides, the install's own or one above the turn: refused, nothing fetched or delivered", async () => {
  const revoke = (id) => (leases) => leases.set(id, { ...leases.get(id), state: "REVOKED" });
  // Still ACTIVE: the expiry sweep has not run.
  const expire = (id) => (leases) => leases.set(id, { ...leases.get(id), expiry: Date.now() / 1000 - 1 });
  for (const [id, end] of ["L-dep", "L-turn", "L-root"].flatMap((id) => [[id, revoke], [id, expire]])) {
    await world(
      async ({ tool, rows, idx, approvals }) => {
        assert.match(await tool.installPackages({ packages: ["requests"] }), /was revoked or expired while it waited, or holds work from a lease that was stopped, so nothing is fetched or delivered/, id);
        assert.equal(approvals.length, 1, id);
        assert.deepEqual(rows().map((r) => [r.stage, r.decision, r.reason]), [["done", "refused", "lease_revoked"]], id);
        assert.equal(idx.calls.filter((u) => u.endsWith(".whl")).length, 0, id);
      },
      {
        judge: async () => ALERT,
        leases: [
          ["L-root", { lease_id: "L-root", state: "ACTIVE", egress: [] }],
          ["L-turn", { lease_id: "L-turn", parent_lease_id: "L-root", state: "ACTIVE", envelope: "ExecuteLocal", egress: [] }],
        ],
        onApprove: end(id),
      },
    );
  }
});

const NEXT = ["L-next", { lease_id: "L-next", state: "ACTIVE", envelope: "ExecuteLocal", egress: [] }];

test("a turn lease that comes in from the host's copy gets the session's installs again, asking nobody, once until it leaves the sandbox", async () => {
  await world(
    async ({ tool, rows, approvals, identity, idx, call, leave, inSandbox }) => {
      assert.equal(tool.restore(), null, "nothing installed yet: nothing to rebuild");
      assert.match(await tool.installPackages({ packages: ["requests>=2"], environment: ".venv-app" }), /^installed/);
      const before = rows().length;
      const fetched = idx.calls.filter((u) => u.endsWith(".whl")).length;

      identity.turnLeaseId = "L-next";
      inSandbox.add("L-next");
      assert.equal(tool.restore(), null, "a lease already in the sandbox keeps its own");
      inSandbox.delete("L-next");
      await call("python -c 'import requests'");
      const [receipt, done] = rows().slice(before);
      assert.deepEqual(
        [receipt.stage, receipt.restore, done.stage, done.restore, done.decision, done.lease_id, done.turn_lease_id, done.environment],
        ["receipt", true, "done", true, "installed", "L-dep", "L-next", ".venv-app"],
      );
      assert.deepEqual(done.requested, ["requests==2.34.2"], "the name asked for, pinned to the version installed");
      assert.deepEqual(done.installed.map((i) => i.name).sort(), ["certifi", "idna", "requests"]);
      assert.equal(idx.calls.filter((u) => u.endsWith(".whl")).length, fetched, "every wheel from the cache");
      assert.deepEqual(approvals, []);

      await call("python -c 'import requests'");
      assert.equal(rows().length, before + 2, "once while the lease stays in the sandbox");
      leave("L-next");
      await call("python -c 'import requests'");
      assert.equal(rows().filter((r) => r.restore && r.stage === "done").length, 2, "again after it left the sandbox");
    },
    { leases: [NEXT] },
  );
});

test("the model's install as a fresh lease's first call comes after the rebuild, each receipt directly followed by its done row", async () => {
  await world(
    async ({ tool, rows, identity }) => {
      await tool.installPackages({ packages: ["requests"] });
      const before = rows().length;
      identity.turnLeaseId = "L-next";
      assert.match(await tool.installPackages({ packages: ["idna"], environment: ".venv-more" }), /^installed/);
      assert.deepEqual(
        rows().slice(before).map((r) => [r.stage, r.restore === true, r.environment]),
        [["receipt", true, ".venv"], ["done", true, ".venv"], ["receipt", false, ".venv-more"], ["done", false, ".venv-more"]],
      );
    },
    { leases: [NEXT] },
  );
});

const ALERT = { admissionEngine: { name: "defenseclaw", reachable: true, verdict: "admit", reason: "alert", rule_ids: ["PKG-TYPO"] } };

test("a rebuild asks nobody: it takes the work's approval of exactly that request, recorded as carried, and the model's own install asks as before", async () => {
  await world(
    async ({ tool, rows, carried, approvals, identity, call }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/);
      assert.equal(approvals.length, 1, "the model's install was held for the approver");
      identity.turnLeaseId = "L-next";
      await call("python -c 'import requests'");
      const done = rows().pop();
      assert.deepEqual([done.restore, done.decision, done.turn_lease_id], [true, "installed", "L-next"]);
      assert.deepEqual(done.approvals, [{ stage: "consult", items: 1, decision: "approved", approver: "bob" }]);
      assert.equal(approvals.length, 1, "nobody was asked again");
      assert.deepEqual(
        carried().map((c) => [c.approval_id, c.kind, c.stage, c.from_session, c.lease_id, c.packages.map((p) => p.name)]),
        [[approvals[0].approval_id, "packages", "consult", "s1", "L-next", ["requests==2.34.2"]]],
      );
      assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/);
      assert.equal(approvals.length, 2);
    },
    { leases: [NEXT], judge: async () => ALERT },
  );
});

test("a rebuild asks nobody: what no approval of the work matches is refused and recorded", async () => {
  await world(
    async ({ tool, rows, carried, approvals, identity, call }) => {
      assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/);
      identity.turnLeaseId = "L-next";
      await call("python -c 'import requests'");
      const done = rows().pop();
      assert.deepEqual([done.restore, done.decision, done.reason, done.turn_lease_id], [true, "refused", "restore_needs_approval", "L-next"]);
      assert.deepEqual([approvals, carried()], [[], []], "nobody asked, nothing carried");
    },
    // Only the rebuild's pinned request is held: the model's was never approved.
    { leases: [NEXT], judge: async ({ command }) => (command.includes("==") ? ALERT : {}) },
  );
});

test("a later session of the work gets its earlier sessions' installs from the ledger, and their approvals", async () => {
  const ledger = [];
  await world(
    async ({ tool, approvals }) => {
      assert.match(await tool.installPackages({ packages: ["requests"], environment: ".venv-app" }), /^installed/);
      assert.equal(approvals.length, 1);
    },
    { ledger, judge: async () => ALERT },
  );
  await world(
    async ({ rows, carried, approvals, call }) => {
      await call("python -c 'import requests'");
      const done = rows().pop();
      assert.deepEqual([done.restore, done.decision, done.turn_lease_id, done.environment], [true, "installed", "L-turn", ".venv-app"]);
      assert.deepEqual(done.requested, ["requests==2.34.2"]);
      assert.deepEqual(approvals, [], "the second session asked nobody");
      assert.deepEqual(carried().map((c) => [c.from_session, c.stage]), [["s1", "consult"]]);
    },
    { ledger, session: "s2", judge: async () => ALERT },
  );
});

test("a later session's rebuild takes exactly the files the work installed: not a newer dependency, and nothing when a file is gone or unnamed", async () => {
  const ledger = [];
  await world(async ({ tool }) => assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/), { ledger });
  const [first] = ledger.filter((e) => e.event === "axis.registry_call" && e.registry.stage === "done").map((e) => e.registry);
  const files = (rec) => rec.installed.map((i) => `${i.name}==${i.version} ${i.sha256}`).sort();

  const newer = { ...PROJECTS, idna: [...PROJECTS.idna, wheel("idna", "3.21")] };
  await world(
    async ({ rows, call }) => {
      await call("python -c 'import requests'");
      const done = rows().pop();
      assert.deepEqual([done.restore, done.decision], [true, "installed"]);
      assert.deepEqual(files(done), files(first), "idna 3.20 as installed, though the index now offers 3.21");
    },
    { ledger, session: "s2", projects: newer },
  );

  const rebuilt = { ...PROJECTS, certifi: [wheel("certifi", "2026.10.23", [], { files: [["certifi/changed.py", ""]] })] };
  await world(
    async ({ rows, runs, call }) => {
      await call("python -c 'import requests'");
      const done = rows().pop();
      assert.deepEqual([done.restore, done.decision, done.reason], [true, "refused", "restore_file_gone"]);
      assert.match(done.message, /certifi==2026\.10\.23/);
      assert.ok(!runs.some((r) => r.command.includes("pip install")), "nothing installed");
    },
    { ledger, session: "s3", projects: rebuilt },
  );

  const unnamed = ledger.map((e) =>
    e.event === "axis.registry_call" && e.registry.stage === "done"
      ? { ...e, registry: { ...e.registry, resolved: e.registry.resolved.map(({ sha256, ...p }) => p) } }
      : e,
  );
  await world(
    async ({ rows, runs, call }) => {
      await call("python -c 'import requests'");
      assert.deepEqual(rows().filter((r) => r.stage === "done").map((r) => [r.restore, r.decision, r.reason]), [[true, "refused", "restore_unpinned"]]);
      assert.ok(!runs.some((r) => r.command.includes("pip install")), "nothing installed");
    },
    { ledger: unnamed, session: "s4" },
  );
});

test("the model's own install passes no files to the hop: a request naming files is an ordinary install", async () => {
  await world(async ({ tool, rows }) => {
    assert.match(await tool.installPackages({ packages: ["requests"], files: [{ name: "requests", version: "2.34.2", sha256: "0".repeat(64) }] }), /^installed/);
    assert.deepEqual(rows().pop().installed.map((i) => i.name).sort(), ["certifi", "idna", "requests"]);
  });
});

test("a later session rebuilds nothing of a work whose root is not ACTIVE, or when the ledger cannot be read", async () => {
  const ledger = [];
  await world(async ({ tool }) => assert.match(await tool.installPackages({ packages: ["requests"] }), /^installed/), { ledger });
  for (const history of [() => [], () => null]) {
    await world(
      async ({ rows, call }) => {
        await call("ls");
        assert.deepEqual(rows(), []);
      },
      { ledger, session: "s2", history },
    );
  }
});

test("no rebuild into a turn that cannot install, or with GAS_REGISTRY_RESTORE=off", async () => {
  await world(
    async ({ tool, rows, runs, identity, call }) => {
      await tool.installPackages({ packages: ["requests"] });
      const before = rows().length;
      identity.turnLeaseId = "L-read";
      await call("ls");
      assert.equal(rows().length, before, "nothing recorded");
      assert.deepEqual(runs.filter((r) => r.turnLeaseId === "L-read").map((r) => r.command), ["ls"], "nothing run but the call");
    },
    { leases: [["L-read", { lease_id: "L-read", state: "ACTIVE", envelope: "ReadOnly", egress: [] }]] },
  );
  await world(
    async ({ tool, rows, identity, call }) => {
      await tool.installPackages({ packages: ["requests"] });
      const before = rows().length;
      identity.turnLeaseId = "L-next";
      await call("ls");
      assert.equal(rows().length, before);
    },
    { leases: [NEXT], env: { GAS_REGISTRY_RESTORE: "off" } },
  );
});

test("calls that arrive while a rebuild runs wait for it, and run after its install", async () => {
  await world(
    async ({ tool, runs, rows, identity, call }) => {
      await tool.installPackages({ packages: ["requests"] });
      identity.turnLeaseId = "L-next";
      await Promise.all([call("first"), call("second")]);
      assert.deepEqual(rows().filter((r) => r.restore && r.stage === "done").map((r) => r.decision), ["installed"], "one rebuild");
      const order = runs.filter((r) => r.turnLeaseId === "L-next").map((r) => (r.command.includes("pip install") ? "install" : r.command));
      assert.deepEqual(order, ["install", "first", "second"]);
    },
    { leases: [NEXT] },
  );
});

test("restoreArgs: the names asked for, pinned to what was installed, with every file resolved; or the same lockfile", () => {
  const installed = [{ name: "Requests", version: "2.34.2" }, { name: "idna", version: "3.20" }];
  const resolved = [
    { name: "requests", version: "2.34.2", file: "requests-2.34.2-py3-none-any.whl", sha256: "a".repeat(64), class: "green" },
    { name: "idna", version: "3.20", file: "idna-3.20-py3-none-any.whl", sha256: "b".repeat(64), class: "amber" },
  ];
  assert.deepEqual(
    restoreArgs({ decision: "installed", kind: "names", environment: ".venv", requested: ["requests[socks]>=2", "absent"], installed, resolved }),
    {
      packages: ["requests[socks]==2.34.2"],
      environment: ".venv",
      files: [
        { name: "requests", version: "2.34.2", sha256: "a".repeat(64) },
        { name: "idna", version: "3.20", sha256: "b".repeat(64) },
      ],
    },
  );
  assert.deepEqual(
    restoreArgs({ decision: "installed", kind: "lockfile", lockfile: "requirements.txt", environment: ".venv-t" }),
    { lockfile: "requirements.txt", environment: ".venv-t" },
  );
  assert.equal(restoreArgs({ decision: "installed", kind: "lockfile", environment: ".venv" }), null, "a row that does not name its lockfile");
  assert.equal(restoreArgs({ decision: "refused", kind: "names" }), null);
  assert.deepEqual(
    restoreArgs({
      decision: "installed",
      ecosystem: "npm",
      kind: "names",
      requested: ["is-odd@^3", "@types/node@latest"],
      npm: { top: ["is-odd@3.0.1", "@types/node@22.1.0"], files: [{ path: "node_modules/is-odd", version: "3.0.1", sha512: "x" }] },
    }),
    { ecosystem: "npm", packages: ["is-odd@3.0.1", "@types/node@22.1.0"], files: [{ path: "node_modules/is-odd", version: "3.0.1", sha512: "x" }] },
    "npm: the top packages at the versions installed, and every file the call installed",
  );
  assert.deepEqual(
    restoreArgs({ decision: "installed", ecosystem: "npm", kind: "names", npm: { top: ["is-odd@3.0.1"] } }),
    { ecosystem: "npm", packages: ["is-odd@3.0.1"], files: [] },
    "a record with no files: the rebuild refuses it (restore_unpinned)",
  );
  assert.equal(restoreArgs({ decision: "installed", ecosystem: "npm", kind: "names", npm: { top: ["@types/node"] } }), null);
  assert.deepEqual(
    restoreArgs({ decision: "installed", ecosystem: "npm", kind: "lockfile", lockfile: "web/package-lock.json", environment: null }),
    { lockfile: "web/package-lock.json", environment: null },
  );
  const prebuilt = [{ name: "better-sqlite3", version: "12.11.1", file: "better-sqlite3-v12.11.1-node-v127-linux-x64.tar.gz", sha256: "a".repeat(64) }];
  assert.deepEqual(
    restoreArgs({ decision: "installed", ecosystem: "npm", kind: "lockfile", lockfile: "package-lock.json", environment: null, npm: { prebuilt } }),
    { lockfile: "package-lock.json", environment: null, prebuilt },
    "the catalog's prebuilt binaries it used, which the rebuild must find the same",
  );
  assert.deepEqual(
    restoreArgs({ decision: "installed", ecosystem: "npm", kind: "names", npm: { top: ["better-sqlite3@12.11.1"], files: [], prebuilt: [] } }),
    { ecosystem: "npm", packages: ["better-sqlite3@12.11.1"], files: [], prebuilt: [] },
    "none used is recorded too: a rebuild must then use none",
  );
});

test("packageApprovalKey: the project at the names and consult stages, the version at the others; class, why and what required it always", () => {
  const key = (stage, name, more = {}) => packageApprovalKey("pypi", stage, [{ name, class: "amber", why: "held", required_by: null, ...more }]);
  assert.equal(key("consult", "Requests"), key("consult", "requests==2.34.2"));
  assert.equal(key("names", "six"), key("names", "six==1.17.0"));
  assert.notEqual(key("resolved", "requests==2.34.2"), key("resolved", "requests==2.35.0"));
  assert.equal(key("quarantine", "Py_Yaml==6.0"), key("quarantine", "py-yaml==6.0"));
  assert.notEqual(key("consult", "requests"), key("consult", "requests", { why: "another rule" }));
  assert.notEqual(key("resolved", "idna==3.20"), key("resolved", "idna==3.20", { required_by: "requests" }));
  assert.notEqual(key("consult", "requests"), key("names", "requests"));
  assert.notEqual(key("consult", "requests"), packageApprovalKey("other", "consult", [{ name: "requests", class: "amber", why: "held", required_by: null }]));
});

test("registryHistory: one work's installs and package approvals, oldest first, while its root is ACTIVE", async () => {
  const dir = await mkdtemp(join(tmpdir(), "registry-history-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    for (const [id, parent] of [["ROOT", null], ["L-s", "ROOT"], ["OTHER", null]]) {
      sink.applyLeaseCommand({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, parent_lease_id: parent });
    }
    const at = (lease_id, session, body) => sink.emit({ time: Date.now() / 1000, lease_id, identity: { session }, ...body });
    const call = (stage, decision) => ({ event: "axis.registry_call", registry: { stage, decision, kind: "names", requested: ["requests"] } });
    at("L-s", "s1", call("receipt", undefined));
    at("L-s", "s1", call("done", "installed"));
    at("L-s", "s1", call("done", "refused"));
    at("L-s", "s1", { event: "axis.approval.pending", approval: { approval_id: "a1", kind: "packages", stage: "consult" } });
    at("L-s", "s1", { event: "axis.approval.pending", approval: { approval_id: "t1", envelope: "WriteCapable" } });
    at("L-s", "s2", { event: "axis.approval.decided", approval: { approval_id: "a1", kind: "packages", decision: "approved" } });
    at("OTHER", "s3", call("done", "installed"));
    assert.deepEqual(
      sink.registryHistory("ROOT").map((r) => [r.event, r.session, r.registry?.decision ?? r.approval?.approval_id]),
      [
        ["axis.registry_call", "s1", "installed"],
        ["axis.approval.pending", "s1", "a1"],
        ["axis.approval.decided", "s2", "a1"],
      ],
    );
    assert.deepEqual(sink.registryHistory("L-s"), [], "a lease that is not a work's root");
    sink.applyLeaseCommand({ command_id: "revoke:ROOT", op: LEASE_OP.revoke, lease_id: "ROOT" });
    assert.deepEqual(sink.registryHistory("ROOT"), [], "a work that is not ACTIVE");
    assert.equal(sink.registryHistory(""), null);
  } finally {
    await sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});
