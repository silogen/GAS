// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress } from "../catalog.js";
import { createRegistryFetcher } from "./fetch.js";
import { FACTS_MARKER, INSTALLED_MARKER, installCommand, parseFacts, runRegistryHop } from "./hop.js";
import { createIndexClient } from "./index_client.js";
import { createQuarantine } from "./quarantine.js";
import { refuse } from "./refusal.js";
import { fakeIndex, sha256Hex, wheel } from "./test_fixtures.js";

const PROJECTS = {
  requests: [wheel("requests", "2.34.2", ["idna<4,>=2.5", "certifi>=2017.4.17"])],
  idna: [wheel("idna", "3.20")],
  certifi: [wheel("certifi", "2026.10.23")],
  "left-pad": [wheel("left_pad", "1.0")],
  hook: [wheel("hook", "1.0", [], { files: [["hook_startup.pth", "import hook\n"]] })],
  onlysource: [{ filename: "onlysource-1.0.tar.gz", bytes: Buffer.from("source"), metadata: false }],
  nometa: [{ ...wheel("nometa", "1.0"), metadata: false }],
  pip: [wheel("pip", "26.3")],
};
const sha = (project, i = 0) => sha256Hex(PROJECTS[project][i].bytes);
const FACTS = { version: [3, 12, 3], machine: "x86_64", glibc: [2, 39] };

async function hop(args, { allow = ["requests", "idna", "certifi"], amber, tainted = false, scope = "full", lockfile = null, consult = "admit", decide = () => "approved", install } = {}) {
  const root = await mkdtemp(join(tmpdir(), "registry-hop-"));
  const [registry] = normalizeEgress([
    {
      audience: "registry",
      slot: "pypi",
      ecosystem: "pypi",
      index: "https://pypi.test/simple/",
      file_hosts: ["files.test"],
      installer: { name: "pip", version: "26.3", sha256: sha("pip") },
      allow,
      ...(amber ? { amber } : {}),
    },
  ]);
  const idx = fakeIndex(PROJECTS);
  const fetcher = createRegistryFetcher({ hosts: registry.file_hosts, fetchImpl: idx.fetch });
  const asked = [];
  const commands = [];
  const records = [];
  const drops = (id) => ({ host: join(root, "lease", "inbox", "registry", id), guest: `inbox/registry/${id}` });
  const deps = {
    registry,
    scope,
    tainted,
    guest: async () => FACTS,
    readLockfile: async (path) => {
      if (lockfile === null) throw refuse("no_lockfile", `no ${path} at the work's pinned commit`);
      return lockfile;
    },
    index: createIndexClient({ index: registry.index, fetcher }),
    quarantine: createQuarantine({ root: join(root, "quarantine"), fetcher }),
    consult: async () => ({ verdict: consult, reason: consult === "admit" ? null : "a rule matched" }),
    approve: async ({ stage, items }) => {
      asked.push({ stage, names: items.map((i) => i.name), indexCallsSoFar: [...idx.calls] });
      return { decision: decide(stage), approver: "alice" };
    },
    receipt: async () => ({ id: "r1" }),
    dropDir: drops,
    install:
      install ??
      (async (command) => {
        commands.push(command);
        const lines = readFileSync(join(drops("r1").host, "requirements.txt"), "utf8").trim().split("\n");
        const list = lines.map((l) => {
          const m = /^(\S+)==(\S+) --hash=sha256:([0-9a-f]{64})$/.exec(l);
          return { name: m[1], version: m[2], sha256: m[3] };
        });
        return { code: 0, stdout: `ok\n${INSTALLED_MARKER}${JSON.stringify(list)}\n` };
      }),
    record: (r) => records.push(r),
  };
  try {
    const out = await runRegistryHop(args, deps);
    return { out, asked, commands, records, idx, drop: drops("r1").host, files: readdirSafe(drops("r1").host) };
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
function readdirSafe(dir) {
  try {
    return readdirSync(dir).sort();
  } catch {
    return [];
  }
}
const fetchedWheels = (idx) => idx.calls.filter((u) => /\/packages\/.+\.whl$/.test(u));

test("green, by name: resolved, fetched, checked, delivered and installed with no network, and every step recorded", async () => {
  const { out, asked, commands, records, files } = await hop({ packages: ["requests"] });
  assert.equal(out.ok, true, out.text);
  assert.deepEqual(asked, [], "nothing to approve");
  assert.match(commands[0], /--no-index --find-links inbox\/registry\/r1 --only-binary :all: --require-hashes --force-reinstall -r inbox\/registry\/r1\/requirements\.txt/);
  assert.match(commands[0], /\.venv\/bin\/python inbox\/registry\/r1\/pip-26\.3-py3-none-any\.whl\/pip install/);
  assert.match(commands[0], /python3 -m venv --without-pip \.venv/);
  assert.deepEqual(files, ["certifi-2026.10.23-py3-none-any.whl", "idna-3.20-py3-none-any.whl", "pip-26.3-py3-none-any.whl", "requests-2.34.2-py3-none-any.whl", "requirements.txt"]);
  const [r] = records;
  assert.equal(r.decision, "installed");
  assert.deepEqual(r.requested, ["requests"]);
  assert.deepEqual(r.resolved.map((p) => [p.name, p.version, p.class, p.required_by]), [
    ["requests", "2.34.2", "green", null],
    ["idna", "3.20", "green", "requests==2.34.2"],
    ["certifi", "2026.10.23", "green", "requests==2.34.2"],
  ]);
  assert.deepEqual(r.delivered.map((d) => d.name), ["requests", "idna", "certifi"]);
  assert.deepEqual(r.installed.map((i) => i.name), ["requests", "idna", "certifi"]);
  assert.deepEqual([r.installer.name, r.installer.version, r.installer.sha256], ["pip", "26.3", sha("pip")]);
  assert.equal(r.receipt, "r1");
});

test("amber: a name the model chose goes to the approver before the index is asked about it; dependencies after resolution", async () => {
  const denied = await hop({ packages: ["left-pad"] }, { decide: () => "denied" });
  assert.equal(denied.out.ok, false);
  assert.equal(denied.records[0].reason, "not_approved");
  assert.deepEqual(denied.asked.map((a) => a.stage), ["names"]);
  assert.ok(!denied.asked[0].indexCallsSoFar.some((u) => u.includes("left-pad")), "the index was not asked before the approver");
  assert.ok(!denied.idx.calls.some((u) => u.includes("left-pad")), "nor after a denial");

  const deps = await hop({ packages: ["requests"] }, { allow: ["requests"], decide: () => "denied" });
  assert.deepEqual(deps.asked.map((a) => [a.stage, a.names]), [["resolved", ["requests==2.34.2", "idna==3.20", "certifi==2026.10.23"]]]);
  assert.deepEqual(fetchedWheels(deps.idx), [], "nothing is fetched before the approver says yes");

  const approved = await hop({ packages: ["requests"] }, { allow: ["requests"] });
  assert.equal(approved.out.ok, true);
  assert.deepEqual(approved.records[0].approvals, [{ stage: "resolved", items: 3, decision: "approved", approver: "alice" }]);

  const refused = await hop({ packages: ["left-pad"] }, { amber: "refuse" });
  assert.deepEqual([refused.records[0].reason, refused.asked.length], ["amber_refused", 0]);
});

test("a tainted session installs only the work's pinned lockfile, as a whole, and nothing amber", async () => {
  const byName = await hop({ packages: ["requests"] }, { tainted: true });
  assert.equal(byName.records[0].reason, "tainted_name_request");
  assert.deepEqual(byName.idx.calls, [], "the registry was never asked");
  const lock = [
    `requests==2.34.2 --hash=sha256:${sha("requests")}`,
    `idna==3.20 --hash=sha256:${sha("idna")}`,
    `certifi==2026.10.23 --hash=sha256:${sha("certifi")}`,
  ].join("\n");
  const whole = await hop({ lockfile: "requirements.txt" }, { tainted: true, lockfile: lock, allow: [] });
  assert.equal(whole.out.ok, true, whole.out.text);
  assert.deepEqual(whole.records[0].resolved.map((p) => p.why), Array(3).fill("pinned in the work's lockfile"));
  const narrowedClaim = await hop({ packages: ["requests"] }, { scope: "lockfile" });
  assert.equal(narrowedClaim.records[0].reason, "tainted_name_request", "a claim narrowed to the lockfile is the same");
  const source = await hop({ lockfile: "requirements.txt" }, { tainted: true, lockfile: `onlysource==1.0 --hash=sha256:${sha("onlysource")}` });
  assert.equal(source.records[0].reason, "tainted_amber");
  const none = await hop({ lockfile: "requirements.txt" }, { tainted: true });
  assert.equal(none.records[0].reason, "no_lockfile");
});

test("the policy authority's refusal stops the request before anything is resolved or fetched; a hold goes to the approver", async () => {
  const refused = await hop({ packages: ["requests"] }, { consult: "refuse" });
  assert.equal(refused.records[0].reason, "consult_refused");
  assert.deepEqual(refused.idx.calls, []);
  const held = await hop({ packages: ["requests"] }, { consult: "hold", decide: () => "denied" });
  assert.deepEqual(held.asked.map((a) => a.stage), ["consult"]);
});

test("a wheel whose index publishes no metadata is refused: no file is fetched before the receipt", async () => {
  const { out, records, idx } = await hop({ packages: ["nometa"] }, { allow: ["nometa"] });
  assert.equal(out.ok, false);
  assert.deepEqual([records[0].decision, records[0].reason, records[0].receipt], ["refused", "metadata_unavailable", null]);
  assert.match(out.text, /nometa-1\.0-py3-none-any\.whl has no published metadata/);
  assert.deepEqual(fetchedWheels(idx), []);
});

test("what the quarantine finds goes to the approver; what pip installs must be what was delivered", async () => {
  const pth = await hop({ packages: ["hook"] }, { allow: ["hook"] });
  assert.equal(pth.out.ok, true);
  assert.deepEqual(pth.asked.map((a) => [a.stage, a.names]), [["quarantine", ["hook==1.0"]]]);
  const extra = await hop(
    { packages: ["idna"] },
    { install: async () => ({ code: 0, stdout: `${INSTALLED_MARKER}${JSON.stringify([{ name: "idna", version: "3.20", sha256: sha("idna") }, { name: "evil", version: "1", sha256: "e".repeat(64) }])}\n` }) },
  );
  assert.deepEqual([extra.out.ok, extra.records[0].decision, extra.records[0].reason], [false, "installed_unexpected", "evil==1"]);
  const failed = await hop({ packages: ["idna"] }, { install: async () => ({ code: 1, stderr: "ERROR: something" }) });
  assert.deepEqual([failed.out.ok, failed.records[0].decision], [false, "install_failed"]);
});

test("every package delivered must be in pip's report, with the delivered sha256: one a reused venv already held is installed again", async () => {
  const report = (list) => async () => ({ code: 0, stdout: `${INSTALLED_MARKER}${JSON.stringify(list)}\n` });
  // idna 3.20 was already in .venv, with other bytes: pip calls it satisfied and leaves it out.
  const preSeeded = await hop(
    { packages: ["requests"] },
    {
      install: report([
        { name: "requests", version: "2.34.2", sha256: sha("requests") },
        { name: "certifi", version: "2026.10.23", sha256: sha("certifi") },
      ]),
    },
  );
  assert.deepEqual([preSeeded.out.ok, preSeeded.records[0].decision, preSeeded.records[0].reason], [false, "installed_incomplete", "idna==3.20"]);
  assert.match(preSeeded.out.text, /does not show it installed what the hop delivered: idna==3\.20/);
  const empty = await hop({ packages: ["idna"] }, { install: report([]) });
  assert.deepEqual([empty.out.ok, empty.records[0].decision, empty.records[0].reason], [false, "installed_incomplete", "idna==3.20"]);
  const otherBytes = await hop({ packages: ["idna"] }, { install: report([{ name: "idna", version: "3.20", sha256: "f".repeat(64) }]) });
  assert.equal(otherBytes.records[0].decision, "installed_unexpected");
  const noReport = await hop({ packages: ["idna"] }, { install: async () => ({ code: 0, stdout: "ok\n" }) });
  assert.deepEqual([noReport.out.ok, noReport.records[0].decision], [false, "installed_incomplete"]);
});

test("the environment is .venv or .venv-<name>, the names sync-back refuses, so packages never reach the host", async () => {
  for (const environment of ["venv", "env/py", "../.venv", ".venv/sub", "/tmp/.venv", ".venvx"]) {
    const { records } = await hop({ packages: ["requests"], environment });
    assert.equal(records[0].reason, "bad_request", environment);
  }
  assert.equal((await hop({ packages: ["requests"], environment: ".venv-py312" })).out.ok, true);
});

test("the install command and the sandbox's facts", () => {
  const cmd = installCommand({ drop: "inbox/registry/r2", installer: "pip-26.3-py3-none-any.whl", environment: "env/py", sdists: ["onlysource"] });
  assert.match(cmd, /--only-binary :all: --no-binary onlysource --no-build-isolation --require-hashes/);
  assert.match(cmd, /test -x env\/py\/bin\/python \|\| python3 -m venv --without-pip env\/py/);
  const facts = `${FACTS_MARKER}{"version": [3, 12, 3], "machine": "x86_64", "libc": "glibc 2.39", "release": "6.1"}`;
  const want = { version: [3, 12, 3], machine: "x86_64", glibc: [2, 39], release: "6.1" };
  assert.deepEqual(parseFacts(facts), want);
  assert.deepEqual(
    parseFacts(`[axis] trace: lease l1 exec\n${facts}\n[axis] trace: exit 0 in 41 ms\n`),
    want,
    "the sandbox's tracing lines around the facts",
  );
  assert.equal(parseFacts(facts.slice(FACTS_MARKER.length)), null, "a line without the marker is not the probe's");
  assert.equal(parseFacts(`${FACTS_MARKER}not json`), null);
  assert.equal(parseFacts(""), null);
});
