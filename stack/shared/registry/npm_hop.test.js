// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The npm hop with the index, nodejs.org and the sandbox faked: what it
// fetches and checks, what it delivers, the install it runs, and when it
// asks, refuses or fetches a metadata document npm stopped on.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { normalizeEgress } from "../catalog.js";
import { createRegistryFetcher } from "./fetch.js";
import { INSTALLED_MARKER, NODE_DIR, npmInstallCommand, platformFrom, runNpmHop } from "./npm_hop.js";
import { createQuarantine } from "./quarantine.js";
import { refuse } from "./refusal.js";

const UNPACK = join(dirname(fileURLToPath(import.meta.url)), "npm_unpack.py");
const SANDBOX = join(dirname(fileURLToPath(import.meta.url)), "npm_sandbox.cjs");
const INDEX = "https://registry.test/";
const sha512 = (b) => createHash("sha512").update(b).digest("base64");
const sha256 = (b) => createHash("sha256").update(b).digest("hex");
const TARBALLS = {
  "a@1.0.0": Buffer.from("tarball a"),
  "@s/b@2.0.0": Buffer.from("tarball b"),
  "c@3.0.0": Buffer.from("tarball c"),
  "e@1.0.0": Buffer.from("tarball e"),
};
const NODE = Buffer.from("node release");
const NODE_URL = "https://nodejs.org/dist/v22.23.4/node-v22.23.4-linux-x64.tar.gz";
// @s/b's binary, as its install script's prebuild-install would download it.
const BINARY = Buffer.from("prebuilt b");
const BINARY_FILE = "b-v2.0.0-node-v127-linux-x64.tar.gz";
const BINARY_URL = `https://releases.test/s/b/releases/download/v2.0.0/${BINARY_FILE}`;
const PREBUILT = { name: "@s/b", version: "2.0.0", platform: "linux-x64", url: BINARY_URL, sha256: sha256(BINARY) };
const tgzUrl = (name, version) => `${INDEX}${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${version}.tgz`;
const FACTS = { version: [3, 12, 3], machine: "x86_64", glibc: [2, 39] };

const LOCK = {
  "node_modules/a": { version: "1.0.0", resolved: tgzUrl("a", "1.0.0"), integrity: `sha512-${sha512(TARBALLS["a@1.0.0"])}` },
  "node_modules/@s/b": { version: "2.0.0", resolved: tgzUrl("@s/b", "2.0.0"), integrity: `sha512-${sha512(TARBALLS["@s/b@2.0.0"])}`, hasInstallScript: true },
};
// The index's documents for installs by name: a needs c; d is published with no sha512.
const manifest = (name, version, extra = {}) => ({ name, version, dist: { integrity: `sha512-${sha512(TARBALLS[`${name}@${version}`])}`, tarball: tgzUrl(name, version) }, ...extra });
const DOCS = {
  a: { name: "a", "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": manifest("a", "1.0.0", { dependencies: { c: "^3.0.0" }, bin: { a: "cli.js" } }) } },
  e: { name: "e", "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": manifest("e", "1.0.0", { hasInstallScript: true }) } },
  d: { name: "d", "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { name: "d", version: "1.0.0", dist: { tarball: tgzUrl("d", "1.0.0") } } } },
};
const lockfile = (packages = LOCK) => JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app" }, ...packages } });

function fakeWorld({ served = {} } = {}) {
  const calls = [];
  const routes = new Map([
    [NODE_URL, () => NODE],
    [BINARY_URL, () => served.binary ?? BINARY],
  ]);
  for (const [id, bytes] of Object.entries(TARBALLS)) {
    const at = id.lastIndexOf("@");
    routes.set(tgzUrl(id.slice(0, at), id.slice(at + 1)), () => served[id] ?? bytes);
  }
  routes.set(`${INDEX}c`, (init) => JSON.stringify({ versions: { "3.0.0": { dist: { integrity: `sha512-${sha512(TARBALLS["c@3.0.0"])}` } } }, form: init?.headers?.accept }));
  routes.set(`${INDEX}eslint`, (init) => JSON.stringify({ name: "eslint", accept: init?.headers?.accept ?? null }));
  for (const [name, doc] of Object.entries(DOCS)) routes.set(`${INDEX}${name}`, () => JSON.stringify(doc));
  return {
    calls,
    fetch: async (url, init) => {
      calls.push(String(url));
      const route = routes.get(String(url));
      return route ? new Response(route(init)) : new Response("not found", { status: 404 });
    },
  };
}

const report = (installed, unexpected = []) => `${INSTALLED_MARKER}${JSON.stringify({ installed, unexpected, unexpected_count: unexpected.length })}\n`;

/** The lockfile the sandbox's npm resolves: top-level path → version. */
const sandboxLock = (top, extra = {}) =>
  JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "gas-by-name" }, ...Object.fromEntries(Object.entries(top).map(([n, v]) => [`node_modules/${n}`, { version: v }])), ...extra } });
const resolvedOut = (text) => `GAS-RESOLVED ${Buffer.from(text).toString("base64")}\n`;

/** `revokeAt`: the approval stage whose decision lands after the install's lease was revoked; `stillLive` refuses from then on. */
async function hop(args, { row = {}, tainted = false, scope = "full", text = lockfile(), served, decide = () => "approved", install, resolve, exact, exactPrebuilt, screening, revokeAt } = {}) {
  const root = await mkdtemp(join(tmpdir(), "npm-hop-"));
  const [registry] = normalizeEgress([
    {
      audience: "registry",
      slot: "npm",
      ecosystem: "npm",
      index: INDEX,
      file_hosts: ["nodejs.org"],
      installer: { name: "node", version: "22.23.4", sha256: { "linux-x64": sha256(NODE) } },
      ...row,
    },
  ]);
  const world = fakeWorld({ served });
  const fetcher = createRegistryFetcher({ hosts: registry.file_hosts, fetchImpl: world.fetch });
  const asked = [];
  const commands = [];
  const records = [];
  const order = [];
  const drops = (id) => ({ host: join(root, "lease", "inbox", "registry", id), guest: `inbox/registry/${id}` });
  const seen = [];
  const checks = [];
  let revoked = false;
  const deps = {
    ...(exact !== undefined ? { exact } : {}),
    ...(exactPrebuilt !== undefined ? { exactPrebuilt } : {}),
    registry,
    fetcher,
    scope,
    tainted,
    guest: async () => FACTS,
    readLockfile: async (path) => {
      if (text === null) throw refuse("lockfile_missing", `${path} is not a file at the work's pinned commit`);
      return text;
    },
    quarantine: createQuarantine({ root: join(root, "quarantine"), fetcher, ...(screening ? { screening } : {}) }),
    consult: async () => ({ verdict: "admit", reason: null }),
    approve: async ({ stage, items }) => {
      asked.push({ stage, names: items.map((i) => i.name), ...(items.some((i) => i.required_by) ? { required_by: items.map((i) => i.required_by ?? null) } : {}) });
      if (stage === revokeAt) revoked = true;
      return { decision: decide(stage), approver: "alice" };
    },
    stillLive: () => {
      checks.push(world.calls.length);
      if (revoked) throw refuse("lease_revoked", "a lease this install runs under was revoked while it waited");
    },
    receipt: async (r) => {
      order.push(["receipt", world.calls.length, r.kind]);
      return { id: "r1" };
    },
    dropDir: drops,
    install: async (command) => {
      commands.push(command);
      const host = drops("r1").host;
      const lock = existsSync(join(host, "package-lock.json")) ? JSON.parse(readFileSync(join(host, "package-lock.json"), "utf8")) : null;
      const pkg = existsSync(join(host, "package.json")) ? JSON.parse(readFileSync(join(host, "package.json"), "utf8")) : null;
      seen.push({ metadata: JSON.parse(readFileSync(join(host, "metadata.json"), "utf8")), lock, pkg, calls: world.calls.length });
      if (install) return install(commands.length, host, command);
      if (command.includes("--package-lock-only")) return { code: 0, stdout: resolvedOut(resolve ?? sandboxLock({ a: "1.0.0", c: "3.0.0" })) };
      return { code: 0, stdout: `added 2 packages\n${report(2)}` };
    },
    record: (r) => records.push(r),
  };
  try {
    const out = await runNpmHop(args, deps);
    const host = drops("r1").host;
    const files = existsSync(host) ? readdirSync(host).sort() : [];
    const tarballs = existsSync(join(host, "t")) ? readdirSync(join(host, "t")).sort() : [];
    return { out, asked, commands, records, world, order, files, tarballs, seen, checks };
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}
const tarballCalls = (world) => world.calls.filter((u) => u.endsWith(".tgz"));

test("a pinned lockfile: fetched after the receipt, checked, delivered with node and the pinned copy, and installed offline with no install script", async () => {
  const { out, asked, commands, records, world, order, files, tarballs, seen } = await hop({ lockfile: "web/package-lock.json" }, { row: { amber: "refuse" } });
  assert.equal(out.ok, true, out.text);
  assert.deepEqual(asked, [], "amber: refuse asks nobody; the install script the row does not allow stays off");
  assert.deepEqual(order, [["receipt", 0, "lockfile"]], "nothing fetched before the receipt");
  assert.deepEqual(tarballCalls(world).sort(), [tgzUrl("@s/b", "2.0.0"), tgzUrl("a", "1.0.0")].sort());
  assert.ok(world.calls.includes(NODE_URL));
  assert.deepEqual(files, ["delivered.json", "metadata", "metadata.json", "node-v22.23.4-linux-x64.tar.gz", "npm_sandbox.cjs", "npm_unpack.py", "package-lock.json", "t"]);
  assert.equal(tarballs.length, 2);
  assert.equal(seen[0].lock.packages["node_modules/a"].resolved, tgzUrl("a", "1.0.0"));
  const [c] = commands;
  assert.match(c, /npm_config_offline=true/);
  assert.match(c, /npm_config_ignore_scripts=true/);
  assert.match(c, /npm_config_script_shell=\/bin\/false/);
  assert.match(c, /: > \.axis-tmp\/gas-npm\/user\.npmrc && : > \.axis-tmp\/gas-npm\/global\.npmrc && /);
  assert.match(c, /npm_config_userconfig="\$PWD\/\.axis-tmp\/gas-npm\/user\.npmrc" npm_config_globalconfig="\$PWD\/\.axis-tmp\/gas-npm\/global\.npmrc"/, "empty configs of the call's own, two files: npm refuses one as both");
  assert.match(c, /\(cd 'web' && npm ci --loglevel=warn\)/);
  assert.doesNotMatch(c, /npm rebuild/, "no script allowed, none run");
  assert.match(c, /mv \.axis-tmp\/gas-npm\/node 'web\/node_modules\/\.gas-node'$/);
  assert.match(out.text, /installed 2 packages into web\/node_modules from web\/package-lock\.json, with no network; no install script run \(left off: @s\/b\)/);
  assert.match(out.text, new RegExp(`${NODE_DIR.replace(/\./g, "\\.")}/bin`));
  const [r] = records;
  assert.deepEqual([r.decision, r.ecosystem, r.kind, r.into, r.environment], ["installed", "npm", "lockfile", "web/node_modules", null]);
  assert.deepEqual([r.npm.packages, r.npm.pinned_by_lockfile, r.npm.pinned_by_index, r.npm.scripts.off, r.npm.rounds], [2, 2, [], ["@s/b"], 1]);
  assert.equal(r.npm.lockfile_sha256, sha256(lockfile()));
  assert.deepEqual(r.installer, { name: "node", version: "22.23.4", filename: "node-v22.23.4-linux-x64.tar.gz", sha256: sha256(NODE) });
});

test("an install script the row allows runs; one it does not is the approver's to allow, and stays off if declined", async () => {
  const allowed = await hop({ lockfile: "package-lock.json" }, { row: { allow_scripts: ["@s/b"] } });
  assert.deepEqual(allowed.asked, []);
  assert.match(allowed.commands[0], /\(cd '\.' && npm_config_ignore_scripts=false npm_config_script_shell=\/bin\/sh npm rebuild '@s\/b' --loglevel=warn\)/);

  const approved = await hop({ lockfile: "package-lock.json" });
  assert.equal(approved.out.ok, true);
  assert.deepEqual(approved.asked, [{ stage: "scripts", names: ["@s/b"] }]);
  assert.match(approved.commands[0], /npm rebuild '@s\/b'/);

  const declined = await hop({ lockfile: "package-lock.json" }, { decide: () => "denied" });
  assert.equal(declined.out.ok, true, "declining a script does not refuse the install");
  assert.doesNotMatch(declined.commands[0], /npm rebuild/);
  assert.deepEqual(declined.records[0].npm.scripts, { allowed: [], approved: [], off: ["@s/b"] });
});

const PREBUILT_ROW = { file_hosts: ["nodejs.org", "releases.test"], prebuilt: [PREBUILT] };

test("a prebuilt binary the catalog pins: fetched after the receipt, checked by sha256, and put where prebuild-install looks before it downloads", async () => {
  let delivered = null;
  const install = (n, host) => {
    delivered = readdirSync(join(host, "p")).map((f) => [f, sha256(readFileSync(join(host, "p", f)))]);
    return { code: 0, stdout: report(2) };
  };
  const { out, asked, commands, records, world, order, files } = await hop({ lockfile: "package-lock.json" }, { row: { ...PREBUILT_ROW, allow_scripts: ["@s/b"] }, install });
  assert.equal(out.ok, true, out.text);
  assert.deepEqual(asked, []);
  assert.deepEqual(order, [["receipt", 0, "lockfile"]], "nothing fetched before the receipt");
  assert.ok(world.calls.includes(BINARY_URL));
  assert.ok(files.includes("p"));
  assert.deepEqual(delivered, [[BINARY_FILE, sha256(BINARY)]]);
  assert.match(
    commands[0],
    /\(P="\$PWD"\/'inbox\/registry\/r1'\/p && cd '\.' && npm_config_s_b_local_prebuilds="\$P" npm_config_ignore_scripts=false npm_config_script_shell=\/bin\/sh npm rebuild '@s\/b' --loglevel=warn\)/,
    "the folder is made absolute before the cd; the variable is the one prebuild-install reads for @s/b",
  );
  assert.match(out.text, new RegExp(`install scripts run for @s/b \\(with the catalog's prebuilt ${BINARY_FILE.replace(/\./g, "\\.")}\\)`));
  const [r] = records;
  assert.deepEqual(r.npm.prebuilt, [{ name: "@s/b", version: "2.0.0", file: BINARY_FILE, sha256: sha256(BINARY) }]);
  assert.equal(r.delivered.prebuilt, 1);
});

test("a prebuilt binary is fetched only for its package's version and platform, and only when that package's install script runs", async () => {
  const off = await hop({ lockfile: "package-lock.json" }, { row: PREBUILT_ROW, decide: () => "denied" });
  assert.equal(off.out.ok, true, off.out.text);
  assert.ok(!off.world.calls.includes(BINARY_URL), "the script stays off, so nothing would look for it");
  assert.ok(!off.files.includes("p"));
  assert.deepEqual(off.records[0].npm.prebuilt, []);

  const arm = await hop({ lockfile: "package-lock.json" }, {
    row: { ...PREBUILT_ROW, allow_scripts: ["@s/b"], prebuilt: [{ ...PREBUILT, platform: "linux-arm64", url: BINARY_URL.replace(/x64/g, "arm64") }] },
  });
  assert.ok(!arm.world.calls.some((u) => u.includes("releases.test")), "the sandbox is linux-x64");
  assert.doesNotMatch(arm.commands[0], /local_prebuilds/);

  const other = await hop({ lockfile: "package-lock.json" }, {
    row: { ...PREBUILT_ROW, allow_scripts: ["@s/b"], prebuilt: [{ ...PREBUILT, version: "2.0.1", url: BINARY_URL.replace(/2\.0\.0/g, "2.0.1") }] },
  });
  assert.ok(!other.world.calls.some((u) => u.includes("releases.test")), "the lockfile pins @s/b 2.0.0");
});

test("a prebuilt binary that is not the file the catalog pins refuses the install, with nothing run", async () => {
  const { out, commands, records } = await hop({ lockfile: "package-lock.json" }, { row: { ...PREBUILT_ROW, allow_scripts: ["@s/b"] }, served: { binary: Buffer.from("something else") } });
  assert.equal(out.ok, false);
  assert.equal(records[0].decision, "refused", JSON.stringify(records[0]));
  assert.deepEqual(commands, []);
});

test("a rebuild takes the same prebuilt binaries the work installed, or installs nothing", async () => {
  const row = { ...PREBUILT_ROW, allow_scripts: ["@s/b"] };
  const same = await hop({ lockfile: "package-lock.json" }, { row, exactPrebuilt: [{ name: "@s/b", version: "2.0.0", file: BINARY_FILE, sha256: sha256(BINARY) }] });
  assert.equal(same.out.ok, true, same.out.text);

  const changed = await hop({ lockfile: "package-lock.json" }, { row, exactPrebuilt: [{ name: "@s/b", version: "2.0.0", file: BINARY_FILE, sha256: "e".repeat(64) }] });
  assert.equal(changed.records[0].reason, "restore_changed");
  assert.ok(!changed.world.calls.includes(BINARY_URL));
  assert.deepEqual(changed.commands, []);

  const added = await hop({ lockfile: "package-lock.json" }, { row, exactPrebuilt: [] });
  assert.equal(added.records[0].reason, "restore_changed", "the work installed @s/b without one");

  const unrecorded = await hop({ lockfile: "package-lock.json" }, { row });
  assert.equal(unrecorded.out.ok, true, "a record from before prebuilt binaries names none, and is not checked");
});

test("a tainted session: the lockfile's own pins only, nobody asked, scripts off", async () => {
  const ok = await hop({ lockfile: "package-lock.json" }, { tainted: true, scope: "lockfile" });
  assert.equal(ok.out.ok, true, ok.out.text);
  assert.deepEqual(ok.asked, []);
  assert.doesNotMatch(ok.commands[0], /npm rebuild/);

  const text = lockfile({ ...LOCK, "node_modules/c": { version: "3.0.0" } });
  const refused = await hop({ lockfile: "package-lock.json" }, { tainted: true, row: { lock_hashes: "registry" }, text });
  assert.equal(refused.records[0].reason, "tainted_index_pin");
  assert.deepEqual(tarballCalls(refused.world), []);
});

test("lock_hashes: registry takes the sha512 the index publishes for an entry the lockfile does not pin, and records it", async () => {
  const text = lockfile({ ...LOCK, "node_modules/c": { version: "3.0.0" } });
  const strict = await hop({ lockfile: "package-lock.json" }, { text });
  assert.equal(strict.records[0].reason, "lockfile_hash_missing");
  const { out, records, seen } = await hop({ lockfile: "package-lock.json" }, { text, row: { lock_hashes: "registry" } });
  assert.equal(out.ok, true, out.text);
  assert.deepEqual(records[0].npm.pinned_by_index, ["c@3.0.0"]);
  assert.equal(seen[0].lock.packages["node_modules/c"].integrity, `sha512-${sha512(TARBALLS["c@3.0.0"])}`);
});

test("a tarball that is not what the lockfile pins is refused, and nothing is installed", async () => {
  const { out, records, commands } = await hop({ lockfile: "package-lock.json" }, { served: { "a@1.0.0": Buffer.from("something else") } });
  assert.equal(out.ok, false);
  assert.equal(records[0].reason, "hash_mismatch");
  assert.deepEqual(commands, []);
});

test("a metadata document npm stops on is fetched in both forms and the install runs again; a tarball it stops on is refused", async () => {
  const stop = (url) => `npm error request to ${url} failed: cache mode is 'only-if-cached' but no cached response is available.`;
  const again = await hop(
    { lockfile: "package-lock.json" },
    { install: (n) => (n === 1 ? { code: 1, stdout: "", stderr: `${stop(`${INDEX}eslint`)}\nnpm error code ENOTCACHED\n` } : { code: 0, stdout: report(2) }) },
  );
  assert.equal(again.out.ok, true, again.out.text);
  assert.deepEqual(again.seen[0].metadata, []);
  assert.deepEqual(
    again.seen[1].metadata.map((d) => [d.url, d.type]),
    [
      [`${INDEX}eslint`, "application/vnd.npm.install-v1+json"],
      [`${INDEX}eslint`, "application/json"],
    ],
  );
  assert.deepEqual([again.records[0].npm.metadata, again.records[0].npm.rounds], [[`${INDEX}eslint`], 2]);

  const tarball = await hop({ lockfile: "package-lock.json" }, { install: () => ({ code: 1, stdout: stop(tgzUrl("evil", "1.0.0")) }) });
  assert.equal(tarball.records[0].reason, "lockfile_not_enough");

  const forever = await hop({ lockfile: "package-lock.json" }, { install: () => ({ code: 1, stdout: stop(`${INDEX}eslint`) }) });
  assert.equal(forever.records[0].decision, "install_failed", "the same document twice is not fetched again");
  assert.equal(forever.commands.length, 2);
});

test("npm reporting a package the hop did not deliver fails the install", async () => {
  const { out, records } = await hop({ lockfile: "package-lock.json" }, { install: () => ({ code: 0, stdout: report(3, ["node_modules/evil"]) }) });
  assert.equal(out.ok, false);
  assert.deepEqual([records[0].decision, records[0].reason], ["installed_unexpected", "node_modules/evil"]);
});

test("packages by name the catalog lists: metadata before the receipt, resolved by the sandbox's npm, installed from the host's lockfile", async () => {
  const { out, asked, commands, records, world, order, seen, tarballs } = await hop({ packages: ["a"] }, { row: { allow: ["a", "c"], amber: "refuse" } });
  assert.equal(out.ok, true, out.text);
  assert.deepEqual(asked, []);
  assert.deepEqual(order, [["receipt", 4, "names"]], "both forms of a's and c's documents, and nothing else, before the receipt");
  assert.deepEqual(world.calls.slice(0, 4).sort(), [`${INDEX}a`, `${INDEX}a`, `${INDEX}c`, `${INDEX}c`]);
  assert.equal(commands.length, 2);
  assert.match(commands[0], /cp 'inbox\/registry\/r1'\/package\.json \.axis-tmp\/gas-npm\/work\/ && \(cd \.axis-tmp\/gas-npm\/work && npm install --package-lock-only --loglevel=warn\)/);
  assert.match(commands[0], /npm_config_offline=true/);
  assert.doesNotMatch(commands[0], /npm ci/);
  assert.deepEqual(seen[0].pkg.dependencies, { a: "latest" });
  assert.equal(seen[0].lock, null, "no lockfile before npm resolves");
  assert.equal(tarballCalls(world).length, 2);
  assert.equal(world.calls[4], NODE_URL, "node right after the receipt");
  assert.equal(seen[0].calls, world.calls.length - 2, "the tarballs after the resolve");
  const lock = seen[1].lock;
  assert.deepEqual(lock.packages[""].dependencies, { a: "latest" });
  assert.deepEqual(lock.packages["node_modules/a"], {
    version: "1.0.0",
    resolved: tgzUrl("a", "1.0.0"),
    integrity: DOCS.a.versions["1.0.0"].dist.integrity,
    dependencies: { c: "^3.0.0" },
    bin: { a: "cli.js" },
  }, "the sandbox's choice of version, and the document's everything else");
  assert.match(commands[1], /\(cd \.axis-tmp\/gas-npm\/work && npm ci --loglevel=warn\)/);
  assert.match(commands[1], /npm_sandbox\.cjs merge \.axis-tmp\/gas-npm\/work\/node_modules 'node_modules'/);
  assert.equal(tarballs.length, 2);
  assert.match(out.text, /installed 2 packages into node_modules for a@1\.0\.0, as npm resolved them, with no network/);
  const [r] = records;
  assert.deepEqual([r.decision, r.kind, r.requested, r.into], ["installed", "names", ["a@latest"], "node_modules"]);
  assert.deepEqual([r.npm.top, r.npm.pinned_by_lockfile, r.npm.pinned_by_index, r.npm.documents, r.npm.resolve_rounds], [["a@1.0.0"], 0, ["a@1.0.0", "c@3.0.0"], 2, 1]);
});

test("a name the catalog does not list is the approver's before the index is asked; a dependency it does not list, after the resolve", async () => {
  const denied = await hop({ packages: ["a@^1.0.0"] }, { decide: () => "denied" });
  assert.deepEqual([denied.records[0].reason, denied.world.calls], ["not_approved", []]);
  assert.deepEqual(denied.asked, [{ stage: "names", names: ["a"] }]);

  const listedDep = await hop({ packages: ["a@^1.0.0"] }, { row: { allow: ["c"] } });
  assert.equal(listedDep.out.ok, true, listedDep.out.text);
  assert.deepEqual(listedDep.asked, [{ stage: "names", names: ["a"] }], "a approved by name, c in the list");

  const amber = await hop({ packages: ["a"] });
  assert.equal(amber.out.ok, true, amber.out.text);
  assert.deepEqual(amber.asked, [
    { stage: "names", names: ["a"] },
    { stage: "resolved", names: ["c@3.0.0"], required_by: ["a@1.0.0"] },
  ]);

  const refused = await hop({ packages: ["a"] }, { row: { amber: "refuse" } });
  assert.deepEqual([refused.records[0].reason, refused.world.calls], ["amber_refused", []]);
});

test("by name, a lease revoked while the approver decides on what npm resolved: no tarball is fetched or delivered", async () => {
  const { out, asked, records, world, commands, tarballs, checks } = await hop({ packages: ["a"] }, { revokeAt: "resolved" });
  assert.equal(out.ok, false);
  assert.deepEqual(asked.map((a) => a.stage), ["names", "resolved"]);
  assert.equal(records[0].reason, "lease_revoked");
  assert.equal(tarballCalls(world).length, 0, "nothing fetched after the approval");
  assert.equal(commands.length, 1, "the resolve ran, the install did not");
  assert.deepEqual(tarballs, []);
  assert.deepEqual(checks, [world.calls.length], "checked once, after the approval, before any tarball");
});

test("a lease revoked while the approver decides on what the quarantine held: nothing reaches the inbox", async () => {
  const screening = { rules: "hold-npm-1", screen: async ({ pkg }) => (pkg.kind === "npm" ? { verdict: "hold", reasons: ["looks odd"] } : { verdict: "pass", reasons: [] }) };
  const live = await hop({ lockfile: "package-lock.json" }, { screening });
  assert.equal(live.out.ok, true, live.out.text);
  assert.ok(live.asked.some((a) => a.stage === "quarantine"));
  assert.equal(live.tarballs.length, 2);
  assert.equal(live.checks.length, 2, "before the fetch and before delivery");

  const { out, asked, records, commands, tarballs, files } = await hop({ lockfile: "package-lock.json" }, { screening, revokeAt: "quarantine" });
  assert.equal(out.ok, false);
  assert.ok(asked.some((a) => a.stage === "quarantine"));
  assert.equal(records[0].reason, "lease_revoked");
  assert.deepEqual(tarballs, [], "no tarball copied into the inbox");
  assert.equal(files.includes("package-lock.json"), false, "no pinned lockfile delivered");
  assert.deepEqual(commands, []);
});

test("what the sandbox's npm chose is installed only as the host's documents publish it", async () => {
  const row = { allow: ["a", "c", "d", "e"] };
  for (const [resolve, reason] of [
    [sandboxLock({ a: "1.0.0", c: "3.9.9" }), "resolve_unverified"],
    [sandboxLock({ a: "1.0.0", c: "3.0.0", e: "1.0.0" }), "resolve_unverified"],
    [sandboxLock({ a: "1.0.0" }, { "node_modules/c": { version: "3.0.0", resolved: "https://elsewhere.test/c.tgz", link: true } }), "resolve_unverified"],
    [sandboxLock({ a: "1.0.0" }, { "vendor/c": { version: "3.0.0" } }), "resolve_unverified"],
    [sandboxLock({ c: "3.0.0" }), "resolve_failed"],
    ["not json", "resolve_failed"],
  ]) {
    const { records, world } = await hop({ packages: ["a"] }, { row, resolve });
    assert.equal(records[0].reason, reason, resolve);
    assert.deepEqual(tarballCalls(world), [], "no tarball fetched");
  }
  const outside = await hop({ packages: ["a@^2"] }, { row, resolve: sandboxLock({ a: "1.0.0", c: "3.0.0" }) });
  assert.equal(outside.records[0].reason, "resolve_unverified", "a version the request's range does not take");
  assert.deepEqual(tarballCalls(outside.world), []);
  const unhashed = await hop({ packages: ["d"] }, { row, resolve: sandboxLock({ d: "1.0.0" }) });
  assert.equal(unhashed.records[0].reason, "index_hash_missing");
});

test("a document the resolve stops on is fetched and npm resolves again; one off the index, or none new, is refused", async () => {
  const stop = (url) => ({ code: 1, stdout: "", stderr: `npm error request to ${url} failed: cache mode is 'only-if-cached' but no cached response is available.\n` });
  const row = { allow: ["a", "c", "eslint"] };
  const again = await hop(
    { packages: ["a"] },
    {
      row,
      install: (n, _host, command) =>
        command.includes("--package-lock-only") ? (n === 1 ? stop(`${INDEX}eslint`) : { code: 0, stdout: resolvedOut(sandboxLock({ a: "1.0.0", c: "3.0.0" })) }) : { code: 0, stdout: report(2) },
    },
  );
  assert.equal(again.out.ok, true, again.out.text);
  assert.ok(again.seen[1].metadata.some((d) => d.url === `${INDEX}eslint`));
  assert.equal(again.records[0].npm.resolve_rounds, 2);

  const off = await hop({ packages: ["a"] }, { row, install: () => stop("https://elsewhere.test/x") });
  assert.equal(off.records[0].reason, "resolve_failed");
  const stuck = await hop({ packages: ["a"] }, { row, install: () => stop(`${INDEX}a`) });
  assert.deepEqual([stuck.records[0].reason, stuck.commands.length], ["resolve_failed", 1]);
});

test("a rebuild by name takes exactly the files the work installed, with no resolve; anything else installs nothing", async () => {
  const row = { allow: ["a", "c"] };
  const first = await hop({ packages: ["a"] }, { row });
  const files = first.records[0].npm.files;
  assert.deepEqual(files, [
    { path: "node_modules/a", version: "1.0.0", sha512: sha512(TARBALLS["a@1.0.0"]) },
    { path: "node_modules/c", version: "3.0.0", sha512: sha512(TARBALLS["c@3.0.0"]) },
  ]);

  const again = await hop({ packages: ["a@1.0.0"] }, { row, exact: files });
  assert.equal(again.out.ok, true, again.out.text);
  assert.equal(again.commands.length, 1, "no resolve");
  assert.doesNotMatch(again.commands[0], /--package-lock-only/);
  assert.equal(again.seen[0].lock.packages["node_modules/c"].integrity, `sha512-${sha512(TARBALLS["c@3.0.0"])}`);

  for (const [args, exact, opts, reason] of [
    [{ packages: ["a@1.0.0"] }, null, {}, "restore_unpinned"],
    [{ packages: ["a@1.0.0"] }, [], {}, "restore_unpinned"],
    [{ packages: ["a@1.0.0"] }, [{ path: "node_modules/a", version: "1.0.0" }], {}, "restore_unpinned"],
    [{ packages: ["a@1.0.0"] }, [{ path: "../a", version: "1.0.0", sha512: files[0].sha512 }], {}, "restore_unpinned"],
    [{ packages: ["a@^1"] }, files, {}, "restore_changed"],
    [{ packages: ["a@1.0.0"] }, files.slice(1), {}, "restore_changed"],
    [{ packages: ["a@1.0.0"] }, [files[0], { ...files[1], version: "3.0.1" }], {}, "restore_file_gone"],
    [{ packages: ["a@1.0.0"] }, [files[0], { ...files[1], sha512: sha512(Buffer.from("another c")) }], {}, "restore_file_gone"],
  ]) {
    const { records, world } = await hop(args, { row, exact, ...opts });
    assert.equal(records[0].reason, reason, JSON.stringify({ args, exact }));
    assert.deepEqual(tarballCalls(world), [], "no tarball fetched");
  }
});

test("an install script by name: the row's list runs it in the scratch project", async () => {
  const { out, asked, commands } = await hop({ packages: ["e@1.0.0"] }, { row: { allow: ["e"], allow_scripts: ["e"] }, resolve: sandboxLock({ e: "1.0.0" }) });
  assert.equal(out.ok, true, out.text);
  assert.deepEqual(asked, []);
  assert.match(commands[1], /\(cd \.axis-tmp\/gas-npm\/work && npm_config_ignore_scripts=false npm_config_script_shell=\/bin\/sh npm rebuild 'e' --loglevel=warn\)/);
});

test("requests by name the hop refuses before anything is fetched", async () => {
  for (const [args, opts, reason] of [
    [{ packages: ["a"] }, { tainted: true, scope: "lockfile" }, "tainted_name_request"],
    [{ packages: ["a@git+https://example.test/a.git"] }, {}, "bad_request"],
    [{ packages: ["file:../a"] }, {}, "bad_request"],
    [{ packages: ["a", "a@1.0.0"] }, {}, "bad_request"],
    [{ packages: Array.from({ length: 21 }, (_, i) => `p${i}`) }, {}, "bad_request"],
    [{ packages: ["a"], environment: ".venv" }, {}, "bad_request"],
  ]) {
    const { records, world, asked } = await hop(args, { row: { allow: ["a"] }, ...opts });
    assert.equal(records[0].reason, reason, JSON.stringify(args));
    assert.deepEqual([world.calls, asked], [[], []]);
  }
});

test("requests the npm row does not take are refused before anything is read or fetched", async () => {
  for (const [args, reason] of [
    [{ packages: ["left-pad"], lockfile: "package-lock.json" }, "bad_request"],
    [{}, "bad_request"],
    [{ lockfile: "requirements.txt" }, "bad_request"],
    [{ lockfile: "../package-lock.json" }, "bad_request"],
    [{ lockfile: "package-lock.json", environment: ".venv" }, "bad_request"],
  ]) {
    const { records, world } = await hop(args);
    assert.equal(records[0].reason, reason, JSON.stringify(args));
    assert.deepEqual(world.calls, []);
  }
  const git = await hop(
    { lockfile: "package-lock.json" },
    { text: lockfile({ "node_modules/g": { version: "1.0.0", resolved: `git+ssh://git@github.com/o/g.git#${"a".repeat(40)}` } }) },
  );
  assert.equal(git.records[0].reason, "lockfile_git");
  const arm = await hop({ lockfile: "package-lock.json" }, { row: { installer: { name: "node", version: "22.23.4", sha256: { "linux-arm64": sha256(NODE) } } } });
  assert.equal(arm.records[0].reason, "installer_platform");
});

test("platformFrom and the install command", () => {
  assert.deepEqual(platformFrom(FACTS), { os: "linux", cpu: "x64", libc: "glibc", node: "linux-x64" });
  assert.equal(platformFrom({ machine: "riscv64", glibc: [2, 39] }), null);
  assert.equal(platformFrom({ machine: "x86_64", glibc: null }), null, "no glibc: not a platform node is pinned for");
  const c = npmInstallCommand({ drop: "inbox/registry/r1", dir: ".", node: "node-v22.23.4-linux-x64.tar.gz", tarballs: false });
  assert.match(c, /^mkdir -p \.axis-tmp && rm -rf \.axis-tmp\/gas-npm && mkdir -p \.axis-tmp\/gas-npm\/node && : > [^&]+&& : > [^&]+&& python3 'inbox\/registry\/r1'\/npm_unpack\.py 'inbox\/registry\/r1'\/'node-v22\.23\.4-linux-x64\.tar\.gz' \.axis-tmp\/gas-npm\/node && /);
  assert.doesNotMatch(c, /(^|&& )tar /, "under AXIS, GNU tar fails to create files");
  assert.doesNotMatch(c, /npm cache add/, "no tarball, no glob left unexpanded");
  assert.match(c, /cp \.axis-tmp\/gas-npm\/lock\.before 'package-lock\.json'; else rm -f 'package-lock\.json'; fi; test \$s -eq 0;/, "the workspace's lockfile is put back whatever npm ci did");
  assert.match(c, /mv \.axis-tmp\/gas-npm\/node 'node_modules\/\.gas-node'$/);
});

const PYTHON = ["python3", "python"].find((p) => spawnSync(p, ["-c", "import sys; assert sys.version_info >= (3, 12)"]).status === 0);

test("npm_unpack.py: the release's bin and lib, without its top folder; a member that climbs out refuses the whole unpack", { skip: PYTHON ? false : "needs Python 3.12 or later" }, async () => {
  const dir = await mkdtemp(join(tmpdir(), "npm-unpack-"));
  const make = (name, extra) =>
    spawnSync(PYTHON, ["-c", [
      "import io, sys, tarfile",
      "def add(t, name, data=b'', link=None):",
      "    i = tarfile.TarInfo(name)",
      "    if link: i.type, i.linkname = tarfile.SYMTYPE, link",
      "    else: i.size, i.mode = len(data), 0o755",
      "    t.addfile(i, io.BytesIO(data))",
      "with tarfile.open(sys.argv[1], 'w:gz') as t:",
      "    add(t, 'node-v1/bin/node', b'node')",
      "    add(t, 'node-v1/lib/node_modules/npm/bin/npm-cli.js', b'npm')",
      "    add(t, 'node-v1/bin/npm', link='../lib/node_modules/npm/bin/npm-cli.js')",
      "    add(t, 'node-v1/include/node/v8.h', b'header')",
      extra,
    ].join("\n"), join(dir, name)]);
  try {
    assert.equal(make("ok.tar.gz", "").status, 0);
    const ok = spawnSync(PYTHON, [UNPACK, join(dir, "ok.tar.gz"), join(dir, "ok")], { encoding: "utf8" });
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal(readFileSync(join(dir, "ok", "bin", "node"), "utf8"), "node");
    assert.equal(readFileSync(join(dir, "ok", "bin", "npm"), "utf8"), "npm", "npm's link resolves inside the unpacked release");
    assert.equal(existsSync(join(dir, "ok", "include")), false, "no headers");
    assert.equal(existsSync(join(dir, "ok", "node-v1")), false, "the top folder is stripped");

    assert.equal(make("bad.tar.gz", "    add(t, 'node-v1/lib/../../escaped', b'x')").status, 0);
    const bad = spawnSync(PYTHON, [UNPACK, join(dir, "bad.tar.gz"), join(dir, "bad", "in")], { encoding: "utf8" });
    assert.notEqual(bad.status, 0);
    assert.equal(existsSync(join(dir, "bad", "escaped")), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a cached tarball is taken while it matches its sha512, and refused and fetched again once it does not", async () => {
  const root = await mkdtemp(join(tmpdir(), "npm-hop-"));
  try {
    const [registry] = normalizeEgress([{ audience: "registry", slot: "npm", ecosystem: "npm", index: INDEX, file_hosts: ["nodejs.org"], installer: { name: "node", version: "22.23.4", sha256: { "linux-x64": sha256(NODE) } } }]);
    const world = fakeWorld();
    const quarantine = createQuarantine({ root, fetcher: createRegistryFetcher({ hosts: registry.file_hosts, fetchImpl: world.fetch }) });
    const url = tgzUrl("a", "1.0.0");
    const pkg = { name: "a", version: "1.0.0", key: "a", kind: "npm", file: { filename: "a-1.0.0.tgz", url, sha512: sha512(TARBALLS["a@1.0.0"]) } };
    const first = await quarantine.admit(pkg, { registry });
    assert.equal((await quarantine.admit(pkg, { registry })).fetched, false, "an unchanged tarball comes from the cache");
    writeFileSync(first.path, "not the published tarball");
    await assert.rejects(quarantine.admit(pkg, { registry }), { reason: "cache_mismatch" });
    assert.equal(existsSync(first.path), false, "the changed file is not left where the next install would take it");
    const again = await quarantine.admit(pkg, { registry });
    assert.equal(again.fetched, true, "the next install fetches the published tarball again");
    assert.deepEqual(readFileSync(again.path), TARBALLS["a@1.0.0"]);
    assert.equal(world.calls.filter((u) => u === url).length, 2);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("npm_sandbox.cjs: the resolved lockfile as one line, and a scratch install merged into the workspace's node_modules", async () => {
  const dir = await mkdtemp(join(tmpdir(), "npm-sandbox-"));
  const run = (...args) => spawnSync(process.execPath, [SANDBOX, ...args], { encoding: "utf8" });
  const put = (rel, text = rel) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  };
  try {
    put("work/package-lock.json", '{"lockfileVersion":3}');
    const resolved = run("resolved", join(dir, "work"));
    assert.equal(resolved.status, 0, resolved.stderr);
    assert.equal(Buffer.from(/^GAS-RESOLVED (\S+)$/m.exec(resolved.stdout)[1], "base64").toString(), '{"lockfileVersion":3}');
    put("big/package-lock.json", "x".repeat(800 * 1024));
    assert.notEqual(run("resolved", join(dir, "big")).status, 0, "past what the tool's output carries");

    put("work/node_modules/a/index.js", "new a");
    put("work/node_modules/@s/b/index.js");
    put("work/node_modules/.bin/a", "bin a");
    put("work/node_modules/.package-lock.json");
    put("ws/node_modules/a/old.js");
    put("ws/node_modules/kept/index.js");
    put("ws/node_modules/.gas-node/bin/node");
    const merged = run("merge", join(dir, "work", "node_modules"), join(dir, "ws", "node_modules"));
    assert.equal(merged.status, 0, merged.stderr);
    assert.deepEqual(JSON.parse(/^GAS-MERGED (.+)$/m.exec(merged.stdout)[1]), { moved: 3, replaced: ["a"], replaced_count: 1 });
    const ws = (rel) => join(dir, "ws", "node_modules", rel);
    assert.equal(readFileSync(ws("a/index.js"), "utf8"), "new a");
    assert.equal(existsSync(ws("a/old.js")), false, "a package replaced whole");
    assert.ok(existsSync(ws("@s/b/index.js")));
    assert.equal(readFileSync(ws(".bin/a"), "utf8"), "bin a");
    assert.ok(existsSync(ws("kept/index.js")), "what the workspace had stays");
    assert.ok(existsSync(ws(".gas-node/bin/node")));
    assert.equal(existsSync(ws(".package-lock.json")), false, "the scratch project's own record stays there");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
