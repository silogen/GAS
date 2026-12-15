// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Installs by name: the specs the model may give, the guesses that spare
// resolve rounds, and the lockfile the host builds from the sandbox's answer.

import { test } from "node:test";
import assert from "node:assert/strict";

import { dependenciesOf, guessTree, guessVersion, hostLockfile, parseNpmSpec, requiredBy, satisfies } from "./npm_resolve.js";

const INDEX = "https://registry.test/";
const SHA = `sha512-${"A".repeat(86)}==`;
const doc = (versions, latest) => ({ "dist-tags": latest ? { latest } : {}, versions: Object.fromEntries(versions.map((v) => [v, { version: v, dist: { integrity: SHA } }])) });
const each = async (items, fn) => {
  for (const i of items) await fn(i);
};

test("a spec is a name with a version, a range or a dist-tag; nothing that npm would fetch from elsewhere", () => {
  assert.deepEqual(parseNpmSpec("left-pad"), { name: "left-pad", range: "latest" });
  assert.deepEqual(parseNpmSpec("is-odd@3.0.1"), { name: "is-odd", range: "3.0.1" });
  assert.deepEqual(parseNpmSpec("@types/node@^22"), { name: "@types/node", range: "^22" });
  assert.deepEqual(parseNpmSpec("react@>=18 <20 || 17.x"), { name: "react", range: ">=18 <20 || 17.x" });
  assert.deepEqual(parseNpmSpec("typescript@next"), { name: "typescript", range: "next" });
  for (const bad of [
    "",
    "left pad",
    ".hidden",
    "a@git+https://example.test/a.git",
    "a@https://example.test/a.tgz",
    "a@file:../a",
    "a@npm:b@1",
    "a@github:o/a",
    "../a",
    "a@",
    `a@${"1".repeat(200)}`,
  ]) {
    assert.throws(() => parseNpmSpec(bad), Error, bad);
  }
});

test("guessVersion: a tag, an exact version, latest when it satisfies, else the highest that does; prereleases only when asked", () => {
  const d = doc(["1.0.0", "1.2.0", "1.10.0", "2.0.0", "2.1.0-beta.1", "3.0.0-rc.1"], "2.0.0");
  d["dist-tags"].next = "3.0.0-rc.1";
  for (const [range, want] of [
    ["latest", "2.0.0"],
    ["next", "3.0.0-rc.1"],
    ["1.2.0", "1.2.0"],
    ["^1.0.0", "1.10.0"],
    ["~1.2.0", "1.2.0"],
    ["1.x", "1.10.0"],
    ["*", "2.0.0"],
    [">=1.2 <2", "1.10.0"],
    ["^2.1.0-beta.0", "2.1.0-beta.1"],
    ["^2", "2.0.0"],
    ["1.0.0 - 1.2.0", "1.2.0"],
    ["^4", null],
    ["nonsense", null],
  ]) {
    assert.equal(guessVersion(d, range), want, range);
  }
  assert.equal(guessVersion(doc(["0.2.3", "0.2.9", "0.3.0"]), "^0.2.3"), "0.2.9");
  assert.equal(guessVersion({}, "^1"), null);
});

test("dependenciesOf: what npm installs, without optional peers or specs off the index", () => {
  assert.deepEqual(
    dependenciesOf({
      dependencies: { a: "^1", b: "git+https://example.test/b.git", c: "npm:d@1" },
      optionalDependencies: { e: "2.x" },
      peerDependencies: { f: ">=1", g: "*" },
      peerDependenciesMeta: { g: { optional: true } },
    }),
    [
      { name: "a", range: "^1" },
      { name: "e", range: "2.x" },
      { name: "f", range: ">=1" },
    ],
  );
});

test("guessTree fetches each document once, level by level, and refuses a tree past its limit", async () => {
  const index = {
    a: { "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { dependencies: { b: "^1", c: "^1" } } } },
    b: { "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": { dependencies: { c: "^1" } } } },
    c: { "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": {} } },
  };
  const fetched = [];
  const docs = new Map();
  await guessTree([{ name: "a", range: "latest" }], { docs, fetchDoc: async (n) => (fetched.push(n), index[n]), max: 10, pool: each });
  assert.deepEqual(fetched, ["a", "b", "c"]);
  assert.deepEqual([...docs.keys()], ["a", "b", "c"]);
  await assert.rejects(
    guessTree([{ name: "a", range: "latest" }], { docs: new Map(), fetchDoc: async (n) => index[n], max: 2, pool: each }),
    (e) => e.reason === "resolve_too_large",
  );
});

test("hostLockfile keeps the sandbox's paths and versions, and takes everything else from the host's documents", () => {
  const docs = new Map([
    ["a", { versions: { "1.0.0": { dist: { integrity: SHA }, dependencies: { b: "^1" }, hasInstallScript: true, bin: { a: "a.js" } } } }],
    ["b", { versions: { "1.0.0": { dist: { integrity: SHA }, os: ["linux"] } } }],
  ]);
  const sandbox = JSON.stringify({
    packages: {
      "": { name: "gas-by-name", dependencies: { a: "ignored" } },
      "node_modules/a": { version: "1.0.0", resolved: "https://elsewhere.test/a.tgz", integrity: "sha512-other", dependencies: { evil: "1" } },
      "node_modules/a/node_modules/b": { version: "1.0.0", optional: true },
      "node_modules/a/node_modules/bundled": { version: "0.1.0", inBundle: true },
    },
  });
  const { text, top } = hostLockfile(sandbox, { docs, requested: [{ name: "a", range: "^1" }], index: INDEX });
  const lock = JSON.parse(text);
  assert.deepEqual(top, [{ name: "a", version: "1.0.0" }]);
  assert.deepEqual(lock.packages[""], { name: "gas-by-name", version: "0.0.0", dependencies: { a: "^1" } });
  assert.deepEqual(lock.packages["node_modules/a"], {
    version: "1.0.0",
    resolved: `${INDEX}a/-/a-1.0.0.tgz`,
    integrity: SHA,
    hasInstallScript: true,
    dependencies: { b: "^1" },
    bin: { a: "a.js" },
  });
  assert.deepEqual(lock.packages["node_modules/a/node_modules/b"], { version: "1.0.0", resolved: `${INDEX}b/-/b-1.0.0.tgz`, integrity: SHA, optional: true, os: ["linux"] });
  assert.deepEqual(lock.packages["node_modules/a/node_modules/bundled"], { version: "0.1.0", inBundle: true });
  assert.deepEqual(requiredBy(text).get("b"), "a@1.0.0");
});

test("hostLockfile refuses what no document the host fetched publishes, and anything that is not a registry package", () => {
  const docs = new Map([["a", { versions: { "1.0.0": { dist: { integrity: SHA } }, "2.0.0": { dist: {} } } }]]);
  const requested = [{ name: "a", range: "latest" }];
  const lock = (packages) => JSON.stringify({ packages: { "": {}, ...packages } });
  for (const [packages, reason] of [
    [{ "node_modules/a": { version: "1.0.1" } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "^1.0.0" } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/x": { version: "1.0.0" } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0", inBundle: true } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "1.0.0", link: true } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "1.0.0", name: "b" } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "1.0.0" }, "packages/local": { version: "1.0.0" } }, "resolve_unverified"],
    [{ "node_modules/a": { version: "2.0.0" } }, "index_hash_missing"],
    [{}, "resolve_failed"],
  ]) {
    assert.throws(() => hostLockfile(lock(packages), { docs, requested, index: INDEX }), (e) => e.reason === reason, JSON.stringify(packages));
  }
  assert.throws(() => hostLockfile("not json", { docs, requested, index: INDEX }), (e) => e.reason === "resolve_failed");
  assert.throws(() => hostLockfile("[]", { docs, requested, index: INDEX }), (e) => e.reason === "resolve_failed");
});

test("satisfies: a range as npm reads it, a dist-tag as the one version it names, and prereleases only of the bound's own x.y.z", () => {
  const d = { "dist-tags": { latest: "1.2.0", next: "2.0.0-rc.1" } };
  for (const [version, range, want] of [
    ["1.2.0", "^1.0.0", true],
    ["0.1.0", "^1.0.0", false],
    ["2.0.0", "^1.0.0", false],
    ["1.2.0", "latest", true],
    ["1.1.0", "latest", false],
    ["2.0.0-rc.1", "next", true],
    ["1.4.0", ">=1.2 <2 || 3.x", true],
    ["3.1.0", ">=1.2 <2 || 3.x", true],
    ["2.5.0", ">=1.2 <2 || 3.x", false],
    ["1.0.0", "*", true],
    ["1.0.0", "", true],
    ["2.1.0-beta.2", "^2.1.0-beta.0", true],
    ["2.2.0-beta.0", "^2.1.0-beta.0", false],
    ["1.5.0-beta.1", "^1.0.0", false],
    ["1.0.0", "nonsense", false],
  ]) {
    assert.equal(satisfies(d, version, range), want, `${version} for ${range}`);
  }
});

test("hostLockfile installs only what the request reaches, each version inside the range that asks for it", () => {
  const m = (deps = {}) => ({ dist: { integrity: SHA }, ...deps });
  const docs = new Map([
    ["a", { "dist-tags": { latest: "1.1.0" }, versions: { "0.1.0": m(), "1.0.0": m({ dependencies: { b: "^1" } }), "1.1.0": m({ dependencies: { b: "^1" } }) } }],
    ["b", { versions: { "1.0.0": m(), "2.0.0": m() } }],
    ["p", { versions: { "1.0.0": m({ peerDependencies: { b: "^2" } }) } }],
    ["o", { versions: { "1.0.0": m({ optionalDependencies: { gone: "^1" } }) } }],
    ["x", { versions: { "1.0.0": m() } }],
  ]);
  const lock = (packages) => JSON.stringify({ packages: { "": {}, ...packages } });
  const build = (packages, requested) => hostLockfile(lock(packages), { docs, requested, index: INDEX });
  const a = (range) => [{ name: "a", range }];

  assert.deepEqual(build({ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" } }, a("^1.0.0")).top, [{ name: "a", version: "1.0.0" }]);
  assert.deepEqual(build({ "node_modules/a": { version: "1.1.0" }, "node_modules/b": { version: "1.0.0" } }, a("latest")).top, [{ name: "a", version: "1.1.0" }]);
  assert.ok(build({ "node_modules/p": { version: "1.0.0" }, "node_modules/b": { version: "2.0.0" } }, [{ name: "p", range: "1.0.0" }]), "a peer found beside its package");
  assert.ok(build({ "node_modules/o": { version: "1.0.0" } }, [{ name: "o", range: "^1" }]), "an optional dependency left out");
  assert.ok(
    build({ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "2.0.0" }, "node_modules/a/node_modules/b": { version: "1.0.0" } }, [...a("^1"), { name: "b", range: "^2" }]),
    "a nested copy is what its parent finds first",
  );

  for (const [packages, requested, why] of [
    [{ "node_modules/a": { version: "0.1.0" } }, a("^1.0.0"), "the top outside the request's range"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" } }, a("latest"), "not the version the tag names"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "2.0.0" } }, a("^1"), "a dependency outside its parent's range"],
    [{ "node_modules/a": { version: "1.0.0" } }, a("^1"), "a dependency left out"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" }, "node_modules/x": { version: "1.0.0" } }, a("^1"), "a package nothing asks for"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" }, "node_modules/a/node_modules/x": { version: "1.0.0" } }, a("^1"), "nested, and still nothing asks for it"],
    [{ "node_modules/p": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" } }, [{ name: "p", range: "1.0.0" }], "a peer outside its range"],
    [{ "node_modules/a": { version: "1.0.0" }, "node_modules/b": { version: "1.0.0" }, "node_modules/x/node_modules/y": { version: "1.0.0", inBundle: true } }, a("^1"), "bundled in a package the walk never reached"],
  ]) {
    assert.throws(() => build(packages, requested), (e) => e.reason === "resolve_unverified", why);
  }
});
