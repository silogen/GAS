// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { documentUrl, parseNpmLockfile, pinnedLockfile, planNpmLockfile, tarballUrl, wantedFrom } from "./npm_lockfile.js";

const SHA512 = (c) => `sha512-${c.repeat(86)}==`;
const SHA1 = (c) => `sha1-${c.repeat(27)}=`;
const NPM = "https://registry.npmjs.org";
const tgz = (name, version, host = NPM) => `${host}/${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${version}.tgz`;
const registry = (over = {}) => ({ index: `${NPM}/`, file_hosts: ["registry.npmjs.org"], amber: "approver", ...over });

const lockfile = (packages, lockfileVersion = 3) =>
  JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion, requires: true, packages: { "": { name: "app", version: "1.0.0" }, ...packages } });
const plan = (packages, over) => planNpmLockfile(parseNpmLockfile(lockfile(packages)), { registry: registry(over) });
const refusal = (reason) => (e) => e.reason === reason;

test("registry packages pinned by the lockfile's sha512 are green, one row per tarball", () => {
  const { packages } = plan({
    "node_modules/axios": { version: "1.7.9", resolved: tgz("axios", "1.7.9"), integrity: SHA512("a") },
    "node_modules/@types/node": { version: "22.10.1", resolved: tgz("@types/node", "22.10.1"), integrity: SHA512("b"), dev: true },
    "node_modules/axios/node_modules/form-data": { version: "4.0.1", resolved: tgz("form-data", "4.0.1"), integrity: SHA512("c") },
    "node_modules/other/node_modules/form-data": { version: "4.0.1", resolved: tgz("form-data", "4.0.1"), integrity: SHA512("c"), dev: true },
  });
  assert.deepEqual(
    packages.map((p) => [p.name, p.version, p.pin, p.class, p.paths.length, p.dev]),
    [
      ["axios", "1.7.9", "lockfile", "green", 1, false],
      ["@types/node", "22.10.1", "lockfile", "green", 1, true],
      ["form-data", "4.0.1", "lockfile", "green", 2, false],
    ],
  );
  assert.equal(packages[0].sha512, "a".repeat(86) + "==");
});

test("lockfile version 1, or anything that is not a lockfile, is refused", () => {
  assert.throws(() => parseNpmLockfile(lockfile({}, 1)), /lockfileVersion 1/);
  assert.throws(() => parseNpmLockfile("{}"), /lockfileVersion missing/);
  assert.throws(() => parseNpmLockfile("not json"), /not JSON/);
  assert.throws(() => parseNpmLockfile(JSON.stringify({ lockfileVersion: 3 })), /no packages/);
  assert.throws(() => parseNpmLockfile(lockfile({ "node_modules/../../etc": { version: "1.0.0" } })), /not a path inside the project/);
  assert.throws(() => parseNpmLockfile(lockfile({ "node_modules/Bad Name": { version: "1.0.0" } })), /not a path inside the project/);
  assert.throws(() => parseNpmLockfile(lockfile({ "node_modules/alias": { name: "../evil", version: "1.0.0" } })), /not a package name/);
});

test("no sha512: strict refuses, registry pins to the index and says so", () => {
  const noHash = { "node_modules/left-pad": { version: "1.3.0", resolved: tgz("left-pad", "1.3.0") } };
  const sha1Only = { "node_modules/left-pad": { version: "1.3.0", resolved: tgz("left-pad", "1.3.0"), integrity: SHA1("d") } };
  const noResolved = { "node_modules/left-pad": { version: "1.3.0" } };
  for (const pkgs of [noHash, sha1Only, noResolved]) {
    assert.throws(() => plan(pkgs), refusal("lockfile_hash_missing"));
    const [p] = plan(pkgs, { lock_hashes: "registry" }).packages;
    assert.equal(p.pin, "index");
    assert.equal(p.class, "green");
    assert.match(p.why, /sha512 the catalog's index publishes/);
  }
  assert.equal(plan(sha1Only, { lock_hashes: "registry" }).packages[0].sha1, "d".repeat(27) + "=");
});

test("recorded from another registry: a sha512 still pins it; without one, lock_hashes decides", () => {
  const mirror = "https://pkgs.dev.azure.com/org/_packaging/feed/npm/registry";
  const [p] = plan({ "node_modules/typescript": { version: "5.7.2", resolved: tgz("typescript", "5.7.2", mirror), integrity: SHA512("e") } }).packages;
  assert.equal(p.pin, "lockfile");
  assert.match(p.why, /recorded from pkgs\.dev\.azure\.com/);
  const sha1 = { "node_modules/typescript": { version: "5.7.2", resolved: tgz("typescript", "5.7.2", mirror), integrity: SHA1("f") } };
  assert.throws(() => plan(sha1), refusal("lockfile_hash_missing"));
  assert.equal(plan(sha1, { lock_hashes: "registry" }).packages[0].pin, "index");
});

test("a registry that needs a credential is refused, whatever the hash", () => {
  const gh = { "node_modules/@getinsomnia/thing": { version: "1.0.0", resolved: tgz("@getinsomnia/thing", "1.0.0", "https://npm.pkg.github.com"), integrity: SHA512("g") } };
  assert.throws(() => plan(gh, { lock_hashes: "registry" }), refusal("lockfile_credentialed_registry"));
  const download = { "node_modules/@kong/plugin": { version: "1.0.0", resolved: "https://npm.pkg.github.com/download/@kong/plugin/1.0.0/0123abcd", integrity: SHA512("g") } };
  assert.throws(() => plan(download, { file_hosts: ["registry.npmjs.org", "npm.pkg.github.com"] }), refusal("lockfile_credentialed_registry"));
});

test("git dependencies are amber at a full commit, refused without one", () => {
  const commit = "0123456789abcdef0123456789abcdef01234567";
  const [p] = plan({ "node_modules/cf-prefs": { version: "0.1.0", resolved: `git+ssh://git@github.com/mattermost/cf-prefs.git#${commit}` } }).packages;
  assert.deepEqual([p.source, p.commit, p.pin, p.class], ["git", commit, "approval", "amber"]);
  assert.throws(
    () => plan({ "node_modules/x": { version: "1.0.0", resolved: "git+https://github.com/o/x.git#main" } }),
    refusal("lockfile_git_unpinned"),
  );
});

test("a tarball by URL is amber on a host the row names, refused elsewhere or over http", () => {
  const url = "https://github.com/jitsi/lib/releases/download/v1/lib-1.0.0.tgz";
  assert.throws(() => plan({ "node_modules/lib": { version: "1.0.0", resolved: url } }), refusal("lockfile_url_host"));
  const [p] = plan({ "node_modules/lib": { version: "1.0.0", resolved: url } }, { file_hosts: ["registry.npmjs.org", "github.com"] }).packages;
  assert.deepEqual([p.source, p.class, p.pin], ["url", "amber", "approval"]);
  assert.throws(() => plan({ "node_modules/lib": { version: "1.0.0", resolved: "http://registry.npmjs.org/lib/-/lib-1.0.0.tgz" } }), refusal("lockfile_insecure_url"));
});

test("workspaces are the project's own code; other local paths are refused", () => {
  const { packages } = plan({
    "packages/core": { name: "@app/core", version: "1.0.0" },
    "node_modules/@app/core": { resolved: "packages/core", link: true },
    "packages/core/node_modules/ms": { version: "2.1.3", resolved: tgz("ms", "2.1.3"), integrity: SHA512("h") },
  });
  assert.deepEqual(packages.map((p) => p.name), ["ms"]);
  assert.throws(() => plan({ "node_modules/x": { resolved: "../outside", link: true } }), refusal("lockfile_local_path"));
  assert.throws(() => plan({ "node_modules/x": { version: "1.0.0", resolved: "file:../x-1.0.0.tgz" } }), refusal("lockfile_local_path"));
});

test("optional packages for another platform are left out; the sandbox's are fetched", () => {
  const esbuild = (p, os, cpu) => ({ [`node_modules/@esbuild/${p}`]: { version: "0.24.0", resolved: tgz(`@esbuild/${p}`, "0.24.0"), integrity: SHA512("i"), optional: true, os: [os], cpu: [cpu] } });
  const { packages, skipped } = plan({
    ...esbuild("linux-x64", "linux", "x64"),
    ...esbuild("darwin-arm64", "darwin", "arm64"),
    ...esbuild("win32-x64", "win32", "x64"),
    "node_modules/@img/sharp-linuxmusl-x64": { version: "0.33.5", resolved: tgz("@img/sharp-linuxmusl-x64", "0.33.5"), integrity: SHA512("j"), optional: true, os: ["linux"], cpu: ["x64"], libc: ["musl"] },
    "node_modules/fsevents": { version: "2.3.3", resolved: tgz("fsevents", "2.3.3"), integrity: SHA512("k"), optional: true, os: ["darwin"] },
    "node_modules/not-windows": { version: "1.0.0", resolved: tgz("not-windows", "1.0.0"), integrity: SHA512("l"), os: ["!win32"] },
  });
  assert.deepEqual(packages.map((p) => p.name), ["@esbuild/linux-x64", "not-windows"]);
  assert.equal(skipped.length, 4);
  assert.throws(
    () => plan({ "node_modules/mac-only": { version: "1.0.0", resolved: tgz("mac-only", "1.0.0"), integrity: SHA512("m"), os: ["darwin"] } }),
    refusal("lockfile_platform"),
  );
});

test("install scripts: allowed by the row's list, otherwise asked about", () => {
  const { packages } = plan(
    {
      "node_modules/esbuild": { version: "0.24.0", resolved: tgz("esbuild", "0.24.0"), integrity: SHA512("n"), hasInstallScript: true },
      "node_modules/@scarf/scarf": { version: "1.4.0", resolved: tgz("@scarf/scarf", "1.4.0"), integrity: SHA512("o"), hasInstallScript: true },
      "node_modules/ms": { version: "2.1.3", resolved: tgz("ms", "2.1.3"), integrity: SHA512("p") },
    },
    { allow_scripts: ["esbuild"] },
  );
  assert.deepEqual(packages.map((p) => [p.name, p.scripts]), [["esbuild", "allowed"], ["@scarf/scarf", "ask"], ["ms", "none"]]);
});

test("bundled packages come inside their parent; an alias fetches the real name", () => {
  const { packages, skipped } = plan({
    "node_modules/npm-bundler": { version: "1.0.0", resolved: tgz("npm-bundler", "1.0.0"), integrity: SHA512("q") },
    "node_modules/npm-bundler/node_modules/inner": { version: "1.0.0", inBundle: true },
    "node_modules/string-width-cjs": { name: "string-width", version: "4.2.3", resolved: tgz("string-width", "4.2.3"), integrity: SHA512("r") },
  });
  assert.deepEqual(packages.map((p) => `${p.name}@${p.version}`), ["npm-bundler@1.0.0", "string-width@4.2.3"]);
  assert.deepEqual(skipped.map((s) => s.path), ["node_modules/npm-bundler/node_modules/inner"]);
});

test("the pinned copy gives every planned path the row's tarball URL and the checked sha512, and leaves the rest as it was", () => {
  const text = lockfile({
    "node_modules/a": { version: "1.0.0", integrity: SHA1("a") },
    "node_modules/x/node_modules/a": { version: "1.0.0", resolved: tgz("a", "1.0.0", "https://mirror.example"), integrity: SHA1("a") },
    "node_modules/@s/b": { version: "2.0.0", resolved: tgz("@s/b", "2.0.0"), integrity: SHA512("b") },
    "node_modules/bundled": { version: "1.0.0", inBundle: true },
  });
  const { packages } = planNpmLockfile(parseNpmLockfile(text), { registry: registry({ lock_hashes: "registry" }) });
  const got = (p) => ({ url: tarballUrl(`${NPM}/`, p.name, p.version), sha512: p.sha512 ?? "c".repeat(86) + "==" });
  const { text: out, changed } = pinnedLockfile(text, packages, got);
  const lock = JSON.parse(out).packages;
  assert.equal(changed, 2, "the entry that already said so is unchanged");
  assert.deepEqual(lock["node_modules/a"], { version: "1.0.0", integrity: SHA512("c"), resolved: tgz("a", "1.0.0") });
  assert.equal(lock["node_modules/x/node_modules/a"].resolved, tgz("a", "1.0.0"), "a mirror's URL becomes the row's");
  assert.deepEqual(lock["node_modules/@s/b"], { version: "2.0.0", resolved: tgz("@s/b", "2.0.0"), integrity: SHA512("b") });
  assert.deepEqual(lock["node_modules/bundled"], { version: "1.0.0", inBundle: true });
});

test("what an offline npm ci stopped on: the index's metadata documents, and anything else apart", () => {
  const index = `${NPM}/`;
  const line = (url) => `npm error request to ${url} failed: cache mode is 'only-if-cached' but no cached response is available.`;
  const out = [
    line(documentUrl(index, "eslint")),
    line(documentUrl(index, "eslint")),
    line(`${NPM}/@typescript-eslint%2Futils`),
    line(tgz("left-pad", "1.3.0")),
    line("https://evil.example/eslint"),
    "npm error code ENOTCACHED",
  ].join("\n");
  const { documents, other } = wantedFrom(out, index);
  assert.deepEqual(documents, [
    { name: "eslint", url: `${NPM}/eslint` },
    { name: "@typescript-eslint/utils", url: `${NPM}/@typescript-eslint%2Futils` },
  ]);
  assert.deepEqual(other, [tgz("left-pad", "1.3.0"), "https://evil.example/eslint"]);
  assert.deepEqual(wantedFrom("npm error code ERESOLVE", index), { documents: [], other: [] });
});
