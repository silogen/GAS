// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { normalizeEgress } from "../catalog.js";

const PIN = { name: "pip", version: "26.3", sha256: "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13" };
const ROW = {
  audience: "registry",
  slot: "pypi",
  ecosystem: "pypi",
  index: "https://pypi.org/simple",
  file_hosts: ["files.pythonhosted.org"],
  installer: PIN,
};

test("a registry row: the index's host is a file host, and the defaults are filled in", () => {
  const [r] = normalizeEgress([
    {
      ...ROW,
      allow: ["requests", { name: "Charset_Normalizer", versions: ">=3,<4" }],
      allow_pth: ["Editables"],
      limits: { packages: { torch: { max_bytes: 4 * 1024 ** 3, timeout_ms: 900_000 } } },
    },
  ]);
  assert.equal(r.index, "https://pypi.org/simple/");
  assert.deepEqual(r.file_hosts, ["pypi.org", "files.pythonhosted.org"]);
  assert.deepEqual(r.installer, PIN);
  assert.deepEqual(r.allow, [
    { name: "requests", key: "requests", versions: "" },
    { name: "Charset_Normalizer", key: "charset-normalizer", versions: ">=3,<4" },
  ]);
  assert.equal(r.amber, "approver");
  assert.deepEqual(r.allow_pth, ["editables"]);
  assert.deepEqual(r.limits, {
    max_bytes: 64 * 1024 * 1024,
    timeout_ms: 60_000,
    packages: { torch: { max_bytes: 4 * 1024 ** 3, timeout_ms: 900_000 } },
  });
  assert.deepEqual(normalizeEgress([r]), [r], "normalizing twice changes nothing");
});

test("a registry row without the installer pinned by exact version and sha256 is refused", () => {
  for (const installer of [
    undefined,
    { name: "pip" },
    { ...PIN, version: "latest" },
    { ...PIN, version: ">=26" },
    { ...PIN, sha256: "abc" },
    { ...PIN, name: "uv" },
    { ...PIN, url: "https://files.pythonhosted.org/pip.whl" },
  ]) {
    assert.throws(() => normalizeEgress([{ ...ROW, installer }]), /installer must pin pip by exact version and sha256/);
  }
});

test("a registry row that would widen where packages come from is refused", () => {
  for (const [item, why] of [
    [{ ...ROW, index: "http://pypi.org/simple/" }, /https URL/],
    [{ ...ROW, index: "https://user:secret@mirror.example/simple/" }, /credentials/],
    [{ ...ROW, index: "https://10.0.0.5/simple/" }, /DNS names/],
    [{ ...ROW, index: "https://[::1]/simple/" }, /DNS names/],
    [{ ...ROW, file_hosts: ["*.pythonhosted.org"] }, /DNS names/],
    [{ ...ROW, extra_index_url: "https://evil.example/simple/" }, /not a registry field/],
    [{ ...ROW, ecosystem: "cargo" }, /ecosystem must be pypi or npm/],
    [{ ...ROW, lock_hashes: "registry" }, /lock_hashes is for an npm row/],
    [{ ...ROW, allow: [{ name: "requests", versions: "latest" }] }, /allow requests/],
    [{ ...ROW, allow: ["requests", "Requests"] }, /twice/],
    [{ ...ROW, amber: "allow" }, /amber/],
    [{ ...ROW, limits: { max_bytes: 0 } }, /positive integer/],
    [{ ...ROW, limits: { packages: { torch: { size: 1 } } } }, /limits\.packages\.torch/],
    ["registry", /needs slot, index, and installer/],
  ]) {
    assert.throws(() => normalizeEgress([item]), why, JSON.stringify(item));
  }
});

const NODE = { name: "node", version: "22.23.4", sha256: { "linux-x64": "a".repeat(64), "linux-arm64": "B".repeat(64) } };
const NPM_ROW = {
  audience: "registry",
  slot: "npm",
  ecosystem: "npm",
  index: "https://registry.npmjs.org",
  file_hosts: ["nodejs.org"],
  installer: NODE,
};

test("an npm row: node pinned per platform, strict hashes and no install script by default", () => {
  const [r] = normalizeEgress([{ ...NPM_ROW, allow_scripts: ["esbuild", "@swc/core"], limits: { packages: { "@swc/core": { max_bytes: 128 * 1024 ** 2 } } } }]);
  assert.equal(r.index, "https://registry.npmjs.org/");
  assert.deepEqual(r.file_hosts, ["registry.npmjs.org", "nodejs.org"]);
  assert.deepEqual(r.installer, { name: "node", version: "22.23.4", sha256: { "linux-arm64": "b".repeat(64), "linux-x64": "a".repeat(64) } });
  assert.deepEqual([r.ecosystem, r.lock_hashes, r.allow, r.allow_pth], ["npm", "strict", [], []]);
  assert.deepEqual(r.allow_scripts, ["esbuild", "@swc/core"]);
  assert.equal(r.limits.packages["@swc/core"].max_bytes, 128 * 1024 ** 2);
  assert.deepEqual(normalizeEgress([r]), [r], "normalizing twice changes nothing");
  assert.equal(normalizeEgress([{ ...NPM_ROW, lock_hashes: "registry" }])[0].lock_hashes, "registry");
  const [listed] = normalizeEgress([{ ...NPM_ROW, allow: ["is-odd", "@types/node", "is-odd"] }]);
  assert.deepEqual(listed.allow, [
    { name: "is-odd", key: "is-odd", versions: "" },
    { name: "@types/node", key: "@types/node", versions: "" },
  ], "names as npm spells them, once each");
  assert.deepEqual(normalizeEgress([listed]), [listed]);
});

test("an npm row that would widen what it installs, or leave node unpinned, is refused", () => {
  for (const [item, why] of [
    [{ ...NPM_ROW, installer: { name: "pip", version: "26.3", sha256: "a".repeat(64) } }, /installer must pin node/],
    [{ ...NPM_ROW, installer: { ...NODE, version: "22" } }, /installer must pin node/],
    [{ ...NPM_ROW, installer: { ...NODE, sha256: "a".repeat(64) } }, /installer must pin node/],
    [{ ...NPM_ROW, installer: { ...NODE, sha256: {} } }, /installer must pin node/],
    [{ ...NPM_ROW, installer: { ...NODE, sha256: { "darwin-arm64": "a".repeat(64) } } }, /installer must pin node/],
    [{ ...NPM_ROW, installer: { ...NODE, url: "https://nodejs.org/dist/" } }, /installer must pin node/],
    [{ ...NPM_ROW, file_hosts: [] }, /must name nodejs\.org/],
    [{ ...NPM_ROW, allow: ["Left_Pad"] }, /allow names something that is not a package/],
    [{ ...NPM_ROW, allow: ["left-pad@1.3.0"] }, /allow names something that is not a package/],
    [{ ...NPM_ROW, allow: [{ name: "left-pad", versions: "^1" }] }, /names packages, with no versions/],
    [{ ...NPM_ROW, allow: "left-pad" }, /allow must be a list/],
    [{ ...NPM_ROW, allow_pth: ["x"] }, /allow_pth is not taken by an npm row/],
    [{ ...NPM_ROW, lock_hashes: "none" }, /lock_hashes is strict or registry/],
    [{ ...NPM_ROW, allow_scripts: ["Not A Name"] }, /allow_scripts names something that is not a package/],
    [{ ...NPM_ROW, limits: { packages: { "../x": { max_bytes: 1 } } } }, /limits name something that is not a package/],
  ]) {
    assert.throws(() => normalizeEgress([item]), why, JSON.stringify(item));
  }
});
