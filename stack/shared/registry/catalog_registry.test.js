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
    [{ ...ROW, ecosystem: "npm" }, /ecosystem/],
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
