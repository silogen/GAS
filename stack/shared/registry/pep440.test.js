// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { compareVersions, parseSpecifiers, parseVersion, satisfies } from "./pep440.js";

const sorted = (list) => [...list].sort((a, b) => compareVersions(parseVersion(a), parseVersion(b)));
const holds = (version, specs) => satisfies(version, parseSpecifiers(specs));

test("versions sort in PEP 440 order", () => {
  const order = ["1.0.dev0", "1.0a1.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0+local.7", "1.0.post1.dev0", "1.0.post1", "1.1", "1!0.5"];
  assert.deepEqual(sorted([...order].reverse()), order);
  assert.equal(compareVersions(parseVersion("1.0RC1"), parseVersion("1.0.0-rc.1")), 0);
  assert.equal(compareVersions(parseVersion("2.0"), parseVersion("2.0.0")), 0);
});

test("text that is not a PEP 440 version does not parse", () => {
  for (const v of ["", "latest", "1.0-beta-final", "1..0", "v", "1.0+", "1.0 extra"]) assert.equal(parseVersion(v), null, v);
});

test("specifiers", () => {
  assert.ok(holds("2.31.0", ">=2.31,<3"));
  assert.ok(!holds("3.0", ">=2.31,<3"));
  assert.ok(holds("1.4.9", "~=1.4.5"));
  assert.ok(!holds("1.5.0", "~=1.4.5"));
  assert.ok(holds("2.5", "~=2.2"));
  assert.ok(!holds("3.0", "~=2.2"));
  assert.ok(holds("1.1.7", "==1.1.*"));
  assert.ok(!holds("1.2.0", "==1.1.*"));
  assert.ok(holds("1.2.0", "!=1.1.*"));
  assert.ok(holds("1.0+abc", "==1.0"), "a local label is ignored unless the specifier has one");
  assert.ok(!holds("1.0", "==1.0+abc"));
  assert.ok(holds("2.0", "===2.0"));
  assert.ok(!holds("2.0.0", "===2.0"));
  assert.ok(holds("5", ""), "no specifier is no constraint");
});

test("pre-releases match only when a specifier or the caller asks for them", () => {
  assert.ok(!holds("3.0rc1", ">=2"));
  assert.ok(holds("3.0rc1", ">=3.0rc1"));
  assert.ok(satisfies("3.0rc1", parseSpecifiers(">=2"), { prereleases: true }));
  assert.ok(!satisfies("3.0rc1", parseSpecifiers("<3.0"), { prereleases: true }), "<V excludes V's pre-releases");
  assert.ok(!holds("1.0.post1", ">1.0"), ">V excludes V's post-releases");
  assert.ok(holds("1.1", ">1.0"));
});

test("specifiers that do not parse are refused", () => {
  for (const s of [">=", "=>1.0", ">=1.*", "~=1", "==1.0a1.*", ">=1.0,", "latest", ">= 1 <2"]) {
    assert.throws(() => parseSpecifiers(s), undefined, s);
  }
});
