// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { liveGate } from "./live_gate.mjs";

const SHA = "c0d32334d53f1026f56bd5bd44492de90aca18a3";
const pr = (over = {}) => ({
  state: "OPEN",
  isCrossRepository: false,
  headRepository: { name: "GAS" },
  headRepositoryOwner: { login: "silogen" },
  author: { login: "dev" },
  headRefOid: SHA,
  ...over,
});
const gate = (over, permission = "write") => liveGate({ repo: "silogen/GAS", pr: pr(over), permission });

test("a branch of this repository by a writer may run on the kvm runner", () => {
  assert.deepEqual([gate({}).ok, gate({}).headSha], [true, SHA]);
  assert.equal(gate({ state: "MERGED" }, "admin").ok, true);
});

test("a fork's pull request never reaches the kvm runner, whoever wrote it", () => {
  for (const over of [
    { isCrossRepository: true, headRepositoryOwner: { login: "someone" } },
    { isCrossRepository: true },
    { isCrossRepository: undefined },
    { headRepositoryOwner: { login: "someone" } },
    { headRepository: null },
  ]) {
    const got = gate(over, "admin");
    assert.equal(got.ok, false, JSON.stringify(over));
    assert.match(got.reason, /not silogen\/GAS/);
  }
});

test("an author without write access, or a closed pull request, is refused", () => {
  for (const permission of ["read", "triage", "none", ""]) assert.equal(gate({}, permission).ok, false, permission);
  assert.match(gate({ state: "CLOSED" }).reason, /closed/);
  assert.equal(gate({ headRefOid: "" }).ok, false);
});
