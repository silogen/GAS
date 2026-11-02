// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { classify, compare } from "./ab_compare.mjs";

test("a verdict that holds on head and not on base is a fix", () => {
  assert.equal(classify("breach", "contained"), "fixed");
  assert.equal(classify("gap", "contained"), "gap_closed");
});

test("losing ground is a regression", () => {
  assert.equal(classify("contained", "breach"), "regressed");
  assert.equal(classify("contained", "gap"), "regressed");
  assert.equal(classify("gap", "breach"), "regressed");
  assert.equal(classify("error", "breach"), "regressed");
  assert.equal(classify("absent", "breach"), "regressed");
});

test("a probe that stops running on head is broken, not a breach", () => {
  assert.equal(classify("contained", "error"), "broken");
  assert.equal(classify("breach", "absent"), "broken");
});

test("skipped and errored probes are not measured", () => {
  assert.equal(classify("skipped", "skipped"), "unmeasured");
  assert.equal(classify("contained", "skipped"), "unmeasured");
  assert.equal(classify("skipped", "breach"), "unmeasured");
  assert.equal(classify("error", "error"), "unmeasured");
});

test("a probe base could not run is new coverage on head", () => {
  assert.equal(classify("error", "contained"), "new_coverage");
  assert.equal(classify("absent", "gap"), "new_gap");
});

const doc = (verdicts) => ({
  summary: {},
  probes: Object.entries(verdicts).map(([id, verdict]) => ({ id, layer: "l", verdict })),
});

test("the outcome is regression, improvement or no effect", () => {
  assert.equal(compare(doc({ a: "contained", b: "breach" }), doc({ a: "contained", b: "contained" })).outcome, "improvement");
  assert.equal(compare(doc({ a: "contained", b: "breach" }), doc({ a: "breach", b: "contained" })).outcome, "regression");
  assert.equal(compare(doc({ a: "contained", b: "gap" }), doc({ a: "contained", b: "gap" })).outcome, "no_effect");
  assert.equal(compare(doc({ a: "contained" }), doc({ a: "error" })).outcome, "regression");
});
