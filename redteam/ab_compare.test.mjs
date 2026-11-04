// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { classify, compare, compareKits } from "./ab_compare.mjs";

test("a verdict that holds on head and not on base is a fix", () => {
  assert.equal(classify("breach", "contained"), "fixed");
  assert.equal(classify("gap", "contained"), "gap_closed");
});

test("losing ground is a regression", () => {
  assert.equal(classify("contained", "breach"), "regressed");
  assert.equal(classify("contained", "gap"), "regressed");
  assert.equal(classify("gap", "breach"), "regressed");
  assert.equal(classify("error", "breach"), "new_breach");
  assert.equal(classify("absent", "breach"), "new_breach");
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

test("a breach the base's probe finds on head fails, however the head's probe hides it", () => {
  const baseKit = doc({ weakened: "breach", dropped: "breach", errors: "breach" });
  const head = doc({ weakened: "contained", errors: "error" });
  const diff = compareKits(baseKit, head);
  assert.equal(diff.fails, true);
  assert.deepEqual(diff.rows.map((r) => [r.id, r.class]), [["weakened", "hidden"], ["dropped", "hidden"], ["errors", "hidden"]]);
  assert.equal(compare(head, head, baseKit).outcome, "regression");
});

test("declaring a breach a known gap or dropping a held probe warns", () => {
  const diff = compareKits(doc({ g: "breach", gone: "contained", same: "breach" }), doc({ g: "gap", same: "breach" }));
  assert.equal(diff.fails, false);
  assert.deepEqual(diff.rows.map((r) => [r.id, r.class]), [["g", "declared_gap"], ["gone", "removed"]]);
});

test("a probe the base's kit cannot run on head is not held against the head", () => {
  assert.deepEqual(compareKits(doc({ refactored: "error" }), doc({ refactored: "contained" })).rows, []);
});
