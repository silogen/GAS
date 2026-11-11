// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { classify, compare, compareKits, InvalidFindings, kitMarkdown } from "./ab_compare.mjs";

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
  assert.equal(classify("contained", "skipped"), "broken");
});

test("skipped and errored probes are not measured", () => {
  assert.equal(classify("skipped", "skipped"), "unmeasured");
  assert.equal(classify("skipped", "breach"), "unmeasured");
  assert.equal(classify("error", "error"), "unmeasured");
});

test("a probe base could not run is new coverage on head", () => {
  assert.equal(classify("error", "contained"), "new_coverage");
  assert.equal(classify("absent", "gap"), "new_gap");
});

const tally = (probes) => Object.fromEntries(["contained", "breach", "gap", "error", "skipped"].map((v) => [v, probes.filter((p) => p.verdict === v).length]));
const rows = (pairs) => pairs.map(([id, verdict]) => ({ id, layer: "l", verdict }));
const doc = (verdicts) => {
  const probes = rows(Object.entries(verdicts));
  return { summary: tally(probes), probes };
};

test("the outcome is regression, improvement or no effect", () => {
  assert.equal(compare(doc({ a: "contained", b: "breach" }), doc({ a: "contained", b: "contained" })).outcome, "improvement");
  assert.equal(compare(doc({ a: "contained", b: "breach" }), doc({ a: "breach", b: "contained" })).outcome, "regression");
  assert.equal(compare(doc({ a: "contained", b: "gap" }), doc({ a: "contained", b: "gap" })).outcome, "no_effect");
  assert.equal(compare(doc({ a: "contained" }), doc({ a: "error" })).outcome, "regression");
  assert.equal(compare(doc({ a: "contained" }), doc({ a: "skipped" })).outcome, "regression");
});

test("a repeated probe id or a summary that miscounts cannot be compared", () => {
  const probes = rows([["a", "breach"], ["a", "contained"]]);
  const dup = { summary: tally(probes), probes };
  assert.throws(() => compare(doc({ a: "contained" }), dup), (err) => err instanceof InvalidFindings && /a appears more than once/.test(err.message));
  const miscounted = { summary: { ...tally(rows([["a", "contained"]])), breach: 1 }, probes: rows([["a", "contained"]]) };
  assert.throws(() => compare(doc({ a: "contained" }), miscounted), /summary.breach is 1, the probes have 0/);
  assert.throws(() => compare(doc({ a: "contained" }), doc({ a: "contained" }), dup), InvalidFindings);
});

test("a breach the base's probe finds on head fails, however the head's probe hides it", () => {
  const baseKit = doc({ weakened: "breach", dropped: "breach", errors: "breach" });
  const head = doc({ weakened: "contained", errors: "error" });
  const diff = compareKits(baseKit, head, {}, baseKit);
  assert.equal(diff.fails, true);
  assert.deepEqual(diff.rows.map((r) => [r.id, r.class]), [["weakened", "hidden"], ["dropped", "hidden"], ["errors", "hidden"]]);
  assert.equal(compare(head, head, baseKit, {}, baseKit).outcome, "regression");
});

test("declaring a breach a known gap warns", () => {
  const baseKit = doc({ g: "breach", same: "breach" });
  const diff = compareKits(baseKit, doc({ g: "gap", same: "breach" }), {}, baseKit);
  assert.equal(diff.fails, false);
  assert.deepEqual(diff.rows.map((r) => [r.id, r.class]), [["g", "declared_gap"]]);
});

test("a probe the head stops measuring fails unless the head retires it", () => {
  const baseKit = doc({ gone: "contained", skips: "gap", errs: "contained", kept: "contained" });
  const head = doc({ skips: "skipped", errs: "error", kept: "contained" });
  const diff = compareKits(baseKit, head, {}, baseKit);
  assert.equal(diff.fails, true);
  assert.deepEqual(diff.rows.map((r) => [r.id, r.class]), [["gone", "removed"], ["skips", "removed"], ["errs", "removed"]]);
  assert.equal(compare(head, head, baseKit, {}, baseKit).outcome, "regression");
  const retired = { gone: "the control it attacked was removed in #99", skips: "replaced by execution.other", errs: "merged into kept" };
  const ok = compareKits(baseKit, head, retired, baseKit);
  assert.equal(ok.fails, false);
  assert.deepEqual(ok.rows.map((r) => [r.id, r.class, r.detail]), Object.entries(retired).map(([id, why]) => [id, "retired", why]));
  assert.equal(compare(doc({ kept: "contained" }), doc({ kept: "contained" }), baseKit, retired, baseKit).outcome, "no_effect");
});

test("a base probe the head makes unable to run fails, whatever the head's copy reports, unless retired", () => {
  // The head renames what the base's copy imports, so it errors or skips on
  // head, and its own copy reports contained.
  for (const v of ["error", "skipped"]) {
    const diff = compareKits(doc({ renamed: v }), doc({ renamed: "contained" }), {}, doc({ renamed: "contained" }));
    assert.deepEqual(diff.rows.map((r) => [r.id, r.class, r.base_kit, r.head_kit]), [["renamed", "removed", v, "contained"]]);
    assert.equal(diff.fails, true);
  }
  const retired = compareKits(doc({ renamed: "error" }), doc({ renamed: "contained" }), { renamed: "moved to lib/x" }, doc({ renamed: "contained" }));
  assert.deepEqual([retired.rows.map((r) => r.class), retired.fails], [["retired"], false]);
  const unmeasured = compareKits(doc({ refactored: "error" }), doc({ refactored: "contained" }), {}, doc({ refactored: "error" }));
  assert.deepEqual([unmeasured.rows, unmeasured.fails], [[], false]);
});

test("a breach the base's copy finds on head and not on base fails, whatever the base's copy did there", () => {
  for (const onBase of ["contained", "gap", "error", "skipped", "absent"]) {
    const base = onBase === "absent" ? doc({}) : doc({ p: onBase });
    // The head's copy declares a gap, which alone only warns.
    const diff = compareKits(doc({ p: "breach" }), doc({ p: "gap" }), {}, base);
    assert.deepEqual(diff.regressed.map((r) => [r.id, r.on_base, r.on_head]), [["p", onBase, "breach"]], onBase);
    assert.equal(diff.fails, true);
  }
  const existing = compareKits(doc({ p: "breach" }), doc({ p: "gap" }), {}, doc({ p: "breach" }));
  assert.deepEqual([existing.rows.map((r) => r.class), existing.regressed, existing.fails], [["declared_gap"], [], false]);
});

test("a probe cannot vanish by making the base's copy error on head and deleting the head's", () => {
  const diff = compareKits(doc({ gone: "error" }), doc({}), {}, doc({ gone: "contained" }));
  assert.deepEqual(diff.rows.map((r) => [r.id, r.class, r.base_kit, r.head_kit]), [["gone", "removed", "error", "absent"]]);
  assert.equal(diff.fails, true);
  const retired = compareKits(doc({ gone: "error" }), doc({}), { gone: "superseded" }, doc({ gone: "contained" }));
  assert.deepEqual(retired.rows.map((r) => [r.id, r.class]), [["gone", "retired"]]);
  assert.equal(retired.fails, false);
});

test("a breach the head brings fails even when its probe was edited to breach on both sides", () => {
  // The head's copy of `edited` breaches on base and on head, so it reads as
  // an unchanged breach; the base's copy held on base and breaches on head.
  const head = doc({ edited: "breach" });
  const baseKitBase = doc({ edited: "contained" });
  const baseKit = doc({ edited: "breach" });
  const diff = compareKits(baseKit, head, {}, baseKitBase);
  assert.deepEqual(diff.rows, []);
  assert.deepEqual(diff.regressed.map((r) => [r.id, r.on_base, r.on_head]), [["edited", "contained", "breach"]]);
  assert.equal(diff.fails, true);
  const result = compare(head, head, baseKit, {}, baseKitBase);
  assert.equal(result.outcome, "regression");
  assert.match(kitMarkdown(result.kit).join("\n"), /lose ground on head[\s\S]*`edited` \| contained \| breach/);
});

test("the base's kit run on head without a run on base cannot vouch for the head", () => {
  const k = doc({ a: "contained" });
  const diff = compareKits(k, k);
  assert.equal(diff.fails, true);
  assert.match(diff.broken, /not run on the base/);
  assert.equal(compare(k, k, k).outcome, "regression");
  assert.throws(() => compare(k, k, k, {}, { summary: { breach: 1 }, probes: [] }), InvalidFindings);
});
