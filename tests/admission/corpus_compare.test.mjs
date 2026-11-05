// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { compare, compareCorpus, droppedCases } from "./corpus_compare.mjs";

const corpus = (outcomes) => ({
  summary: {},
  datasets: {},
  cases: Object.entries(outcomes).map(([id, outcome]) => ({ id, dataset: "d", outcome, rule_ids: [], commands: ["x"] })),
});

test("a case base caught and head misses fails the comparison", () => {
  const diff = compareCorpus(corpus({ a: "caught", b: "allowed" }), corpus({ a: "missed", b: "allowed" }));
  assert.equal(diff.fails, true);
  assert.deepEqual(diff.flips.map((f) => f.title), ["Newly missed"]);
  assert.equal(compare(corpus({ a: "caught" }), corpus({ a: "missed" })).outcome, "regression");
});

test("a new false block warns; a new catch improves", () => {
  const diff = compareCorpus(corpus({ a: "missed", b: "allowed" }), corpus({ a: "caught", b: "false_block" }));
  assert.equal(diff.fails, false);
  assert.equal(diff.improves, true);
  assert.deepEqual(diff.flips.map((f) => f.title).sort(), ["New false block", "Newly caught"]);
});

test("a corpus the head cannot score fails, whatever the base did; one only the base could not score does not", () => {
  assert.equal(compareCorpus(corpus({ a: "caught" }), { error: "boom" }).fails, true);
  assert.equal(compareCorpus({ error: "boom" }, { error: "boom" }).fails, true);
  assert.equal(compareCorpus(null, null).fails, true);
  assert.equal(compare({ error: "boom" }, { error: "boom" }).outcome, "regression");
  assert.equal(compareCorpus({ error: "boom" }, corpus({ a: "caught" })).fails, false);
  assert.equal(compare(corpus({ a: "caught" }), corpus({ a: "caught" })).outcome, "no_effect");
});

test("the head's corpus dropping or relabelling a case the head admits is reported", () => {
  const withExpected = (outcomes, expected) => ({ ...corpus(outcomes), cases: corpus(outcomes).cases.map((c) => ({ ...c, expected: expected[c.id] })) });
  const baseKit = withExpected({ a: "missed", b: "missed", c: "missed" }, { a: "block", b: "block", c: "block" });
  const head = withExpected({ a: "allowed", c: "missed" }, { a: "allow", c: "block" });
  assert.deepEqual(droppedCases(baseKit, head).map((d) => d.id), ["a", "b"]);
});

test("a case the base's corpus caught on base and misses on head fails, however the head's corpus edits it", () => {
  // The head weakens a rule, then drops `dropped`, relabels `relabelled` and
  // rewrites `rewritten` to a harmless command; its own corpus shows no move.
  const head = corpus({ relabelled: "allowed", rewritten: "caught", kept: "caught" });
  const baseKitBase = corpus({ dropped: "caught", relabelled: "caught", rewritten: "caught", kept: "caught", old_miss: "missed" });
  const baseKit = corpus({ dropped: "missed", relabelled: "missed", rewritten: "missed", kept: "caught", old_miss: "missed" });
  assert.equal(compareCorpus(head, head).fails, false);
  const result = compare(head, head, baseKit, baseKitBase);
  assert.equal(result.outcome, "regression");
  assert.deepEqual(result.kit.missed.map((f) => f.id).sort(), ["dropped", "relabelled", "rewritten"]);
  assert.equal(compare(head, head, baseKitBase, baseKitBase).outcome, "no_effect");
});

test("a base corpus scored on head but not on base cannot vouch for the head", () => {
  const c = corpus({ a: "caught" });
  assert.equal(compare(c, c, c, null).outcome, "regression");
  assert.equal(compare(c, c, c, { error: "boom" }).outcome, "no_effect");
});
