// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { compare, compareCorpus, droppedCases, InvalidCorpus } from "./corpus_compare.mjs";

const tally = (cases) => {
  const summary = { cases: cases.length };
  for (const c of cases) summary[c.outcome] = (summary[c.outcome] ?? 0) + 1;
  return summary;
};
const fromCases = (cases) => ({ summary: tally(cases), datasets: {}, cases });
const corpus = (outcomes) =>
  fromCases(Object.entries(outcomes).map(([id, outcome]) => ({ id, dataset: "d", outcome, rule_ids: [], commands: ["x"] })));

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

test("a base that cannot score the same corpus sets no baseline; one that cannot score an edited corpus falls back to the base's", () => {
  const c = corpus({ a: "caught" });
  const same = compare({ error: "boom" }, c);
  assert.equal(same.outcome, "regression");
  assert.match(same.broken, /not scored on the base: boom/);
  assert.equal(compare(null, c).outcome, "regression");
  assert.equal(compare({ error: "needs head code" }, c, c, c).outcome, "no_effect");
  assert.equal(compare({ error: "needs head code" }, c, corpus({ a: "missed" }), c).outcome, "regression");
});

test("the head's corpus dropping or relabelling a case the head admits is reported", () => {
  const withExpected = (outcomes, expected) => fromCases(corpus(outcomes).cases.map((c) => ({ ...c, expected: expected[c.id] })));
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
  const errored = compare(c, c, c, { error: "boom" });
  assert.equal(errored.outcome, "regression");
  assert.equal(errored.kit.fails, true);
  assert.match(errored.kit.broken, /not scored on the base: boom/);
});

test("two results of one corpus with different cases fail", () => {
  const both = corpus({ a: "caught", b: "allowed" });
  const lost = compareCorpus(both, corpus({ b: "allowed" }));
  assert.equal(lost.fails, true);
  assert.match(lost.broken, /1 case\(s\) only on base \(a\)/);
  assert.match(compareCorpus(corpus({ b: "allowed" }), both).broken, /only on head \(a\)/);
  assert.equal(compare(both, both, both, corpus({ b: "allowed" })).outcome, "regression");
});

test("a corpus that repeats or omits a case id, or miscounts its cases, cannot be compared", () => {
  const ok = corpus({ a: "caught" });
  // The repeated id's last row would replace the first and hide its flip.
  const dup = fromCases([...corpus({ a: "caught" }).cases, ...corpus({ a: "missed" }).cases]);
  const noId = fromCases(corpus({ "": "caught" }).cases);
  const miscounted = { ...corpus({ a: "caught" }), summary: { cases: 1, missed: 1 } };
  for (const [doc, why] of [[dup, /case a appears more than once/], [noId, /a case without an id/], [miscounted, /summary.caught is undefined, the cases have 1/]]) {
    for (const args of [[doc, ok], [ok, doc], [ok, ok, doc, ok], [ok, ok, ok, doc]]) {
      assert.throws(() => compare(...args), (err) => err instanceof InvalidCorpus && why.test(err.message));
    }
  }
});
