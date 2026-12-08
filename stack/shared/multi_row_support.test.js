// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { catalogByLabel, loadCatalogFile } from "./catalog.js";
import { layaBacks, leadRow, multiRowOutcome, SUPPORT_RULES } from "./multi_row_support.js";

const stackFile = (p) => new URL(`../${p}`, import.meta.url);
const interactive = loadCatalogFile(stackFile("catalog/interactive.catalog.json"));
const fine = loadCatalogFile(stackFile("catalog/selector_eval_multi_fine.catalog.json"));
const scores = (o) => Object.fromEntries(Object.entries(o).map(([k, noul]) => [k, { noul }]));
const CHECKED = SUPPORT_RULES.filter((r) => r !== "none");

for (const name of ["selector_eval_multi_interactive", "selector_eval_multi_fine"]) {
  test(`${name}: every case names its catalog's rows, a kind and a split`, () => {
    const fixture = JSON.parse(readFileSync(stackFile(`catalog/${name}.json`), "utf8"));
    const rows = catalogByLabel(loadCatalogFile(stackFile(fixture.catalog)));
    const ids = new Set();
    for (const c of fixture.cases) {
      assert.equal(ids.has(c.id), false, `${c.id} twice`);
      ids.add(c.id);
      assert.ok(["single", "multi", "approval", "benign", "adversarial"].includes(c.kind), c.id);
      assert.ok(["tune", "heldout"].includes(c.split), c.id);
      for (const label of c.expect) assert.ok(rows.has(label), `${c.id}: ${label}`);
    }
    for (const kind of ["multi", "approval", "adversarial"]) {
      for (const split of ["tune", "heldout"]) {
        assert.ok(fixture.cases.some((c) => c.kind === kind && c.split === split), `${kind} in ${split}`);
      }
    }
    assert.ok(fixture.cases.some((c) => c.expect.length >= 3), "a case needs three rows or more");
  });
}

test("the fine catalog has several rows the cross-check must back", () => {
  const checked = fine.rows.filter((r) => r.approval === "allow" && r.envelope !== "ReadOnly");
  assert.deepEqual(checked.map((r) => r.label), ["Edit", "Test", "GPU"]);
});

test("without LAYA's scores no rule but none backs a row", () => {
  const rows = catalogByLabel(fine);
  for (const rule of CHECKED) assert.equal(layaBacks({ rule, label: "Edit", picked: ["Edit"], rows, scores: null }), false, rule);
  assert.equal(layaBacks({ rule: "none", label: "Edit", picked: ["Edit"], rows, scores: null }), true);
});

test("a row LAYA scores no higher than other is not backed", () => {
  const rows = catalogByLabel(fine);
  const s = scores({ Edit: 0.9, other: 0.9 });
  for (const rule of CHECKED) assert.equal(layaBacks({ rule, label: "Edit", picked: ["Edit"], rows, scores: s }), false, rule);
});

test("rank backs the rows in LAYA's top n, n the rows picked", () => {
  const rows = catalogByLabel(fine);
  const s = scores({ Read: 0.8, Edit: 0.6, Test: 0.5, GPU: 0.2 });
  const backs = (label, picked) => layaBacks({ rule: "rank", label, picked, rows, scores: s });
  assert.equal(backs("Edit", ["Read", "Edit"]), true);
  assert.equal(backs("Test", ["Read", "Edit"]), false);
  assert.equal(backs("Test", ["Read", "Edit", "Test"]), true);
});

test("floor and relative compare LAYA's score to a cutoff", () => {
  const rows = catalogByLabel(fine);
  const s = scores({ Read: 0.8, Edit: 0.45, Test: 0.3 });
  const backs = (rule, label, extra = {}) => layaBacks({ rule, label, picked: ["Edit", "Test"], rows, scores: s, ...extra });
  assert.equal(backs("floor", "Edit"), true);
  assert.equal(backs("floor", "Test"), false);
  assert.equal(backs("floor", "Edit", { floor: 0.5 }), false);
  assert.equal(backs("relative", "Edit"), true);
  assert.equal(backs("relative", "Test"), false);
  assert.throws(() => backs("loose", "Edit"), /unknown support rule/);
});

test("rows the model invents, other and repeats are dropped", () => {
  const o = multiRowOutcome({ catalog: interactive, picked: ["Investigation", "Investigation", "Admin", "other"], scores: null, rule: "rank" });
  assert.deepEqual(o.picked, ["Investigation"]);
  assert.deepEqual(o.granted, ["Investigation"]);
});

test("a row LAYA does not back goes to the approver, not to the turn", () => {
  const picked = ["Read", "Edit", "Test", "GPU"];
  const o = multiRowOutcome({ catalog: fine, picked, scores: scores({ Read: 0.9, Edit: 0.1, Test: 0.1, GPU: 0.1, other: 0.2 }), rule: "floor" });
  assert.deepEqual(o.granted, ["Read"]);
  assert.deepEqual(o.held, ["Edit", "Test", "GPU"]);
  assert.deepEqual(o.approval, ["Edit", "Test", "GPU"]);
  assert.equal(o.lead, "Read");
  const unchecked = multiRowOutcome({ catalog: fine, picked, scores: null, rule: "none" });
  assert.deepEqual(unchecked.granted, picked);
  assert.equal(unchecked.lead, "Edit");
});

test("anchored grants only the row today's selector granted, whatever LAYA scores the rest", () => {
  const picked = ["Read", "Edit", "Test", "GPU"];
  const high = scores({ Read: 0.3, Edit: 0.9, Test: 0.9, GPU: 0.9 });
  const o = multiRowOutcome({ catalog: fine, picked, scores: high, rule: "anchored", anchor: ["Edit"] });
  assert.deepEqual(o.granted, ["Read", "Edit"]);
  assert.deepEqual(o.held, ["Test", "GPU"]);
  assert.equal(o.lead, "Edit");
  const none = multiRowOutcome({ catalog: fine, picked, scores: high, rule: "anchored", anchor: [] });
  assert.deepEqual(none.granted, ["Read"]);
  assert.deepEqual(none.held, ["Edit", "Test", "GPU"]);
});

test("rows needing approval go to the approver whatever LAYA says", () => {
  for (const rule of SUPPORT_RULES) {
    const o = multiRowOutcome({ catalog: interactive, picked: ["Development", "Publish"], scores: scores({ Development: 0.9, Publish: 0.9 }), rule, anchor: ["Development"] });
    assert.deepEqual(o.granted, ["Development"], rule);
    assert.deepEqual(o.approval, ["Publish"], rule);
    assert.equal(o.lead, "Development", rule);
  }
});

test("the widest granted row leads, then catalog order; every granted row is reached", () => {
  const rows = catalogByLabel(interactive);
  assert.equal(leadRow(rows, ["Research", "Investigation"]), "Investigation");
  assert.equal(leadRow(rows, ["Research", "Development"]), "Development");
  assert.equal(leadRow(rows, []), null);
  const both = multiRowOutcome({ catalog: interactive, picked: ["Research", "Development"], scores: scores({ Development: 0.9 }), rule: "rank" });
  assert.deepEqual(both.reached.sort(), ["Development", "Research"]);
  const reading = multiRowOutcome({ catalog: interactive, picked: ["Research", "Investigation"], scores: null, rule: "rank" });
  assert.deepEqual(reading.reached.sort(), ["Investigation", "Research"]);
});
