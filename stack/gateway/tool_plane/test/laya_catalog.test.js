// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Catalog admission can use the open-source LOCAL LAYA selector instead of the
// closed-source JEV: AXIS_SELECTOR=laya routes loadJevScores through LAYA.

import { test } from "node:test";
import assert from "node:assert/strict";

import { loadJevScores } from "../catalog_session.js";
import { loadCatalogFile, defaultCatalogPath } from "../../../shared/catalog.js";
import { decideBroker } from "../../../shared/catalog_admit.js";
import { __setLayaLoaderForTests } from "../../../shared/laya_selector.js";

const catalog = loadCatalogFile(defaultCatalogPath());

function fakeLaya(scores) {
  return {
    systemOne(state, questions) {
      const answers = {};
      for (const id of Object.keys(questions)) answers[id] = { noul: scores[id] ?? 0.05 };
      return { answers };
    },
  };
}

test("loadJevScores with AXIS_SELECTOR=laya scores via LAYA and feeds decideBroker", async () => {
  __setLayaLoaderForTests(async () => fakeLaya({ Investigation: 0.98, Testing: 0.91, Remediation: 0.82 }));
  try {
    const jev = await loadJevScores({
      catalog,
      state: "Investigate a regression and run the tests",
      env: { AXIS_SELECTOR: "laya", AXIS_SELECTOR_RULE: "threshold" },
    });
    assert.equal(jev.source, "laya");
    assert.equal(jev.questions.Investigation.noul, 0.98);
    const decided = decideBroker({ catalog, jev });
    const byLabel = Object.fromEntries(decided.decisions.map((d) => [d.label, d]));
    assert.equal(byLabel.Investigation.mint, true);
    assert.equal(byLabel.Testing.mint, true);
    assert.notEqual(byLabel.Remediation.mint, true); // require_approval -> held
  } finally {
    __setLayaLoaderForTests(null);
  }
});

test("LAYA defaults to the top label: one selection under 0.7, floor from env", async () => {
  __setLayaLoaderForTests(async () => fakeLaya({ Investigation: 0.63, Testing: 0.71, Research: 0.73 }));
  try {
    const jev = await loadJevScores({ catalog, state: "find out why login fails", env: { AXIS_SELECTOR: "laya" } });
    assert.equal(jev.rule, "top");
    assert.equal(jev.floor, 0.4);
    const decided = decideBroker({ catalog, jev });
    assert.deepEqual(decided.decisions.filter((d) => d.selected).map((d) => d.label), ["Research"]);
    const strict = await loadJevScores({
      catalog,
      state: "find out why login fails",
      env: { AXIS_SELECTOR: "laya", AXIS_SELECTOR_FLOOR: "0.8" },
    });
    assert.equal(decideBroker({ catalog, jev: strict }).decisions.some((d) => d.selected), false);
  } finally {
    __setLayaLoaderForTests(null);
  }
});

test("LAYA=1 also selects LAYA for catalog admission", async () => {
  __setLayaLoaderForTests(async () => fakeLaya({ Investigation: 0.9 }));
  try {
    const jev = await loadJevScores({ catalog, state: "look at logs", env: { LAYA: "1" } });
    assert.equal(jev.source, "laya");
  } finally {
    __setLayaLoaderForTests(null);
  }
});
