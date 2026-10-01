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
      env: { AXIS_SELECTOR: "laya" },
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

test("LAYA=1 also selects LAYA for catalog admission", async () => {
  __setLayaLoaderForTests(async () => fakeLaya({ Investigation: 0.9 }));
  try {
    const jev = await loadJevScores({ catalog, state: "look at logs", env: { LAYA: "1" } });
    assert.equal(jev.source, "laya");
  } finally {
    __setLayaLoaderForTests(null);
  }
});
