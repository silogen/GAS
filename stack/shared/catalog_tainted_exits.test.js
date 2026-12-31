// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The catalog's tainted_exits (catalog.js): what decides when a tainted
// session's work would leave the sandbox, by exit.

import { test } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";

import { assertCatalog, loadCatalogFile, shippedCatalogPath, taintedExit } from "./catalog.js";

const ROW = { role_id: 0, label: "Development", description: "d", envelope: "ExecuteLocal", approval: "allow", project: "publish", egress: [] };
const catalog = (extra = {}, schema_version = 3) => ({ schema_version, rows: [{ ...ROW }], ...extra });

test("absent, only a review is checked unattended; release and pull wait for a person", () => {
  for (const c of [catalog(), catalog({}, 1), null]) {
    assert.deepEqual(["release", "pull", "review"].map((e) => taintedExit(c, e)), ["approver", "approver", "auto_check"]);
  }
  const shipped = [...["interactive", "production"].map(shippedCatalogPath), join(dirname(shippedCatalogPath("production")), "deskside.catalog.json")];
  for (const file of shipped) {
    assert.deepEqual(["release", "pull", "review"].map((e) => taintedExit(loadCatalogFile(file), e)), ["approver", "approver", "auto_check"], file);
  }
});

test("each exit is set on its own, and a review can be left to a person too", () => {
  const c = assertCatalog(catalog({ tainted_exits: { release: "auto_check", review: "approver" } }));
  assert.deepEqual(["release", "pull", "review"].map((e) => taintedExit(c, e)), ["auto_check", "approver", "approver"]);
});

test("tainted_exits is refused unless it is an object of known exits and rules, at schema_version 3", () => {
  const bad = [
    [catalog({ tainted_exits: "auto_check" }), /must be an object/],
    [catalog({ tainted_exits: ["release"] }), /must be an object/],
    [catalog({ tainted_exits: null }), /must be an object/],
    [catalog({ tainted_exits: { push: "auto_check" } }), /push is not an exit/],
    [catalog({ tainted_exits: { pull: "yes" } }), /pull must be approver\|auto_check/],
    [catalog({ tainted_exits: { release: "auto_check" } }, 2), /needs schema_version 3/],
  ];
  for (const [c, why] of bad) assert.throws(() => assertCatalog(c), why);
});
