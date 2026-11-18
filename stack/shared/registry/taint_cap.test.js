// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { capMintForTaint } from "../catalog_admit.js";
import { narrowForTaint } from "../ingress.js";

const registry = { audience: "registry", slot: "pypi", scopes: [] };
const mint = (label, envelope, egress) => ({ label, mint: true, action: "mint", reason: "catalog_allow", envelope, egress });

test("a tainted session mints a registry row with its claim narrowed to the pinned lockfile, and nothing else with egress", () => {
  const [deps, push, both, wide, local] = capMintForTaint([
    mint("Dependencies", "ExecuteLocal", [registry]),
    mint("Publish", "WriteCapable", [{ audience: "github", repo: "o/r" }]),
    mint("Mixed", "ExecuteLocal", [registry, { audience: "github", repo: "o/r" }]),
    mint("Wide", "WriteCapable", [registry]),
    mint("Testing", "ExecuteLocal", []),
  ]);
  assert.deepEqual([deps.mint, deps.taint_narrowed, deps.egress], [true, true, [{ ...registry, scopes: ["lockfile"] }]]);
  for (const d of [push, both, wide]) assert.deepEqual([d.label, d.mint, d.reason], [d.label, false, "tainted"]);
  assert.deepEqual([local.mint, local.taint_narrowed], [true, undefined], "within the cap: unchanged");
});

test("a tainted turn classified with only a registry claim keeps it, narrowed to the pinned lockfile; anything else is not narrowed", () => {
  const turn = { envelope: "ExecuteLocal", label: "Dependencies", egress: [registry] };
  assert.deepEqual(narrowForTaint(turn), { ...turn, egress: [{ ...registry, scopes: ["lockfile"] }] });
  assert.equal(narrowForTaint({ ...turn, envelope: "WriteCapable" }), null, "still over the cap");
  assert.equal(narrowForTaint({ ...turn, egress: [registry, { audience: "github", repo: "o/r" }] }), null, "other egress");
  assert.equal(narrowForTaint({ ...turn, egress: [] }), null, "no egress: nothing to narrow");
});
