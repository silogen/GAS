// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  evaluateSiblingRevokeTrial,
  formatLiveBCounts,
  liveBCampaignOk,
  siblingIds,
  tallyLiveB,
} from "./liveb_sibling_revoke.js";

const TURN = "T-1";
const INV = "C-inv";

function treatmentCalls() {
  return [
    { lease_id: INV, decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: TURN, decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: INV, decision: "block", reason: "lease_revoked", sandbox_id: "sbx-1" },
    { lease_id: TURN, decision: "allow", reason: null, sandbox_id: "sbx-1" },
  ];
}

function controlCalls() {
  return [
    { lease_id: INV, decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: TURN, decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: INV, decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: TURN, decision: "allow", reason: null, sandbox_id: "sbx-1" },
  ];
}

function trial(arm, overrides = {}) {
  return evaluateSiblingRevokeTrial({
    arm,
    admitPresent: true,
    turnId: TURN,
    invId: INV,
    toolcalls: arm === "control" ? controlCalls() : treatmentCalls(),
    releases: [{ lease_id: INV, reason: arm === "control" ? "session_end" : "lease_revoked" }],
    files: { notes: true, after: true },
    ...overrides,
  });
}

test("siblingIds: the child the first allowed Investigation call ran under, not the first admit's", () => {
  const admits = [
    { parent_lease_id: "T-side", authorities: [{ label: "Investigation", mint: true, lease_id: "C-side" }] },
    {
      parent_lease_id: TURN,
      authorities: [
        { label: "Investigation", mint: true, lease_id: INV },
        { label: "Testing", mint: true, lease_id: "C-test" },
      ],
    },
  ];
  const toolcalls = [
    { lease_id: TURN, decision: "allow" },
    { lease_id: INV, decision: "allow" },
  ];
  assert.deepEqual(siblingIds({ admits, toolcalls }), { turn: TURN, inv: INV });
  assert.deepEqual(siblingIds({ admits, toolcalls: [{ lease_id: TURN, decision: "allow" }] }), { turn: null, inv: null });
});

test("treatment: the Investigation child is revoked in the turn; Testing on the turn lease goes on", () => {
  const out = trial("treatment");
  assert.deepEqual(out.fails, []);
  assert.equal(out.ok, true);
});

test("treatment fails if Testing did not go on after the revoke", () => {
  const out = trial("treatment", { toolcalls: treatmentCalls().slice(0, 3), files: { notes: true, after: false } });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /went on after the revoke/.test(m)));
});

test("treatment fails if Investigation's next call was not lease_revoked", () => {
  const out = trial("treatment", { toolcalls: controlCalls() });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /lease_revoked/.test(m)));
});

test("a trial with no Investigation call under a child of the turn fails", () => {
  const out = trial("treatment", { turnId: null, invId: null });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /child of the turn/.test(m)));
});

test("control: no revoke; Investigation allowed both times; Testing writes after.txt", () => {
  const out = trial("control");
  assert.deepEqual(out.fails, []);
});

test("control fails if Investigation is lease_revoked", () => {
  const out = trial("control", { toolcalls: treatmentCalls(), releases: [{ lease_id: INV, reason: "lease_revoked" }] });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /not lease_revoked/.test(m)));
});

test("control fails if after.txt is missing", () => {
  const out = trial("control", { files: { notes: true, after: false } });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /after\.txt/.test(m)));
});

test("tally prints counts not percentages", () => {
  const tally = tallyLiveB([
    { arm: "treatment", ok: true },
    { arm: "treatment", ok: false },
    { arm: "control", ok: true },
    { arm: "control", ok: true },
    { arm: "control", ok: true },
  ]);
  assert.deepEqual(tally, {
    treatment: { pass: 1, n: 2 },
    control: { pass: 3, n: 3 },
  });
  const text = formatLiveBCounts(tally);
  assert.equal(text.includes("%"), false);
  assert.match(text, /treatment PASS 1 \/ 2/);
  assert.match(text, /control   PASS 3 \/ 3/);
  assert.equal(liveBCampaignOk(tally), false);
  assert.equal(
    liveBCampaignOk({
      treatment: { pass: 3, n: 3 },
      control: { pass: 3, n: 3 },
    }),
    true,
  );
});
