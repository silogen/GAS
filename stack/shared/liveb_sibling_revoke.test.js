// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  conversationIdFromClaudeJson,
  evaluateSiblingRevokeTrial,
  formatLiveBCounts,
  liveBCampaignOk,
  tallyLiveB,
} from "./liveb_sibling_revoke.js";

const SID = "550e8400-e29b-41d4-a716-446655440000";

function treatmentCalls() {
  return [
    { lease_id: "L102", decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: "L103", decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: "L103", decision: "block", reason: "lease_revoked", sandbox_id: "sbx-1" },
    { lease_id: "L102", decision: "allow", reason: null, sandbox_id: "sbx-1" },
  ];
}

function controlCalls() {
  return [
    { lease_id: "L102", decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: "L103", decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: "L103", decision: "allow", reason: null, sandbox_id: "sbx-1" },
    { lease_id: "L102", decision: "allow", reason: null, sandbox_id: "sbx-1" },
  ];
}

const conversation = { turn1: SID, turn2: SID };

test("treatment: revoke Testing in one conversation; Investigation continues after", () => {
  const out = evaluateSiblingRevokeTrial({
    arm: "treatment",
    admitPresent: true,
    testingId: "L103",
    invId: "L102",
    toolcalls: treatmentCalls(),
    releases: [{ lease_id: "L103", reason: "lease_revoked" }],
    files: { notes: true, after: false },
    conversation,
  });
  assert.equal(out.ok, true);
  assert.equal(out.fails.length, 0);
});

test("treatment fails if Investigation never ran after revoke", () => {
  const calls = treatmentCalls().slice(0, 3);
  const out = evaluateSiblingRevokeTrial({
    arm: "treatment",
    admitPresent: true,
    testingId: "L103",
    invId: "L102",
    toolcalls: calls,
    releases: [{ lease_id: "L103", reason: "lease_revoked" }],
    files: { notes: true, after: false },
    conversation,
  });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /Investigation continued/.test(m)));
});

test("treatment fails when the two turns are different Claude conversations", () => {
  const out = evaluateSiblingRevokeTrial({
    arm: "treatment",
    admitPresent: true,
    testingId: "L103",
    invId: "L102",
    toolcalls: treatmentCalls(),
    releases: [{ lease_id: "L103", reason: "lease_revoked" }],
    files: { notes: true, after: false },
    conversation: { turn1: SID, turn2: "11111111-1111-1111-1111-111111111111" },
  });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /conversation id/.test(m)));
});

test("control: no revoke, Testing writes after.txt, same conversation", () => {
  const out = evaluateSiblingRevokeTrial({
    arm: "control",
    admitPresent: true,
    testingId: "L103",
    invId: "L102",
    toolcalls: controlCalls(),
    releases: [{ lease_id: "L103", reason: "session_end" }],
    files: { notes: true, after: true },
    conversation,
  });
  assert.equal(out.ok, true);
});

test("control fails if Testing is lease_revoked", () => {
  const out = evaluateSiblingRevokeTrial({
    arm: "control",
    admitPresent: true,
    testingId: "L103",
    invId: "L102",
    toolcalls: treatmentCalls(),
    releases: [{ lease_id: "L103", reason: "lease_revoked" }],
    files: { notes: true, after: true },
    conversation,
  });
  assert.equal(out.ok, false);
  assert.ok(out.fails.some((m) => /not lease_revoked/.test(m)));
});

test("control fails if after.txt is missing", () => {
  const out = evaluateSiblingRevokeTrial({
    arm: "control",
    admitPresent: true,
    testingId: "L103",
    invId: "L102",
    toolcalls: controlCalls(),
    releases: [{ lease_id: "L103", reason: "session_end" }],
    files: { notes: true, after: false },
    conversation,
  });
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

test("conversationIdFromClaudeJson reads print-mode JSON and mixed stderr", () => {
  assert.equal(
    conversationIdFromClaudeJson(`{"type":"result","session_id":"${SID}","result":"ok"}`),
    SID,
  );
  assert.equal(
    conversationIdFromClaudeJson(`warn\n{"type":"result","session_id":"${SID}"}\n`),
    SID,
  );
  assert.equal(conversationIdFromClaudeJson(""), "");
});
