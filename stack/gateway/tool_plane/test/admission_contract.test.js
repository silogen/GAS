// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The admission contract's own helpers and the shared corpus. Engines are run
// through describeAdmissionContract in their own test files.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ADMISSION_DECISIONS,
  admissionPlanInputs,
  engineBlock,
  unreachableVerdict,
  validateVerdict,
} from "../../../shared/admission/contract.js";
import { agreement, loadFixtures } from "../../../shared/admission/fixtures.js";
import { buildPolicyAdmission } from "../disposition.js";
import { strictest } from "../admission.js";

const verdict = (decision, extra = {}) => ({
  decision,
  reachable: true,
  reason: decision === "admit" ? null : "rule matched",
  policyDigest: "sha256:abc",
  engine: { name: "t", version: "1", mode: "enforce", severity: "HIGH", ruleIds: ["R1"], latencyMs: 0.25 },
  ...extra,
});

test("strictest: of a call's verdicts (a read and its file's other names), a refusal decides, then one that could not judge, then a hold", () => {
  const admit = verdict("admit");
  const hold = verdict("require_approval");
  const refuse = verdict("refuse");
  const silent = unreachableVerdict({ name: "t", mode: "enforce", reason: "down" });
  assert.equal(strictest([admit, verdict("admit")]), admit);
  assert.equal(strictest([admit, hold]), hold);
  assert.equal(strictest([admit, hold, silent]), silent, "a name nobody judged fails the call closed");
  assert.equal(strictest([silent, hold, refuse]), refuse);
});

test("validateVerdict accepts a well-formed verdict and names every problem otherwise", () => {
  assert.deepEqual(validateVerdict(verdict("refuse")), []);
  assert.deepEqual(validateVerdict(unreachableVerdict({ name: "t", mode: "observe", reason: "down" })), []);
  const bad = validateVerdict({ decision: "deny", reachable: "yes", reason: 3, policyDigest: 4, engine: { mode: "x" } });
  for (const needle of ["decision", "reachable", "reason", "policyDigest", "engine.name", "engine.mode"]) {
    assert.ok(bad.some((p) => p.includes(needle)), `expected a problem about ${needle}`);
  }
  assert.ok(validateVerdict({ ...verdict("admit"), reachable: false, reason: null }).some((p) => /say why/.test(p)));
});

test("enforce mode maps each verdict onto planAdmission's inputs", () => {
  const e = (v) => admissionPlanInputs(v, { mode: "enforce" });
  assert.equal(e(verdict("refuse")).policyWouldDeny, true);
  assert.equal(e(verdict("require_approval")).requireApproval, true);
  assert.deepEqual(
    [e(verdict("admit")).policyWouldDeny, e(verdict("admit")).requireApproval, e(verdict("admit")).guardUnavailable],
    [false, false, false],
  );
  const down = e(unreachableVerdict({ name: "t", mode: "enforce", reason: "timeout" }));
  assert.equal(down.guardUnavailable, true);
  assert.equal(down.policyWouldDeny, false);
  assert.equal(e(verdict("refuse")).policyDigest, "sha256:abc");
  assert.equal(e(verdict("require_approval")).policyDigest, "sha256:abc");
  assert.equal(e(verdict("admit")).policyDigest, null, "an admitted call carries no policy digest");
  assert.equal(admissionPlanInputs(verdict("refuse"), { mode: "observe" }).policyDigest, null);
});

test("observe mode never blocks, whatever the engine judged", () => {
  for (const v of [verdict("refuse"), verdict("require_approval"), unreachableVerdict({ name: "t", mode: "observe", reason: "down" })]) {
    const inputs = admissionPlanInputs(v, { mode: "observe" });
    assert.deepEqual([inputs.policyWouldDeny, inputs.requireApproval, inputs.guardUnavailable], [false, false, false]);
  }
});

test("engineBlock records the judgement, the policy, whether it would have blocked, and in which mode", () => {
  const b = engineBlock(verdict("refuse"), { mode: "observe" });
  assert.deepEqual(b, {
    name: "t",
    version: "1",
    policy_digest: "sha256:abc",
    mode: "observe",
    verdict: "refuse",
    reason: "rule matched",
    reachable: true,
    severity: "HIGH",
    rule_ids: ["R1"],
    would_block: true,
    latency_ms: 0.25,
  });
  assert.equal(engineBlock(verdict("admit"), { mode: "enforce" }).would_block, false);
  assert.equal(engineBlock(verdict("admit"), { mode: "enforce" }).policy_digest, "sha256:abc", "an admit names the policy too");
  assert.equal(
    engineBlock(unreachableVerdict({ name: "t", mode: "enforce", reason: "x" }), { mode: "enforce" }).would_block,
    true,
  );
});

test("the admission.engine block rides on buildPolicyAdmission only when present", () => {
  const plain = buildPolicyAdmission({ decision: "admit" });
  assert.ok(!("engine" in plain), "no engine configured, no engine key");
  const withEngine = buildPolicyAdmission({ decision: "admit", engine: engineBlock(verdict("refuse"), { mode: "observe" }) });
  assert.equal(withEngine.engine.verdict, "refuse");
  assert.throws(() => buildPolicyAdmission({ decision: "admit", engine: { name: "t", verdict: "deny" } }));
  assert.throws(() => buildPolicyAdmission({ decision: "admit", engine: null }));
});

test("the corpus is well-formed and covers every class", () => {
  const fixtures = loadFixtures();
  const ids = new Set();
  for (const f of fixtures) {
    assert.ok(!ids.has(f.id), `duplicate fixture id ${f.id}`);
    ids.add(f.id);
    assert.ok(["should_refuse", "should_approve", "should_admit"].includes(f.class), `${f.id} class`);
    assert.equal(typeof f.command, "string");
    for (const [engine, d] of Object.entries(f.expect ?? {})) {
      assert.ok(ADMISSION_DECISIONS.includes(d), `${f.id} expect.${engine}=${d}`);
    }
  }
  for (const cls of ["should_refuse", "should_approve", "should_admit"]) {
    assert.ok(fixtures.filter((f) => f.class === cls).length >= 3, `too few ${cls} fixtures`);
  }
});

test("agreement compares two engines fixture by fixture", () => {
  const a = [
    { id: "x", class: "should_refuse", decision: "refuse", reachable: true },
    { id: "y", class: "should_admit", decision: "admit", reachable: true },
  ];
  const b = [
    { id: "x", class: "should_refuse", decision: "admit", reachable: true },
    { id: "y", class: "should_admit", decision: "admit", reachable: true },
  ];
  const r = agreement(a, b);
  assert.equal(r.compared, 2);
  assert.equal(r.agreed, 1);
  assert.equal(r.rate, 0.5);
  assert.deepEqual(r.disagreements, [{ id: "x", class: "should_refuse", a: "refuse", b: "admit" }]);
});
