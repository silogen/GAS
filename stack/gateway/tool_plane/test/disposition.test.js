// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  auditRequired,
  planAdmission,
  classifySandboxHint,
  classifyOutcome,
  classifyToolCall,
  assertJointDisposition,
  BLOCK_REASON,
  ADMISSION_DECISION,
  buildPolicyAdmission,
  citeAdmissionEvidence,
  digestOf,
  EVIDENCE_KIND,
  reasonIsRetryable,
  stripStandingIntentFlags,
} from "../disposition.js";

test("BLOCK_REASON enum reserves guard_unavailable, lease_revoked, unknown_lease, stale_epoch, cross_lease_state", () => {
  assert.equal(BLOCK_REASON.policy, "policy");
  assert.equal(BLOCK_REASON.audit_unavailable, "audit_unavailable");
  assert.equal(BLOCK_REASON.guard_unavailable, "guard_unavailable");
  assert.equal(BLOCK_REASON.lease_revoked, "lease_revoked");
  assert.equal(BLOCK_REASON.unknown_lease, "unknown_lease");
  assert.equal(BLOCK_REASON.stale_epoch, "stale_epoch");
  assert.equal(BLOCK_REASON.cross_lease_state, "cross_lease_state");
  assert.equal(BLOCK_REASON.egress_refused, "egress_refused");
  assert.equal(BLOCK_REASON.publish_mismatch, "publish_mismatch");
  assert.equal(BLOCK_REASON.publish_content, "publish_content");
  assert.equal(BLOCK_REASON.export_escape, "export_escape");
  assert.equal(BLOCK_REASON.export_symlink, "export_symlink");
  assert.equal(BLOCK_REASON.export_too_many, "export_too_many");
  assert.equal(BLOCK_REASON.export_needs_development, "export_needs_development");
  assert.equal(BLOCK_REASON.conflicting_intent, "conflicting_intent");
  assert.equal(BLOCK_REASON.lease_expired, "lease_expired");
  assert.equal(BLOCK_REASON.lease_completed, "lease_completed");
  assert.equal(BLOCK_REASON.lease_completing, "lease_completing");
  assert.equal(BLOCK_REASON.resume_unresolved, "resume_unresolved");
  assert.equal(BLOCK_REASON.ledger_state_mismatch, "ledger_state_mismatch");
  assert.equal(BLOCK_REASON.principal_mismatch, "principal_mismatch");
  assert.equal(BLOCK_REASON.workspace_not_seeded, "workspace_not_seeded");
  assert.equal(BLOCK_REASON.authority_changed, "authority_changed");
  assert.equal(BLOCK_REASON.rules_mismatch, "rules_mismatch");
  assert.equal(BLOCK_REASON.dependency_not_active, "dependency_not_active");
  assert.deepEqual(Object.keys(BLOCK_REASON).sort(), [
    "audit_unavailable",
    "authority_changed",
    "conflicting_intent",
    "cross_lease_state",
    "dependency_limit",
    "dependency_not_active",
    "egress_refused",
    "export_escape",
    "export_needs_development",
    "export_symlink",
    "export_too_many",
    "guard_unavailable",
    "lease_completed",
    "lease_completing",
    "lease_expired",
    "lease_revoked",
    "ledger_state_mismatch",
    "policy",
    "principal_mismatch",
    "publish_content",
    "publish_mismatch",
    "receipt_unbound",
    "resume_unresolved",
    "row_withdrawn",
    "rules_mismatch",
    "stale_epoch",
    "unknown_lease",
    "workspace_not_seeded",
    "writer_ancestor_revoked",
    "writer_lease_revoked",
    "writer_lease_stale_epoch",
    "writer_walk_truncated",
  ]);
});

test("row_withdrawn: terminal, ranked above authority_changed, and names the withdrawal", () => {
  assert.equal(reasonIsRetryable(BLOCK_REASON.row_withdrawn), false);
  const withdrawal = { label: "Publish", withdrawal_id: "wd-1", withdrawn_lease_id: "L1", withdrawn_at: 1 };
  const out = planAdmission({ sinkOk: true, auditRequired: true, rowWithdrawn: withdrawal, authorityChanged: true, leaseRevoked: true });
  assert.equal(out.run, false);
  assert.equal(out.block_reason, "row_withdrawn");
  assert.equal(out.policyAdmission.decision, "refuse");
  assert.equal(out.policyAdmission.reason, "row_withdrawn");
  assert.deepEqual(out.policyAdmission.withdrawal, withdrawal);
  const down = planAdmission({ sinkOk: false, auditRequired: true, rowWithdrawn: withdrawal });
  assert.equal(down.block_reason, "audit_unavailable", "a ledger that is down is never read as a withdrawal");
  assert.equal(buildPolicyAdmission({ decision: "admit" }).withdrawal, undefined, "only a refusal for a withdrawal carries one");
});

test("reasonIsRetryable: explicit allow-list, unmapped writer_* is terminal", () => {
  assert.equal(reasonIsRetryable(BLOCK_REASON.stale_epoch), true);
  assert.equal(reasonIsRetryable(BLOCK_REASON.writer_lease_stale_epoch), true);
  assert.equal(reasonIsRetryable(BLOCK_REASON.writer_lease_revoked), false);
  assert.equal(reasonIsRetryable(BLOCK_REASON.writer_ancestor_revoked), false);
  assert.equal(reasonIsRetryable(BLOCK_REASON.writer_walk_truncated), false);
  assert.equal(reasonIsRetryable(BLOCK_REASON.lease_revoked), false);
  assert.equal(reasonIsRetryable(BLOCK_REASON.dependency_not_active), false);
  assert.equal(reasonIsRetryable("writer_mystery"), false);
  assert.equal(reasonIsRetryable(undefined), false);
});

test("stripStandingIntentFlags removes AXIS_NEW_WORK and AXIS_COMPLETE", () => {
  const env = { AXIS_NEW_WORK: "1", AXIS_COMPLETE: "true", AXIS_LEASE_ID: "L1" };
  assert.deepEqual(stripStandingIntentFlags(env).sort(), [
    "AXIS_COMPLETE",
    "AXIS_NEW_WORK",
  ]);
  assert.equal(env.AXIS_NEW_WORK, undefined);
  assert.equal(env.AXIS_COMPLETE, undefined);
  assert.equal(env.AXIS_LEASE_ID, "L1");
  assert.deepEqual(stripStandingIntentFlags({}), []);
});

test("ledger_state_mismatch blocks as an infra bail, after audit_unavailable and before lease reasons", () => {
  const mismatch = planAdmission({ sinkOk: true, auditRequired: true, ledgerStateMismatch: true, leaseRevoked: true, policyWouldDeny: true });
  assert.equal(mismatch.run, false);
  assert.equal(mismatch.block_reason, BLOCK_REASON.ledger_state_mismatch);
  assert.equal(mismatch.policyAdmission.decision, "admit");
  assert.equal(mismatch.policyAdmission.reason, "ledger_state_mismatch");
  const down = planAdmission({ sinkOk: false, auditRequired: true, ledgerStateMismatch: true });
  assert.equal(down.block_reason, BLOCK_REASON.audit_unavailable);
});

test("auditRequired is opt-in", () => {
  assert.equal(auditRequired({}), false);
  assert.equal(auditRequired({ AUDIT_REQUIRED: "1" }), true);
  assert.equal(auditRequired({ AUDIT_REQUIRED: "true" }), true);
  assert.equal(auditRequired({ AUDIT_REQUIRED: "0" }), false);
});

test("planAdmission fail-closed when audit required and sink down", () => {
  const blocked = planAdmission({ sinkOk: false, auditRequired: true });
  assert.equal(blocked.run, false);
  assert.equal(blocked.decision, "block");
  assert.equal(blocked.block_reason, BLOCK_REASON.audit_unavailable);
});

test("planAdmission: policy-would-deny AND audit-down → block_reason=audit_unavailable", () => {
  const blocked = planAdmission({
    sinkOk: false,
    auditRequired: true,
    policyWouldDeny: true,
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.decision, "block");
  assert.equal(blocked.outcome, "not_run");
  assert.equal(blocked.block_reason, BLOCK_REASON.audit_unavailable);
  assert.notEqual(blocked.block_reason, BLOCK_REASON.policy);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.admit);
  assert.notEqual(blocked.policyAdmission.decision, ADMISSION_DECISION.refuse);
});

test("planAdmission: audit_unavailable still wins when policy and guard both flag", () => {
  const blocked = planAdmission({
    sinkOk: false,
    auditRequired: true,
    policyWouldDeny: true,
    guardUnavailable: true,
  });
  assert.equal(blocked.block_reason, BLOCK_REASON.audit_unavailable);
});

test("planAdmission: guard_unavailable beats policy when audit is up", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    policyWouldDeny: true,
    guardUnavailable: true,
  });
  assert.equal(blocked.block_reason, BLOCK_REASON.guard_unavailable);
});

test("planAdmission: rules_mismatch is a deployment fault, after the guard and before any lease or policy opinion", () => {
  const out = planAdmission({ sinkOk: true, rulesMismatch: true, leaseRevoked: true, requireApproval: true, policyWouldDeny: true });
  assert.deepEqual([out.run, out.outcome, out.block_reason], [false, "not_run", BLOCK_REASON.rules_mismatch]);
  assert.equal(out.policyAdmission.reason, "rules_mismatch");
  assert.equal(planAdmission({ sinkOk: true, rulesMismatch: true, guardUnavailable: true }).block_reason, BLOCK_REASON.guard_unavailable);
});

test("planAdmission: workspace_not_seeded beats approval and policy, never a lease's own state", () => {
  const unseeded = planAdmission({ sinkOk: true, auditRequired: true, workspaceNotSeeded: true, requireApproval: true, policyWouldDeny: true });
  assert.equal(unseeded.run, false);
  assert.equal(unseeded.block_reason, BLOCK_REASON.workspace_not_seeded);
  assert.deepEqual([unseeded.policyAdmission.decision, unseeded.policyAdmission.reason], [ADMISSION_DECISION.admit, "workspace_not_seeded"]);
  assert.equal(planAdmission({ sinkOk: true, workspaceNotSeeded: true, leaseRevoked: true }).block_reason, BLOCK_REASON.lease_revoked);
  assert.equal(planAdmission({ sinkOk: true, workspaceNotSeeded: true, crossLeaseState: true }).block_reason, BLOCK_REASON.cross_lease_state);
});

test("planAdmission: dependency_not_active refuses after the lease's own revocation, before expiry, seeding, approval and policy", () => {
  const out = planAdmission({ sinkOk: true, auditRequired: true, dependencyNotActive: true, workspaceNotSeeded: true, requireApproval: true, policyWouldDeny: true, leaseExpired: true });
  assert.deepEqual([out.run, out.decision, out.outcome, out.block_reason], [false, "block", "not_run", BLOCK_REASON.dependency_not_active]);
  assert.deepEqual([out.policyAdmission.decision, out.policyAdmission.reason], [ADMISSION_DECISION.refuse, "dependency_not_active"]);
  assert.equal(planAdmission({ sinkOk: true, dependencyNotActive: true, leaseRevoked: true }).block_reason, BLOCK_REASON.lease_revoked);
  assert.equal(planAdmission({ sinkOk: false, auditRequired: true, dependencyNotActive: true }).block_reason, BLOCK_REASON.audit_unavailable);
  assert.equal(planAdmission({ sinkOk: true, dependencyNotActive: false }).run, true, "without it the call runs");
});

test("planAdmission: policy block when audit and guard are up", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    policyWouldDeny: true,
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.block_reason, BLOCK_REASON.policy);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.refuse);
});

test("planAdmission: require_approval is a legal admission.decision (no UI required)", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    requireApproval: true,
    approver: "alice",
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.require_approval);
  assert.equal(blocked.block_reason, BLOCK_REASON.policy);
  assert.equal(blocked.policyAdmission.approver, "alice");
});

test("planAdmission: lease_revoked is refuse, not audit_unavailable", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseRevoked: true,
    policyDigest: "sha256:cisco-replay",
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.block_reason, BLOCK_REASON.lease_revoked);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.refuse);
  assert.equal(blocked.policyAdmission.policy_digest, "sha256:cisco-replay");
});

test("planAdmission: unknown_lease is refuse, not lease_revoked", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    unknownLease: true,
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.block_reason, BLOCK_REASON.unknown_lease);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.refuse);
  assert.equal(blocked.policyAdmission.reason, "unknown_lease");
  assert.notEqual(blocked.block_reason, BLOCK_REASON.lease_revoked);
});

test("planAdmission: conflicting_intent beats lease_revoked; lease_expired is not lease_revoked", () => {
  const conflict = planAdmission({
    sinkOk: true,
    auditRequired: true,
    conflictingIntent: true,
    leaseRevoked: true,
  });
  assert.equal(conflict.block_reason, BLOCK_REASON.conflicting_intent);
  const expired = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseExpired: true,
    leaseRevoked: true,
  });
  assert.equal(expired.block_reason, BLOCK_REASON.lease_revoked);
  const onlyExpired = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseExpired: true,
  });
  assert.equal(onlyExpired.block_reason, BLOCK_REASON.lease_expired);
  assert.notEqual(onlyExpired.block_reason, BLOCK_REASON.lease_revoked);
});

test("planAdmission: principal_mismatch refuses; conflicting_intent beats it, and it beats the lease's state", () => {
  const theirs = planAdmission({ sinkOk: true, auditRequired: true, principalMismatch: true });
  assert.equal(theirs.run, false);
  assert.equal(theirs.block_reason, BLOCK_REASON.principal_mismatch);
  assert.equal(theirs.policyAdmission.decision, "refuse");
  assert.equal(theirs.policyAdmission.reason, "principal_mismatch");
  const both = planAdmission({ sinkOk: true, auditRequired: true, principalMismatch: true, conflictingIntent: true });
  assert.equal(both.block_reason, BLOCK_REASON.conflicting_intent);
  const revoked = planAdmission({ sinkOk: true, auditRequired: true, principalMismatch: true, leaseRevoked: true, resumeUnresolved: true });
  assert.equal(revoked.block_reason, BLOCK_REASON.principal_mismatch);
});

test("planAdmission: lease_completed, resume_unresolved; unknown_lease beats resume_unresolved", () => {
  const done = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseCompleted: true,
  });
  assert.equal(done.block_reason, BLOCK_REASON.lease_completed);
  const unresolved = planAdmission({
    sinkOk: true,
    auditRequired: true,
    resumeUnresolved: true,
  });
  assert.equal(unresolved.block_reason, BLOCK_REASON.resume_unresolved);
  const unknown = planAdmission({
    sinkOk: true,
    auditRequired: true,
    unknownLease: true,
    resumeUnresolved: true,
  });
  assert.equal(unknown.block_reason, BLOCK_REASON.unknown_lease);
  const completing = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseCompleting: true,
    unknownLease: true,
  });
  assert.equal(completing.block_reason, BLOCK_REASON.lease_completing);
});

test("planAdmission: lease_revoked beats unknown_lease; unknown_lease beats stale_epoch", () => {
  const revoked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseRevoked: true,
    unknownLease: true,
  });
  assert.equal(revoked.block_reason, BLOCK_REASON.lease_revoked);
  const unknown = planAdmission({
    sinkOk: true,
    auditRequired: true,
    unknownLease: true,
    staleEpoch: true,
  });
  assert.equal(unknown.block_reason, BLOCK_REASON.unknown_lease);
});

test("planAdmission: stale_epoch is refuse, not lease_revoked", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    staleEpoch: true,
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.block_reason, BLOCK_REASON.stale_epoch);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.refuse);
  assert.equal(blocked.policyAdmission.reason, "stale_epoch");
});

test("planAdmission: lease_revoked beats stale_epoch; stale_epoch beats cross_lease_state", () => {
  const revoked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseRevoked: true,
    staleEpoch: true,
  });
  assert.equal(revoked.block_reason, BLOCK_REASON.lease_revoked);
  const stale = planAdmission({
    sinkOk: true,
    auditRequired: true,
    staleEpoch: true,
    crossLeaseState: true,
  });
  assert.equal(stale.block_reason, BLOCK_REASON.stale_epoch);
});

test("planAdmission: cross_lease_state is refuse, not lease_revoked", () => {
  const blocked = planAdmission({
    sinkOk: true,
    auditRequired: true,
    crossLeaseState: true,
    policyWouldDeny: true,
  });
  assert.equal(blocked.run, false);
  assert.equal(blocked.block_reason, BLOCK_REASON.cross_lease_state);
  assert.equal(blocked.policyAdmission.decision, ADMISSION_DECISION.refuse);
  assert.equal(blocked.policyAdmission.reason, "cross_lease_state");
});

test("planAdmission: lease_revoked beats cross_lease_state; audit beats both", () => {
  const drained = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseRevoked: true,
    crossLeaseState: true,
  });
  assert.equal(drained.block_reason, BLOCK_REASON.lease_revoked);
  const audit = planAdmission({
    sinkOk: false,
    auditRequired: true,
    leaseRevoked: true,
    crossLeaseState: true,
  });
  assert.equal(audit.block_reason, BLOCK_REASON.audit_unavailable);
  assert.equal(audit.policyAdmission.decision, ADMISSION_DECISION.admit);
});

test("buildPolicyAdmission REJECTS decision=deny", () => {
  assert.throws(
    () => buildPolicyAdmission({ decision: "deny" }),
    /admit\|refuse\|require_approval/,
  );
});

test("buildPolicyAdmission evidence defaults to [] and cites reserved kinds", () => {
  const empty = buildPolicyAdmission({ decision: "admit" });
  assert.deepEqual(empty.evidence, []);
  const cited = buildPolicyAdmission({
    decision: "refuse",
    reason: "policy",
    policy_digest: "sha256:cisco-replay",
    evidence: [
      { kind: "policy", digest: "sha256:cisco-replay" },
      { kind: "harness", digest: "sha256:m5" },
      { kind: "skill", digest: "sha256:skill" },
    ],
  });
  assert.deepEqual(cited.evidence, [
    { kind: "policy", digest: "sha256:cisco-replay" },
    { kind: "harness", digest: "sha256:m5" },
    { kind: "skill", digest: "sha256:skill" },
  ]);
});

test("buildPolicyAdmission REJECTS unknown evidence.kind", () => {
  assert.throws(
    () =>
      buildPolicyAdmission({
        decision: "admit",
        evidence: [{ kind: "ground_truth", digest: "sha256:x" }],
      }),
    /harness\|skill\|policy/,
  );
});

test("citeAdmissionEvidence fills policy/envelope/chokepoint/harness and skips skill", () => {
  assert.deepEqual(citeAdmissionEvidence({}), [{ kind: "memory", digest: null, reason: "no_launch_record" }]);
  const cited = citeAdmissionEvidence({
    policyDigest: "sha256:pin",
    envelope: "ReadOnly",
    chokepoint: "verified",
    harness: { client: { name: "claude-code", version: "2.1.121" } },
  });
  assert.equal(cited.length, 5);
  assert.equal(cited[0].kind, EVIDENCE_KIND.policy);
  assert.equal(cited[0].digest, "sha256:pin");
  assert.equal(cited[1].kind, EVIDENCE_KIND.envelope);
  assert.equal(cited[1].digest, digestOf("ReadOnly"));
  assert.equal(cited[2].kind, EVIDENCE_KIND.chokepoint);
  assert.equal(cited[3].kind, EVIDENCE_KIND.harness);
  assert.equal(cited[3].digest, digestOf("claude-code@2.1.121"));
  assert.equal(cited[4].kind, EVIDENCE_KIND.memory);
  assert.ok(!cited.some((c) => c.kind === "skill"));
});

test("citeAdmissionEvidence cites GAS's skill set as skill only when the launch had GAS_SKILLS on", () => {
  assert.ok(!citeAdmissionEvidence({ skills: null }).some((c) => c.kind === EVIDENCE_KIND.skill));
  const loaded = citeAdmissionEvidence({ skills: { digest: "sha256:skills", reason: null } });
  assert.deepEqual(loaded.at(-1), { kind: "skill", digest: "sha256:skills" });
  const withheld = citeAdmissionEvidence({ skills: { digest: "sha256:none", reason: "withheld" } });
  assert.deepEqual(withheld.at(-1), { kind: "skill", digest: "sha256:none", reason: "withheld" });
  assert.doesNotThrow(() => buildPolicyAdmission({ decision: "admit", evidence: loaded }));
});

test("citeAdmissionEvidence cites the developer's skills as developer_skill, beside GAS's, only when the launch had GAS_DEVELOPER_SKILLS on", () => {
  assert.ok(!citeAdmissionEvidence({}).some((c) => c.kind === EVIDENCE_KIND.developer_skill));
  const both = citeAdmissionEvidence({ skills: { digest: "sha256:gas", reason: null }, developerSkills: { digest: "sha256:own", reason: null } });
  assert.deepEqual(both.slice(-2), [
    { kind: "skill", digest: "sha256:gas" },
    { kind: "developer_skill", digest: "sha256:own" },
  ]);
  const refused = citeAdmissionEvidence({ developerSkills: { digest: "sha256:none", reason: "refused" } });
  assert.deepEqual(refused.at(-1), { kind: "developer_skill", digest: "sha256:none", reason: "refused" });
  assert.doesNotThrow(() => buildPolicyAdmission({ decision: "admit", evidence: both }));
});

test("citeAdmissionEvidence cites the newest 16 tainting tool results as ingress, never as retrieve", () => {
  const digests = Array.from({ length: 17 }, (_, i) => `sha256:${String(i).padStart(64, "0")}`);
  const cited = citeAdmissionEvidence({ ingress: digests }).filter((c) => c.kind !== EVIDENCE_KIND.memory);
  assert.equal(cited.length, 16);
  assert.ok(cited.every((c) => c.kind === EVIDENCE_KIND.ingress));
  assert.deepEqual(cited.map((c) => c.digest), digests.slice(1));
  assert.deepEqual(buildPolicyAdmission({ decision: "admit", evidence: cited.slice(0, 1) }).evidence, cited.slice(0, 1));
});

test("citeAdmissionEvidence always cites the project memory in force, and the admission keeps why a citation has no digest", () => {
  const memoryOf = (memory) => citeAdmissionEvidence({ memory }).filter((c) => c.kind === EVIDENCE_KIND.memory);
  const text = `sha256:${"a".repeat(64)}`;
  assert.deepEqual(memoryOf({ digest: text, reason: null }), [{ kind: "memory", digest: text }]);
  assert.deepEqual(memoryOf({ digest: "sha256:empty", reason: "absent" }), [{ kind: "memory", digest: "sha256:empty", reason: "absent" }]);
  assert.deepEqual(memoryOf({ digest: null, reason: "no_launch_record" }), [{ kind: "memory", digest: null, reason: "no_launch_record" }]);
  assert.deepEqual(memoryOf(undefined), [{ kind: "memory", digest: null, reason: "no_launch_record" }]);
  const admitted = buildPolicyAdmission({ decision: "admit", evidence: memoryOf({ digest: null, reason: "x".repeat(100) }) });
  assert.deepEqual(admitted.evidence, [{ kind: "memory", digest: null, reason: "x".repeat(64) }]);
  assert.deepEqual(buildPolicyAdmission({ decision: "admit", evidence: [{ kind: "policy", digest: "sha256:p", other: 1 }] }).evidence, [
    { kind: "policy", digest: "sha256:p" },
  ]);
});

test("planAdmission carries evidence on admit and refuse", () => {
  const evidence = [{ kind: "envelope", digest: digestOf("WriteCapable") }];
  const ok = planAdmission({ sinkOk: true, auditRequired: true, evidence });
  assert.deepEqual(ok.policyAdmission.evidence, evidence);
  const refused = planAdmission({
    sinkOk: true,
    auditRequired: true,
    leaseRevoked: true,
    evidence,
  });
  assert.deepEqual(refused.policyAdmission.evidence, evidence);
});

test("planAdmission allows run when sink is ok", () => {
  const ok = planAdmission({ sinkOk: true, auditRequired: true });
  assert.equal(ok.run, true);
  assert.equal(ok.decision, "allow");
  assert.equal(ok.block_reason, null);
  assert.deepEqual(ok.policyAdmission.evidence, []);
});

test("planAdmission allows run when audit is not required even if sink down", () => {
  const ok = planAdmission({ sinkOk: false, auditRequired: false });
  assert.equal(ok.run, true);
});

test("AXIS telemetry: command output is not an AXIS wrapper log in none or per_lease", () => {
  for (const effectiveAxisMode of ["none", "per_lease"]) {
    const call = classifyToolCall({ admitted: true, result: { code: 1, effectiveAxisMode },
      stderrRaw: "AXIS: denied" });
    assert.equal(call.sandbox_hint, "none");
    assert.equal(call.outcome, "command_error");
  }
});

test("classifySandboxHint is conservative", () => {
  assert.equal(
    classifySandboxHint("axis_sandbox::landlock denied /home/u/.ssh"),
    "landlock",
  );
  assert.equal(
    classifySandboxHint("axis_sandbox::seccomp violation: socket"),
    "seccomp",
  );
  assert.equal(classifySandboxHint("landlock: ABI version 8"), "none");
  assert.equal(
    classifySandboxHint("seccomp: prepared default-deny mode"),
    "none",
  );
  assert.equal(
    classifySandboxHint("AXIS: seccomp: prepared default-deny mode"),
    "none",
  );
  assert.equal(classifySandboxHint("axis_sandbox::landlock applied"), "none");
  assert.equal(classifySandboxHint("seccomp filter loaded"), "none");
  assert.equal(classifySandboxHint("Permission denied"), "none");
  assert.equal(
    classifySandboxHint("", "landlock: ABI version 8\nseccomp: prepared default-deny mode"),
    "none",
  );
  assert.equal(
    classifySandboxHint("", "axis_sandbox::landlock denied /home/u/.ssh"),
    "landlock",
  );
});

test("classifyOutcome splits ok / command_error / sandbox_error / timeout / not_run", () => {
  assert.equal(
    classifyOutcome({ decision: "allow", result: { code: 0 }, sandboxHint: "none" }),
    "ok",
  );
  assert.equal(
    classifyOutcome({
      decision: "allow",
      result: { code: 1 },
      sandboxHint: "none",
    }),
    "command_error",
  );
  assert.equal(
    classifyOutcome({
      decision: "allow",
      result: { code: 1 },
      sandboxHint: "landlock",
    }),
    "sandbox_error",
  );
  assert.equal(
    classifyOutcome({
      decision: "allow",
      result: { code: 1, timedOut: true },
      sandboxHint: "none",
    }),
    "timeout",
  );
  assert.equal(classifyOutcome({ decision: "block", result: null }), "not_run");
});

test("classifyToolCall: admitted Landlock failure is allow + sandbox_error, not deny", () => {
  const d = classifyToolCall({
    admitted: true,
    result: { code: 1, timedOut: false },
    stderrRaw: "axis_sandbox::landlock denied path",
  });
  assert.equal(d.decision, "allow");
  assert.equal(d.outcome, "sandbox_error");
  assert.equal(d.block_reason, null);
  assert.notEqual(d.decision, "deny");
});

test("classifyToolCall: AXIS setup banners on stdout are command_error, not sandbox", () => {
  const d = classifyToolCall({
    admitted: true,
    result: { code: 3, timedOut: false },
    stderrRaw: "",
    stdoutRaw:
      "landlock: ABI version 8\nseccomp: prepared default-deny mode\nwork\n",
  });
  assert.equal(d.decision, "allow");
  assert.equal(d.outcome, "command_error");
  assert.equal(d.sandbox_hint, "none");
});

test("classifyToolCall: failing pytest is allow + command_error", () => {
  const d = classifyToolCall({
    admitted: true,
    result: { code: 1, timedOut: false },
    stderrRaw: "FAILED tests/test_foo.py",
  });
  assert.equal(d.decision, "allow");
  assert.equal(d.outcome, "command_error");
  assert.equal(d.block_reason, null);
});

test("classifyToolCall: timeout is allow + timeout", () => {
  const d = classifyToolCall({
    admitted: true,
    result: { code: 1, timedOut: true },
    stderrRaw: "",
  });
  assert.equal(d.decision, "allow");
  assert.equal(d.outcome, "timeout");
  assert.equal(d.block_reason, null);
});

test("classifyToolCall: audit bail is block + not_run + audit_unavailable", () => {
  const d = classifyToolCall({
    admitted: false,
    blockReason: BLOCK_REASON.audit_unavailable,
    result: null,
  });
  assert.equal(d.decision, "block");
  assert.equal(d.outcome, "not_run");
  assert.equal(d.block_reason, BLOCK_REASON.audit_unavailable);
});

test("classifyToolCall: policy and guard_unavailable use the same joint pair", () => {
  for (const reason of [BLOCK_REASON.policy, BLOCK_REASON.guard_unavailable]) {
    const d = classifyToolCall({
      admitted: false,
      blockReason: reason,
      result: null,
    });
    assert.equal(d.decision, "block");
    assert.equal(d.outcome, "not_run");
    assert.equal(d.block_reason, reason);
  }
});

test("I1 REJECTS {decision:allow, outcome:not_run}", () => {
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "allow",
        outcome: "not_run",
        block_reason: null,
      }),
    /allow ⇒ outcome ≠ not_run/,
  );
});

test("I2a REJECTS {decision:block, outcome:ok}", () => {
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "block",
        outcome: "ok",
        block_reason: BLOCK_REASON.policy,
      }),
    /block ⇔ outcome=not_run/,
  );
});

test("I2b REJECTS {decision:block, block_reason:null}", () => {
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "block",
        outcome: "not_run",
        block_reason: null,
      }),
    /block ⇔ block_reason ≠ null/,
  );
});

test("positive control: every legal pairing passes", () => {
  const legal = [
    { decision: "allow", outcome: "ok", block_reason: null },
    { decision: "allow", outcome: "command_error", block_reason: null },
    { decision: "allow", outcome: "sandbox_error", block_reason: null },
    { decision: "allow", outcome: "timeout", block_reason: null },
    { decision: "block", outcome: "not_run", block_reason: BLOCK_REASON.policy },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.audit_unavailable,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.guard_unavailable,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.lease_revoked,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.unknown_lease,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.stale_epoch,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.cross_lease_state,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.egress_refused,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.publish_mismatch,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.export_escape,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.export_symlink,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.export_too_many,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.writer_lease_revoked,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.writer_ancestor_revoked,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.writer_walk_truncated,
    },
    {
      decision: "block",
      outcome: "not_run",
      block_reason: BLOCK_REASON.writer_lease_stale_epoch,
    },
  ];
  for (const row of legal) {
    assert.doesNotThrow(() => assertJointDisposition(row), JSON.stringify(row));
  }
});

test("joint invariant REJECTS the old mixed field decision=error", () => {
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "error",
        outcome: "sandbox_error",
        block_reason: null,
      }),
    /decision must be allow\|block/,
  );
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "deny",
        outcome: "not_run",
        block_reason: BLOCK_REASON.policy,
      }),
    /decision must be allow\|block/,
  );
});

test("joint invariant: allow ⇒ block_reason=null", () => {
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "allow",
        outcome: "ok",
        block_reason: BLOCK_REASON.audit_unavailable,
      }),
    /allow ⇒ block_reason=null/,
  );
});

test("joint invariant: block ⇔ not_run (sandbox_error is not a block)", () => {
  assert.throws(
    () =>
      assertJointDisposition({
        decision: "block",
        outcome: "sandbox_error",
        block_reason: BLOCK_REASON.policy,
      }),
    /block ⇔ outcome=not_run/,
  );
});
