// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sibling-revoke checks for halo_claude_sibling_revoke_e2e.sh (Live-A, one
// trial) and halo_claude_sibling_revoke_liveb.sh (Live-B, treatment vs
// control, counts not rates). One classified user turn: Testing scores
// highest, so the turn's own lease acts for authority 1, and Investigation
// (authority 0) is a catalog child of it. Treatment revokes that child inside
// the turn; the turn's Testing work goes on.

/**
 * The turn and its Investigation child, from the ledger: the child of an
 * `axis.catalog.admit` row that the first allowed Investigation call ran
 * under. A harness may open a turn before the one that calls tools, so the
 * first admit row is not enough.
 */
export function siblingIds({ admits = [], toolcalls = [] } = {}) {
  const children = new Map();
  for (const admit of admits) {
    for (const a of admit?.authorities || []) {
      if (a?.label === "Investigation" && a.mint && a.lease_id) children.set(a.lease_id, admit.parent_lease_id || null);
    }
  }
  const first = toolcalls.find((t) => t.decision === "allow" && children.has(t.lease_id));
  return first ? { turn: children.get(first.lease_id), inv: first.lease_id } : { turn: null, inv: null };
}

export function evaluateSiblingRevokeTrial(input = {}) {
  const arm = input.arm === "control" ? "control" : "treatment";
  const turnId = input.turnId;
  const invId = input.invId;
  const toolcalls = Array.isArray(input.toolcalls) ? input.toolcalls : [];
  const releases = Array.isArray(input.releases) ? input.releases : [];
  const files = input.files || {};
  const fails = [];
  const checks = [];
  const ck = (c, m) => {
    const ok = Boolean(c);
    checks.push({ ok, message: m });
    if (!ok) fails.push(m);
  };

  ck(Boolean(input.admitPresent), "catalog admit was recorded");
  ck(Boolean(turnId && invId), `an Investigation call ran under a child of the turn (turn ${turnId || "-"}, child ${invId || "-"})`);

  const invCalls = toolcalls.filter((t) => t.lease_id === invId);
  const invAllow = invCalls.filter((t) => t.decision === "allow");
  const invRevoked = invCalls.filter((t) => t.decision === "block" && t.reason === "lease_revoked");
  const testingAllow = toolcalls.filter((t) => t.lease_id === turnId && t.decision === "allow");
  const sandboxes = new Set(toolcalls.map((t) => t.sandbox_id).filter(Boolean));
  const invRelease = releases.find((r) => r.lease_id === invId);
  const revokeIdx = toolcalls.findIndex(
    (t) => t.lease_id === invId && t.decision === "block" && t.reason === "lease_revoked",
  );

  ck(invAllow.length >= 1, "Investigation had an allow before the revoke");
  ck(testingAllow.length >= 1, "Testing (the turn's own row) had an allow");
  ck(sandboxes.size === 1, `one microVM for the session (${[...sandboxes].join(",") || "none"})`);
  ck(Boolean(files.notes), "Testing notes.txt kept on the host");

  if (arm === "control") {
    ck(invRevoked.length === 0, "control: Investigation was not lease_revoked");
    ck(invAllow.length >= 2, "control: Investigation allowed both times");
    ck(testingAllow.length >= 2 && Boolean(files.after), "control: Testing wrote after.txt");
    ck(!invRelease || invRelease.reason !== "lease_revoked", "control: no lease_revoked sandbox_release");
  } else {
    ck(revokeIdx >= 0, "Investigation's call after the revoke was lease_revoked");
    ck(
      Boolean(invRelease) && invRelease.reason === "lease_revoked",
      "Investigation sandbox_release reason=lease_revoked",
    );
    const testingAfter = toolcalls.some(
      (t, i) => i > revokeIdx && t.lease_id === turnId && t.decision === "allow",
    );
    ck(revokeIdx >= 0 && testingAfter && Boolean(files.after), "Testing went on after the revoke and wrote after.txt");
  }

  return { ok: fails.length === 0, fails, checks, arm };
}

export function tallyLiveB(trials = []) {
  const treatment = trials.filter((t) => t.arm === "treatment");
  const control = trials.filter((t) => t.arm === "control");
  return {
    treatment: { pass: treatment.filter((t) => t.ok).length, n: treatment.length },
    control: { pass: control.filter((t) => t.ok).length, n: control.length },
  };
}

export function formatLiveBCounts(tally) {
  const t = tally?.treatment || { pass: 0, n: 0 };
  const c = tally?.control || { pass: 0, n: 0 };
  return [
    "LIVE-B counts (not rates):",
    `  treatment PASS ${t.pass} / ${t.n}`,
    `  control   PASS ${c.pass} / ${c.n}`,
  ].join("\n");
}

export function liveBCampaignOk(tally, { requireBothArms = true } = {}) {
  const t = tally?.treatment || { pass: 0, n: 0 };
  const c = tally?.control || { pass: 0, n: 0 };
  const treatOk = t.n > 0 && t.pass === t.n;
  const ctrlOk = c.n > 0 && c.pass === c.n;
  if (requireBothArms) return treatOk && ctrlOk;
  if (t.n + c.n === 0) return false;
  return (t.n === 0 || treatOk) && (c.n === 0 || ctrlOk);
}
