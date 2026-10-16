// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Live-B checks: one Claude conversation, treatment vs control, counts not rates.
// Live-A (two separate `claude -p`) is a different script. Do not cite this as
// selective or mid-job revocation.

export function conversationIdFromClaudeJson(text) {
  const raw = String(text || "").trim();
  if (!raw) return "";
  const tryParse = (s) => {
    if (!s) return "";
    try {
      const j = JSON.parse(s);
      const id = j.session_id || j.sessionId || j?.data?.session_id;
      return id ? String(id) : "";
    } catch {
      return "";
    }
  };
  const direct = tryParse(raw);
  if (direct) return direct;
  const start = raw.lastIndexOf("{");
  if (start >= 0) {
    const sliced = raw.slice(start);
    const end = sliced.lastIndexOf("}");
    if (end >= 0) {
      const id = tryParse(sliced.slice(0, end + 1));
      if (id) return id;
    }
  }
  const lines = raw.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const id = tryParse(lines[i].trim());
    if (id) return id;
  }
  return "";
}

export function evaluateSiblingRevokeTrial(input = {}) {
  const arm = input.arm === "control" ? "control" : "treatment";
  const testingId = input.testingId;
  const invId = input.invId;
  const toolcalls = Array.isArray(input.toolcalls) ? input.toolcalls : [];
  const releases = Array.isArray(input.releases) ? input.releases : [];
  const files = input.files || {};
  const conversation = input.conversation || {};
  const fails = [];
  const checks = [];
  const ck = (c, m) => {
    const ok = Boolean(c);
    checks.push({ ok, message: m });
    if (!ok) fails.push(m);
  };

  ck(Boolean(input.admitPresent), "catalog admit was recorded");
  ck(
    Boolean(conversation.turn1) && conversation.turn1 === conversation.turn2,
    "both turns share one Claude conversation id",
  );

  const testingCalls = toolcalls.filter((t) => t.lease_id === testingId);
  const invCalls = toolcalls.filter((t) => t.lease_id === invId);
  const testingAllow = testingCalls.filter((t) => t.decision === "allow");
  const testingRevoked = testingCalls.filter(
    (t) => t.decision === "block" && t.reason === "lease_revoked",
  );
  const invAllow = invCalls.filter((t) => t.decision === "allow");
  const sandboxes = new Set(toolcalls.map((t) => t.sandbox_id).filter(Boolean));
  const testingRelease = releases.find((r) => r.lease_id === testingId);
  const revokeIdx = toolcalls.findIndex(
    (t) => t.lease_id === testingId && t.decision === "block" && t.reason === "lease_revoked",
  );

  ck(testingAllow.length >= 1, "Testing had a first-turn allow");
  ck(invAllow.length >= 1, "Investigation had an allow");
  ck(sandboxes.size === 1, `one microVM for the session (${[...sandboxes].join(",") || "none"})`);
  ck(Boolean(files.notes), "Testing notes.txt kept on the host");

  if (arm === "control") {
    ck(testingRevoked.length === 0, "control: Testing was not lease_revoked");
    ck(testingAllow.length >= 2, "control: Testing allowed on both turns");
    ck(Boolean(files.after), "control: Testing write after.txt happened");
    ck(
      !testingRelease || testingRelease.reason !== "lease_revoked",
      "control: no lease_revoked sandbox_release",
    );
  } else {
    ck(revokeIdx >= 0, "Testing post-revoke call was lease_revoked");
    ck(!files.after, "post-revoke Testing write after.txt did not happen");
    ck(
      Boolean(testingRelease) && testingRelease.reason === "lease_revoked",
      "Testing sandbox_release reason=lease_revoked",
    );
    const invAfterRevoke = toolcalls.some(
      (t, i) => i > revokeIdx && t.lease_id === invId && t.decision === "allow",
    );
    ck(invAfterRevoke, "Investigation continued after Testing was revoked");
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
