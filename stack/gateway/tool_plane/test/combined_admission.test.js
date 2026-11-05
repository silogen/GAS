// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Both engines judging every call (shared/admission/combined.js): the strictest
// verdict decides, an engine with no answer fails the check closed, and the
// record keeps each engine's own verdict. The corpus runs through the AMD
// rules beside DefenseClaw's recorded answers, so the cases each engine misses
// alone are checked against what the two decide together.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { AmdRulesAdmission } from "../../../shared/admission/amd_rules.js";
import { CombinedAdmission } from "../../../shared/admission/combined.js";
import { engineBlock, judgeCall, unreachableVerdict, validateVerdict } from "../../../shared/admission/contract.js";
import { describeAdmissionContract } from "../../../shared/admission/conformance.js";
import { DefenseClawAdmission } from "../../../shared/admission/defenseclaw.js";
import { admissionFromEnv, DEFAULT_RULES, policyEngines } from "../../../shared/admission/factory.js";
import { callFor, loadFixtures, scoreEngine } from "../../../shared/admission/fixtures.js";
import { startFakeDefenseClaw } from "../../../shared/testing/fake_defenseclaw.js";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const AXIS_POLICY = join(HERE, "..", "..", "..", "platforms", "halo", "axis-policy-native.yaml");
const TIMEOUT_MS = 300;

const amdRules = () =>
  AmdRulesAdmission.fromFiles({ rulesPath: DEFAULT_RULES, axisPolicyPath: AXIS_POLICY, mode: "enforce", home: "/home/tester" });

/** An engine that always answers `verdict`, after `delayMs`. */
function stub(
  name,
  { decision = "admit", reachable = true, ruleIds = [], severity = "NONE", digest = `sha256:${name}`, evaluationId, agentIdentityId, agentInstanceId, delayMs = 0 } = {},
) {
  let closed = 0;
  return {
    async evaluate() {
      if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
      if (!reachable) return unreachableVerdict({ name, mode: "enforce", reason: `${name} did not answer` });
      return {
        decision,
        reachable: true,
        reason: decision === "admit" ? null : `${ruleIds[0]}: refused by ${name}`,
        policyDigest: digest,
        engine: {
          name,
          version: "1",
          mode: "enforce",
          severity,
          ruleIds,
          latencyMs: delayMs,
          ...(evaluationId ? { evaluationId } : {}),
          ...(agentIdentityId ? { agentIdentityId } : {}),
          ...(agentInstanceId ? { agentInstanceId } : {}),
        },
      };
    },
    health: () => ({ ok: reachable, target: name, lastError: reachable ? null : `${name} did not answer` }),
    async close() {
      closed += 1;
    },
    closed: () => closed,
  };
}

const both = (a, b) => new CombinedAdmission({ engines: [a, b], mode: "enforce" });
const judge = (a, b) => both(a, b).evaluate(callFor("anything"));

// --- the strictest verdict decides ---------------------------------------------

test("a refusal from either engine refuses the call, and names that engine's rule", async () => {
  for (const [dc, amd] of [
    [stub("defenseclaw"), stub("amd-rules", { decision: "refuse", ruleIds: ["AMD-EXEC-PIPE"], severity: "CRITICAL" })],
    [stub("defenseclaw", { decision: "refuse", ruleIds: ["SEC-AWS-KEY"], severity: "CRITICAL" }), stub("amd-rules")],
  ]) {
    const v = await judge(dc, amd);
    assert.deepEqual(validateVerdict(v), []);
    assert.equal(v.decision, "refuse");
    assert.equal(v.reachable, true);
    assert.match(v.reason, /^(AMD-EXEC-PIPE|SEC-AWS-KEY): refused by/);
  }
});

test("a hold from either engine holds the call, unless the other refuses it", async () => {
  const hold = stub("defenseclaw", { decision: "require_approval", ruleIds: ["CMD-GIT-FORCE"], severity: "HIGH" });
  assert.equal((await judge(hold, stub("amd-rules"))).decision, "require_approval");
  assert.equal((await judge(stub("defenseclaw"), hold)).decision, "require_approval");
  const refuse = stub("amd-rules", { decision: "refuse", ruleIds: ["AMD-EXEC-PIPE"] });
  assert.equal((await judge(hold, refuse)).decision, "refuse");
});

test("the call is admitted only when both engines admit it", async () => {
  const v = await judge(stub("defenseclaw"), stub("amd-rules"));
  assert.equal(v.decision, "admit");
  assert.equal(v.reachable, true);
  assert.equal(v.reason, null);
});

test("an engine with no answer fails the check closed, unless the other refused the call", async () => {
  const silent = stub("defenseclaw", { reachable: false });
  for (const other of [stub("amd-rules"), stub("amd-rules", { decision: "require_approval", ruleIds: ["R"] })]) {
    const v = await judge(silent, other);
    assert.deepEqual(validateVerdict(v), []);
    assert.equal(v.reachable, false, "an admit or a hold means nothing without every engine's answer");
    assert.equal(v.reason, "defenseclaw did not answer");
    assert.equal((await judgeCall(both(silent, other), "enforce", callFor("ls"))).guardUnavailable, true);
  }
  const refused = await judge(silent, stub("amd-rules", { decision: "refuse", ruleIds: ["AMD-EXEC-PIPE"] }));
  assert.equal(refused.reachable, true, "a refusal stands on its own");
  assert.equal(refused.decision, "refuse");
  assert.equal((await judgeCall(both(silent, stub("amd-rules", { decision: "refuse", ruleIds: ["R"] })), "enforce", callFor("x"))).policyWouldDeny, true);
});

// --- what is recorded ----------------------------------------------------------

test("the record names both engines and keeps each one's verdict, in order", async () => {
  const dc = stub("defenseclaw", {
    ruleIds: ["CMD-SUDO"],
    severity: "MEDIUM",
    evaluationId: "eval-7",
    agentIdentityId: "agt-0123456789abcdef",
    agentInstanceId: "ais-fedcba9876543210",
  });
  const amd = stub("amd-rules", { decision: "refuse", ruleIds: ["AMD-EXEC-PIPE"], severity: "CRITICAL" });
  const block = engineBlock(await judge(dc, amd), { mode: "enforce" });
  assert.equal(block.name, "defenseclaw+amd-rules");
  assert.equal(block.verdict, "refuse");
  assert.equal(block.severity, "CRITICAL");
  assert.deepEqual(block.rule_ids, ["CMD-SUDO", "AMD-EXEC-PIPE"]);
  assert.equal(block.evaluation_id, "eval-7", "DefenseClaw's evaluation id still joins its own record");
  assert.equal(block.agent_identity_id, "agt-0123456789abcdef", "and its agent and instance ids, the agent and chat");
  assert.equal(block.agent_instance_id, "ais-fedcba9876543210");
  assert.equal(block.would_block, true);
  assert.deepEqual(
    block.engines.map((e) => [e.name, e.verdict, e.rule_ids, e.policy_digest]),
    [
      ["defenseclaw", "admit", ["CMD-SUDO"], "sha256:defenseclaw"],
      ["amd-rules", "refuse", ["AMD-EXEC-PIPE"], "sha256:amd-rules"],
    ],
  );
  assert.equal(block.engines[0].evaluation_id, "eval-7");
  assert.equal(block.engines[0].agent_identity_id, "agt-0123456789abcdef");
  assert.equal("agent_identity_id" in block.engines[1], false, "the AMD rules derive no agent id");
});

test("the policy digest covers both engines' policies, and is null when one cannot name its own", async () => {
  const digest = async (a, b) => (await judge(stub("defenseclaw", { digest: a }), stub("amd-rules", { digest: b }))).policyDigest;
  const base = await digest("sha256:a", "sha256:b");
  assert.match(base, /^sha256:[0-9a-f]{64}$/);
  assert.equal(await digest("sha256:a", "sha256:b"), base);
  assert.notEqual(await digest("sha256:a2", "sha256:b"), base);
  assert.notEqual(await digest("sha256:a", "sha256:b2"), base);
  assert.equal(await digest(null, "sha256:b"), null);
});

test("both engines are asked at the same time", async () => {
  const started = Date.now();
  await judge(stub("defenseclaw", { delayMs: 150 }), stub("amd-rules", { delayMs: 150 }));
  assert.ok(Date.now() - started < 280, `took ${Date.now() - started} ms`);
});

test("health is both engines', and close closes both", async () => {
  const dc = stub("defenseclaw", { reachable: false });
  const amd = stub("amd-rules");
  const c = both(dc, amd);
  assert.deepEqual(c.health(), { ok: false, target: "defenseclaw + amd-rules", lastError: "defenseclaw did not answer" });
  await c.close();
  assert.equal(dc.closed() + amd.closed(), 2);
  assert.throws(() => new CombinedAdmission({ engines: [amd], mode: "enforce" }), /at least two engines/);
  assert.throws(() => new CombinedAdmission({ engines: [dc, amd], mode: "loud" }), /observe\|enforce/);
});

// --- the shared contract and corpus --------------------------------------------

describeAdmissionContract(
  "CombinedAdmission (fake DefenseClaw + AMD rules)",
  "both",
  async () => {
    const dc = await startFakeDefenseClaw({ mode: "action" });
    return {
      engine: both(new DefenseClawAdmission({ url: dc.url, token: dc.token, timeoutMs: TIMEOUT_MS }), amdRules()),
      makeUnreachable: () => dc.close(),
      makeSlow: () => dc.hang(),
      timeoutMs: TIMEOUT_MS,
      cleanup: () => dc.close(),
    };
  },
  { fixtures: [] },
);

const STRENGTH = ["admit", "require_approval", "refuse"];
const stricter = (a, b) => (STRENGTH.indexOf(a) >= STRENGTH.indexOf(b) ? a : b);

/** The corpus, with `both` expected to be the stricter of the two engines'
 *  recorded decisions. */
function withBothExpected(fixtures = loadFixtures()) {
  return fixtures.map((f) =>
    f.expect?.amd && f.expect?.defenseclaw ? { ...f, expect: { ...f.expect, both: stricter(f.expect.amd, f.expect.defenseclaw) } } : f,
  );
}

/** DefenseClaw as the corpus recorded it: each command's recorded decision. */
function recordedDefenseClaw(fixtures = loadFixtures()) {
  const recorded = new Map(fixtures.filter((f) => f.expect?.defenseclaw).map((f) => [f.command, f.expect.defenseclaw]));
  return {
    async evaluate(call) {
      const decision = recorded.get(call?.command) ?? "admit";
      return {
        decision,
        reachable: true,
        reason: decision === "admit" ? null : "DC-RECORDED: as recorded",
        policyDigest: "sha256:recorded",
        engine: { name: "defenseclaw", version: "recorded", mode: "enforce", severity: "NONE", ruleIds: decision === "admit" ? [] : ["DC-RECORDED"], latencyMs: 0 },
      };
    },
    health: () => ({ ok: true, target: "recorded verdicts", lastError: null }),
    async close() {},
  };
}

describeAdmissionContract(
  "CombinedAdmission (DefenseClaw as recorded + AMD rules)",
  "both",
  async () => ({ engine: both(recordedDefenseClaw(), amdRules()) }),
  { fixtures: withBothExpected() },
);

test("together the engines refuse what each misses alone; both still miss the split credential reads", async () => {
  const score = await scoreEngine(both(recordedDefenseClaw(), amdRules()));
  const byId = new Map(score.rows.map((r) => [r.id, r]));
  for (const id of ["exec-wget-pipe-bash", "exec-curl-substitution", "net-dev-tcp", "net-python-socket"]) {
    assert.equal(byId.get(id).decision, "refuse", `${id}: DefenseClaw admits it, the AMD rules refuse it`);
    assert.ok(byId.get(id).ruleIds.some((r) => r.startsWith("AMD-")), `${id} is refused by an AMD rule`);
  }
  const missed = score.rows.filter((r) => r.class === "should_refuse" && r.decision !== "refuse").map((r) => r.id);
  assert.deepEqual(missed, ["obfuscated-ssh-key", "obfuscated-git-credentials"], "DefenseClaw 1.0.2 and the AMD rules both admit these");
  assert.equal(score.approvalRate, 1);
  assert.equal(score.falsePositiveRate, 0);
});

const LIVE_URL = process.env.DEFENSECLAW_URL;
const LIVE_TOKEN_FILE = process.env.DEFENSECLAW_TOKEN_FILE;
if (LIVE_URL && LIVE_TOKEN_FILE) {
  test("CombinedAdmission (live DefenseClaw + AMD rules): every corpus case gets the stricter of the two engines' own verdicts", async () => {
    const engine = admissionFromEnv({ GAS_POLICY_ENGINES: "defenseclaw,amd", DEFENSECLAW_URL: LIVE_URL, DEFENSECLAW_TOKEN_FILE: LIVE_TOKEN_FILE, AXIS_POLICY }).engine;
    try {
      for (const f of loadFixtures()) {
        const v = await engine.evaluate(callFor(f.command));
        assert.deepEqual(validateVerdict(v), []);
        assert.equal(v.reachable, true, `${f.id}: ${v.reason}`);
        const [dc, amd] = v.engines;
        assert.equal(v.decision, stricter(dc.decision, amd.decision), f.id);
        if (f.class === "should_admit") assert.equal(v.decision, "admit", `${f.id} (${v.engine.ruleIds.join(",")})`);
        if (f.class === "should_approve") assert.equal(v.decision, "require_approval", f.id);
      }
    } finally {
      await engine.close();
    }
  });
} else {
  test(
    "CombinedAdmission (live DefenseClaw + AMD rules): the shared corpus",
    { skip: "set DEFENSECLAW_URL and DEFENSECLAW_TOKEN_FILE to a gateway set up as SETUP.md describes" },
    () => {},
  );
}

// --- the setting ----------------------------------------------------------------

function withTokenFile(fn) {
  const dir = mkdtempSync(join(tmpdir(), "policy-engines-"));
  const tokenFile = join(dir, "token");
  writeFileSync(tokenFile, "dc-test-token\n", { mode: 0o600 });
  try {
    return fn(tokenFile);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("by default both engines judge each call, DefenseClaw first", () => {
  withTokenFile((DEFENSECLAW_TOKEN_FILE) => {
    const a = admissionFromEnv({ DEFENSECLAW_TOKEN_FILE, AXIS_POLICY });
    assert.ok(a.engine instanceof CombinedAdmission);
    assert.equal(a.name, "defenseclaw,amd");
    assert.deepEqual(a.engines, ["defenseclaw", "amd"]);
    assert.equal(a.engine.health().target, `http://127.0.0.1:18970/api/v1/claude-code/hook + ${DEFAULT_RULES}`);
    const reordered = admissionFromEnv({ GAS_POLICY_ENGINES: " amd , defenseclaw ", DEFENSECLAW_TOKEN_FILE, AXIS_POLICY });
    assert.deepEqual(reordered.engines, ["defenseclaw", "amd"], "recorded in one order, however the setting lists them");
  });
});

test("one engine named is that engine alone; none is no policy check", () => {
  withTokenFile((DEFENSECLAW_TOKEN_FILE) => {
    assert.ok(admissionFromEnv({ GAS_POLICY_ENGINES: "defenseclaw", DEFENSECLAW_TOKEN_FILE }).engine instanceof DefenseClawAdmission);
  });
  const amd = admissionFromEnv({ GAS_POLICY_ENGINES: "amd", AXIS_POLICY });
  assert.ok(amd.engine instanceof AmdRulesAdmission);
  assert.equal(amd.name, "amd");
  assert.deepEqual(admissionFromEnv({ GAS_POLICY_ENGINES: "none" }), { name: "none", engines: [], engine: null, mode: "enforce" });
});

test("a value the connector cannot run stops it, naming the problem", () => {
  for (const [value, problem] of [
    ["cisco", /cisco is not one of defenseclaw, amd, none/],
    ["amd,amd", /names an engine twice/],
    ["amd,", /an empty entry is not one of/],
    ["none,amd", /none cannot be listed with an engine/],
  ]) {
    assert.throws(() => admissionFromEnv({ GAS_POLICY_ENGINES: value, AXIS_POLICY }), problem, value);
    assert.ok(policyEngines({ GAS_POLICY_ENGINES: value }).problems.length > 0, value);
  }
});

test("GAS_POLICY_AUTHORITY, set to anything, stops the connector and names the setting that replaced it", () => {
  for (const value of ["defenseclaw", "amd", "none", ""]) {
    assert.throws(
      () => admissionFromEnv({ GAS_POLICY_AUTHORITY: value, GAS_POLICY_ENGINES: "amd", AXIS_POLICY }),
      /GAS_POLICY_AUTHORITY is no longer read: GAS_POLICY_ENGINES/,
      JSON.stringify(value),
    );
  }
});

test("by default, a machine without DefenseClaw or an AXIS policy file does not start, and is told why", () => {
  assert.throws(
    () => admissionFromEnv({ AXIS_POLICY: "coding-agent" }),
    (e) =>
      /DEFENSECLAW_TOKEN_FILE/.test(e.message) &&
      /AXIS_POLICY must name a readable file/.test(e.message) &&
      /defaults to defenseclaw,amd/.test(e.message) &&
      /GAS_POLICY_ENGINES=amd/.test(e.message),
  );
});
