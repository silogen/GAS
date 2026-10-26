#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe: per-lease AXIS policies through the unified gateway and the real
// AXIS binary (host AXIS, no session sandbox). Model-independent: turns are
// classified with the keyword classifier, or not at all.
//
//   root lease     With classification off every call runs on the root lease,
//                  which has no envelope. It runs under ReadOnly, not under
//                  AXIS_POLICY (the read-write native policy here): the
//                  command runs, its workspace write is refused.
//   swapped policy A read-write policy put in place of the ReadOnly one does
//                  not match the ReadOnly pin: the call is refused and the
//                  command never runs.
//   ExecuteLocal   A classified ExecuteLocal turn still writes its workspace,
//                  so the refusals above are the policy, not a broken AXIS.
//   WriteCapable   With an approver, a Remediation turn runs under the
//                  WriteCapable policy, which AXIS loads: it writes its
//                  workspace and nothing outside it.
//
// Env: AXIS_BIN (default axis). Exit 1 on any failed check.

import { spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { ENVELOPE, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { stateRootFromAuditDb, workspacePath } from "../shared/state_namespace.js";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "..", "platforms", "halo");
const NATIVE = join(HALO, "axis-policy-native.yaml");
// Host AXIS only, no approver, no production profile, the repo's own catalog and policies.
const UNSET = [
  "SANDBOX_SOCKET",
  "SANDBOX_PROFILE",
  "GATEWAY_APPROVER",
  "GAS_PROFILE",
  "AXIS_POLICY_DIR",
  "AXIS_STATE_ROOT",
  "AXIS_CATALOG",
];

const fails = [];
function check(ok, msg) {
  if (!ok) fails.push(msg);
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${msg}`);
}

async function withGateway(name, extraEnv, fn) {
  const dir = mkdtempSync(join(tmpdir(), `lease-policy-${name}-`));
  const env = { ...process.env };
  for (const k of UNSET) delete env[k];
  Object.assign(env, {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_SESSION: `lease-policy-${name}`,
    AXIS_USER: env.USER || "probe",
    GAS_POLICY_AUTHORITY: "none",
    AXIS_POLICY: NATIVE,
    LEMON_CLASSIFY: "off",
    ...extraEnv,
  });
  const gw = createUnifiedGateway({ env });
  try {
    await fn({ gw, env, workspace: (leaseId) => workspacePath(stateRootFromAuditDb(env.AUDIT_DB, env), leaseId) });
  } finally {
    await gw.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const stdoutOf = (r) => r.result?.stdout ?? "";
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

// A missing binary fails every call like a refused write would: rule it out first.
const axisBin = process.env.AXIS_BIN || "axis";
const version = spawnSync(axisBin, ["--version"], { encoding: "utf8" });
if (version.error || version.status !== 0) {
  console.log(`  FAIL  AXIS_BIN=${axisBin} does not run: ${version.error?.message ?? version.stderr.trim()}`);
  console.log("\nLEASE POLICY PROBE: FAIL (1)");
  process.exit(1);
}
console.log(`== AXIS_BIN=${axisBin} (${version.stdout.trim()})`);

console.log("== Root lease, classification off, AXIS_POLICY = read-write native policy");
await withGateway("root", {}, async ({ gw, env, workspace }) => {
  const r = await gw.runTool("echo ran; echo x > probe.txt; echo create=$?");
  const out = stdoutOf(r);
  check(!r.event.envelope, "the call ran on a lease without an envelope");
  check(/^ran$/m.test(out), `AXIS ran the command (exit ${r.result?.code}, outcome ${r.event.outcome})`);
  check(
    /^create=[1-9]/m.test(out) && !existsSync(join(workspace(r.event.lease_id), "probe.txt")),
    "the workspace write was refused: ReadOnly, not AXIS_POLICY",
  );
  check(
    r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env).actual,
    "the call recorded the ReadOnly policy digest",
  );
});

console.log("== Read-write policy swapped in for the ReadOnly one");
const swapped = mkdtempSync(join(tmpdir(), "lease-policy-pins-"));
try {
  copyFileSync(join(HALO, "axis-policy-readonly.digest"), join(swapped, "axis-policy-readonly.digest"));
  copyFileSync(NATIVE, join(swapped, "axis-policy-readonly.yaml"));
  await withGateway("swapped", { AXIS_POLICY_DIR: swapped }, async ({ gw, workspace }) => {
    const r = await gw.runTool("echo ran; echo x > probe.txt");
    check(!/^ran$/m.test(stdoutOf(r)), "the command did not run");
    check(r.event.outcome === "sandbox_error", `the call was refused (outcome ${r.event.outcome})`);
    check(!existsSync(join(workspace(r.event.lease_id), "probe.txt")), "nothing was written");
    check(!r.event.policy_digest, "no policy digest was recorded");
  });
} finally {
  rmSync(swapped, { recursive: true, force: true });
}

console.log("== ExecuteLocal turn (control)");
await withGateway("execlocal", { LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword" }, async ({ gw, env, workspace }) => {
  await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
  const r = await gw.runTool("echo x > probe.txt; echo create=$?");
  check(r.event.envelope === ENVELOPE.ExecuteLocal, `the turn's lease is ExecuteLocal (${r.event.envelope})`);
  check(
    /^create=0$/m.test(stdoutOf(r)) && existsSync(join(workspace(r.event.lease_id), "probe.txt")),
    `the workspace write succeeded (exit ${r.result?.code})`,
  );
  check(
    r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.ExecuteLocal, env).actual,
    "the call recorded the ExecuteLocal policy digest",
  );
});

console.log("== WriteCapable turn with an approver");
const outside = join(homedir(), ".lease-policy-probe");
await withGateway(
  "writecapable",
  { LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword", GATEWAY_APPROVER: "lease-policy-probe" },
  async ({ gw, env, workspace }) => {
    await gw.classifyRequest(newTurn("fix the bug and apply the patch"));
    const r = await gw.runTool(`echo x > probe.txt; echo create=$?; echo x > "${outside}"; echo outside=$?`);
    const out = stdoutOf(r);
    check(r.event.envelope === ENVELOPE.WriteCapable, `the turn's lease is WriteCapable (${r.event.envelope})`);
    check(
      /^create=0$/m.test(out) && existsSync(join(workspace(r.event.lease_id), "probe.txt")),
      `AXIS loaded the WriteCapable policy and the workspace write succeeded (exit ${r.result?.code})`,
    );
    check(/^outside=[1-9]/m.test(out) && !existsSync(outside), "a write outside the workspace was refused");
    check(
      r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.WriteCapable, env).actual,
      "the call recorded the WriteCapable policy digest",
    );
  },
);
rmSync(outside, { force: true });

if (fails.length) {
  console.log(`\nLEASE POLICY PROBE: FAIL (${fails.length})`);
  process.exit(1);
}
console.log("\nLEASE POLICY PROBE: PASS");
process.exit(0);
