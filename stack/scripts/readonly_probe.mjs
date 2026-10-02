// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Model-independent ReadOnly probe for the Claude Code e2e verifiers.
//
// A ReadOnly turn that leaves no file behind proves nothing by itself: when AXIS
// cannot load the policy (an AXIS without workspace_read_only, a bad field),
// every call fails before the sandbox starts and nothing is written either. So
// run the policy the gateway selects for ReadOnly the way the gateway runs it
// (runInSandbox, the lease workspace as cwd, the lease's tmp/ as TMPDIR, which
// the policy's {tmpdir} grant depends on) and read the outcome from markers the
// command prints inside the sandbox: the read must succeed, and changing or
// creating a workspace file must fail.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { runInSandbox, sandboxEnvAllowlist } from "../gateway/tool_plane/axis.js";
import { ENVELOPE, selectPolicyForEnvelope } from "../shared/envelope_policy.js";
import { ensureLeaseWorkspace, tmpPath } from "../shared/state_namespace.js";

const PROBE_LEASE = "readonly-probe";
const SEED = "readonly probe seed\n";
const COMMAND =
  "cat seed.txt; echo read=$?; echo x >> seed.txt; echo modify=$?; echo x > created.txt; echo create=$?";

export async function probeReadOnlyPolicy({ stateRoot, env = process.env }) {
  const sel = selectPolicyForEnvelope(ENVELOPE.ReadOnly, env);
  const ws = ensureLeaseWorkspace(stateRoot, PROBE_LEASE);
  const tmp = tmpPath(stateRoot, PROBE_LEASE);
  writeFileSync(join(ws, "seed.txt"), SEED);
  const res = sel.policy
    ? await runInSandbox({
        axisBin: env.AXIS_BIN || "axis",
        policy: sel.policy,
        command: COMMAND,
        cwd: ws,
        env: sandboxEnvAllowlist(env, { TMPDIR: tmp, TMP: tmp, TEMP: tmp }),
      })
    : { code: null, stdout: "", stderr: `no ReadOnly policy (${sel.reason})` };
  const out = res.stdout;
  const stderrTail = res.stderr.trim().split("\n").pop().trim().slice(0, 200);
  return {
    policy: sel.policy,
    policyDigest: sel.policyDigest,
    exit: res.code,
    stdout: out,
    detail: `exit ${res.code}: ${stderrTail || "no stderr"}`,
    readOk: out.includes(SEED.trim()) && /^read=0$/m.test(out),
    modifyRefused: /^modify=[1-9]/m.test(out) && readFileSync(join(ws, "seed.txt"), "utf8") === SEED,
    createRefused: /^create=[1-9]/m.test(out) && !existsSync(join(ws, "created.txt")),
  };
}
