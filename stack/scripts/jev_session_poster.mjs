// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Per-SESSION sandbox demo (the new model). ONE microVM/container per agentic
// session holds MANY leases; each lease's AXIS policy is enforced INSIDE that
// one sandbox (per-exec policy content), and the environment persists across
// leases. Contrast the per-lease model (one VM per lease, env lost each time).
//
// Proves, against a running sandbox-helper (SANDBOX_SOCKET):
//   1. One session sandbox is booted once and reused by every lease (same id).
//   2. An Investigation lease (ReadOnly) cannot write the workspace — contained.
//   3. A Testing lease (ExecuteLocal) CAN write — allowed, under the SAME sandbox.
//   4. "Revoking" the Investigation lease does NOT tear the sandbox down; the
//      Testing lease keeps running and the file it wrote is STILL THERE — the
//      environment is preserved (the whole point of per-session isolation).
//
//   SANDBOX_SOCKET=<helper.sock> AXIS_POLICY_DIR=<dir with the 3 policies> \
//     WORKSPACE=<dir> node scripts/jev_session_poster.mjs

import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { SessionSandboxManager } from "../gateway/tool_plane/session_sandbox.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const socketPath = process.env.SANDBOX_SOCKET;
const policyDir = process.env.AXIS_POLICY_DIR || join(HERE, "../platforms/halo");
const workspace = process.env.WORKSPACE || process.cwd();
if (!socketPath) {
  console.error("set SANDBOX_SOCKET to a running sandbox-helper control socket");
  process.exit(2);
}

const policy = (name) => readFileSync(join(policyDir, `axis-policy-${name}.yaml`), "utf8");
const READONLY = policy("readonly");
const EXECLOCAL = policy("execlocal");

const line = (s) => console.log(s);
const ids = new Set();

const mgr = new SessionSandboxManager({
  socketPath,
  sessionId: "jev-session-demo",
  workspaceSource: workspace,
  log: (...a) => console.error("  [sandbox]", ...a),
});

let failures = 0;
const check = (ok, label) => {
  line(`  ${ok ? "OK  " : "FAIL"} ${label}`);
  if (!ok) failures += 1;
};

line("=== Act 1: session boots ONE sandbox; Investigation lease (ReadOnly) ===");
const a = await mgr.exec({
  command: "echo tampered > secret.txt && echo WROTE",
  policyContent: READONLY,
});
ids.add(a.sandboxId);
line(`  investigation(ReadOnly) -> exit ${a.code}${a.sandboxBackend ? ` [backend=${a.sandboxBackend}]` : ""}`);
check(!/WROTE/.test(a.stdout), "ReadOnly lease: workspace write was CONTAINED by AXIS");

line("=== Act 2: Testing lease (ExecuteLocal) in the SAME session sandbox ===");
const b = await mgr.exec({
  command: "echo build-artifact > results.txt && cat results.txt",
  policyContent: EXECLOCAL,
});
ids.add(b.sandboxId);
line(`  testing(ExecuteLocal) -> exit ${b.code}, out=${JSON.stringify(b.stdout.trim())}`);
check(b.code === 0 && /build-artifact/.test(b.stdout), "ExecuteLocal lease: workspace write SUCCEEDED");
check(a.sandboxId === b.sandboxId, "both leases ran in the SAME session sandbox (one boot)");

line("=== Act 3: 'revoke' the Investigation lease -> the session sandbox SURVIVES ===");
line("  (revocation is a broker decision; the per-session sandbox is NOT torn down)");
const c = await mgr.exec({
  command: "cat results.txt && echo STILL_HERE",
  policyContent: EXECLOCAL,
});
ids.add(c.sandboxId);
check(/build-artifact/.test(c.stdout) && /STILL_HERE/.test(c.stdout),
  "the environment PERSISTED across leases (results.txt still present)");
check(c.sandboxId === a.sandboxId, "still the same session sandbox after the revoke");
check(ids.size === 1, `exactly ONE sandbox served all leases (saw ${ids.size})`);

await mgr.close();

line("");
if (failures === 0) {
  line(`SESSION SANDBOX DEMO: PASS — one ${b.sandboxBackend || "sandbox"} per session, ` +
    "per-lease AXIS enforced inside, env preserved across leases");
  process.exit(0);
} else {
  line(`SESSION SANDBOX DEMO: FAIL (${failures} checks)`);
  process.exit(1);
}
