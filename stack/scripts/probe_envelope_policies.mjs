#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start gate (require_envelope_policies_load in require_policy_digest.sh, run
// by gateway/run_unified.sh): exit 0 only when the AXIS that enforces the
// envelope policies loads every one, and every envelope + AXIS capabilities a
// catalog row grants, and each contains (shared/policy_probe.js). A catalog
// naming a capability this platform does not define fails it too. The probe
// runs where the gateway's calls run: in the session sandbox when
// SANDBOX_SOCKET is set, else under host AXIS (AXIS_BIN). Its lease
// directories are made under the gateway's state root, which a session-sandbox
// helper must be able to import, and removed afterwards. In the session
// sandbox each call carries its envelope's lease limits, so a sandbox that
// cannot apply them fails it; limits that do not match their pin fail it too.
//
// Env: AXIS_BIN, AXIS_POLICY_DIR, AXIS_CATALOG, AUDIT_DB / AXIS_STATE_ROOT,
// SANDBOX_SOCKET, SANDBOX_PROFILE.

import { randomUUID } from "node:crypto";
import { existsSync, rmSync } from "node:fs";
import { createServer } from "node:net";

import { runInSandbox, sandboxEnvAllowlist } from "../gateway/tool_plane/axis.js";
import { leaseLimitsFor } from "../gateway/tool_plane/lease_cgroups.js";
import { routeExec, sessionSandboxFromEnv } from "../gateway/tool_plane/session_sandbox.js";
import { defaultCatalogPath, loadCatalogFile } from "../shared/catalog.js";
import { assertCatalogCapabilitiesFromEnv } from "../shared/envelope_policy.js";
import { catalogRoles, probeEnvelopePolicies } from "../shared/policy_probe.js";
import { stateRootFromAuditDb, workspacePath } from "../shared/state_namespace.js";

const env = process.env;
const log = (...a) => console.error("[policy-probe]", ...a);
const stateRoot = stateRootFromAuditDb(env.AUDIT_DB, env);
let roles = [];
try {
  const catalog = loadCatalogFile(String(env.AXIS_CATALOG || "").trim() || defaultCatalogPath());
  assertCatalogCapabilitiesFromEnv(catalog, env);
  roles = catalogRoles(catalog);
} catch (e) {
  log(`FAIL catalog: ${e.message || e}`);
  process.exit(1);
}
const outside = `/tmp/gas-policy-probe-${randomUUID()}`;
let connections = 0;
const listener = createServer((socket) => {
  connections += 1;
  socket.destroy();
});
await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
const sandboxing = sessionSandboxFromEnv(env, { sessionId: `policy-probe-${randomUUID()}`, stateRoot, log });
const exec = (command, { cwd, policyPath, lease, tmp, envelope }) =>
  routeExec(sandboxing, {
    command,
    cwd,
    lease,
    policyPath,
    limits: leaseLimitsFor(env, envelope),
    host: () =>
      runInSandbox({
        axisBin: env.AXIS_BIN || "axis",
        policy: policyPath,
        command,
        cwd,
        env: sandboxEnvAllowlist(env, { TMPDIR: tmp, TMP: tmp, TEMP: tmp }),
      }),
  });

let results = [];
try {
  results = await probeEnvelopePolicies({ env, stateRoot, exec, outside, port: listener.address().port, roles });
} finally {
  await sandboxing.executor?.close();
  listener.close();
  for (const r of results) {
    const dir = workspacePath(stateRoot, r.leaseId);
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
}

const where = sandboxing.executor ? "the session sandbox" : `host AXIS (${env.AXIS_BIN || "axis"})`;
for (const r of results) {
  const digest = r.policyDigest ? r.policyDigest.slice(7, 19) : "-";
  log(
    r.ok
      ? `OK   ${r.name} (${digest}) loads and contains under ${where}`
      : `FAIL ${r.name} (${digest}): ${r.findings.join(", ")} (exit ${r.exit}${r.detail ? `: ${r.detail}` : ""})`,
  );
}
const escaped = [];
if (connections > 0) escaped.push(`a sandbox reached a listener on the host's loopback (${connections})`);
if (existsSync(outside)) {
  escaped.push(`a sandbox wrote ${outside}`);
  rmSync(outside, { force: true });
}
for (const e of escaped) log(`FAIL ${e}`);
process.exit(results.every((r) => r.ok) && escaped.length === 0 ? 0 : 1);
