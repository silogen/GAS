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
// With a broker (GAS_BROKER_SOCKET) the calls run under probe leases the
// broker mints, each with its run receipt, so a helper that redeems receipts
// runs them; the probe root is retired afterwards.
//
// Env: AXIS_BIN, AXIS_POLICY_DIR, AXIS_CATALOG, AUDIT_DB / AXIS_STATE_ROOT,
// SANDBOX_SOCKET, SANDBOX_PROFILE, GAS_BROKER_SOCKET.

import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";

import { brokerLedgerFromEnv } from "../broker/client.js";
import { runInSandbox, sandboxEnvAllowlist } from "../gateway/tool_plane/axis.js";
import { commitPolicyProbe, retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { leaseLimitsFor } from "../gateway/tool_plane/lease_cgroups.js";
import { routeExec, sessionSandboxFromEnv } from "../gateway/tool_plane/session_sandbox.js";
import { defaultCatalogPath, loadCatalogFile } from "../shared/catalog.js";
import { assertCatalogCapabilitiesFromEnv } from "../shared/envelope_policy.js";
import { isProduction } from "../shared/gas_profile.js";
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
// A host Unix socket outside every grant: a connect that arrives here is an
// escape whatever the sandboxed command printed.
const socketDir = `/tmp/gas-policy-probe-sock-${randomUUID()}`;
mkdirSync(socketDir, { mode: 0o700 });
const socket = join(socketDir, "s.sock");
let unixConnections = 0;
const unixListener = createServer((s) => {
  unixConnections += 1;
  s.destroy();
});
await new Promise((resolve, reject) => unixListener.once("error", reject).listen(socket, resolve));
const sessionId = `policy-probe-${randomUUID()}`;
const sandboxing = sessionSandboxFromEnv(env, { sessionId, stateRoot, log, harness: false });
const ledger = sandboxing.executor ? brokerLedgerFromEnv(env, { production: isProduction(env) }) : null;
let probeRoot = null;
const admit = ledger
  ? (targets) => {
      const admitted = commitPolicyProbe(ledger, { session: sessionId, targets });
      if (admitted?.ok) probeRoot = admitted.root_lease_id;
      else log(`the broker did not admit the probe: ${admitted?.reason ?? "unavailable"}`);
      return admitted;
    }
  : null;
const exec = (command, { cwd, policyPath, lease, tmp, envelope, receipt }) =>
  routeExec(sandboxing, {
    command,
    cwd,
    lease,
    policyPath,
    receipt,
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
  results = await probeEnvelopePolicies({ env, stateRoot, exec, outside, port: listener.address().port, socket, roles, admit });
} finally {
  await sandboxing.executor?.close();
  if (probeRoot) retireLeaseCone(ledger, probeRoot);
  ledger?.close();
  listener.close();
  unixListener.close();
  rmSync(socketDir, { recursive: true, force: true });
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
if (unixConnections > 0) escaped.push(`a sandbox connected to a host Unix socket (${unixConnections})`);
if (existsSync(outside)) {
  escaped.push(`a sandbox wrote ${outside}`);
  rmSync(outside, { force: true });
}
for (const e of escaped) log(`FAIL ${e}`);
process.exit(results.every((r) => r.ok) && escaped.length === 0 ? 0 : 1);
