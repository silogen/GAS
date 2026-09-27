// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// SWE-bench is one work identity: one broker-allocated root per instance
// workspace. instance_id names the task. It is not lease_id.
// Does not mint file.read / web.search. Does not set AXIS_TASK (no catalog
// children). Connector omits AXIS_LEASE_ID so the broker allocates.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const FLASK_5014 = "pallets__flask-5014";

export function defaultFlaskInstancePath() {
  return join(
    dirname(fileURLToPath(import.meta.url)),
    "..",
    "..",
    "tests",
    "agent_harness_integrations",
    "claude_code",
    "task",
    "instance.json",
  );
}

export function instanceIdOf(record) {
  const id = String(record?.instance_id || "").trim();
  if (!id) throw new Error("instance_id required");
  return id;
}

/** Env the connector may see for a SWE-bench job. Broker allocates the root. */
export function swebenchConnectorEnv({
  workspace,
  auditDb,
  session,
  user,
  tenant = "client-deskside",
} = {}) {
  const AXIS_WORKSPACE = String(workspace || "").trim();
  if (!AXIS_WORKSPACE) throw new Error("SWE-bench workspace required");
  return {
    AUDIT_DB: auditDb || "",
    AXIS_SESSION: session || "",
    AXIS_USER: user || "",
    AXIS_TENANT: tenant,
    AXIS_POLICY_SOURCE: "local-control",
    AXIS_POLICY_ID: "swebench-coding",
    AXIS_WORKSPACE,
  };
}

export function assertSwebenchOneLeaseEnv(env = {}) {
  if (env.AXIS_LEASE_ID) {
    throw new Error("SWE-bench env must not set AXIS_LEASE_ID (broker allocates)");
  }
  if (env.AXIS_TASK) {
    throw new Error("SWE-bench env must not set AXIS_TASK (one lease, not catalog children)");
  }
  if (env.AXIS_PARENT_LEASE_ID) {
    throw new Error("SWE-bench env must not set AXIS_PARENT_LEASE_ID");
  }
  const blob = JSON.stringify(env);
  if (/\bfile\.read\b/.test(blob) || /\bweb\.search\b/.test(blob)) {
    throw new Error("SWE-bench env must not mint file.read / web.search");
  }
}

export function uniqueLeaseIds(rows = []) {
  return [...new Set(rows.map((r) => r && r.lease_id).filter(Boolean))];
}
