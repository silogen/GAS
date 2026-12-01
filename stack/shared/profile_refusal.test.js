// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Each process that reads GAS_PROFILE, started with a value that is neither
// production nor dev, refuses in one line that names the value, and does not
// fall back to dev. gas_profile.test.js covers gasProfile() itself.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const STACK = join(dirname(fileURLToPath(import.meta.url)), "..");
const BAD = ["Production", "prod"];

function start(argv, env) {
  return spawnSync(argv[0], argv.slice(1), {
    cwd: STACK,
    env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, GAS_LAYOUT: "user", ...env },
    encoding: "utf8",
    timeout: 30_000,
  });
}

function assertRefused(r, value, status) {
  assert.notEqual(r.signal, "SIGTERM", "it refused rather than starting and running until the timeout");
  assert.equal(r.status, status, r.stderr);
  assert.ok(r.stderr.includes(`GAS_PROFILE=${JSON.stringify(value)} is not a profile`), r.stderr);
  assert.doesNotMatch(r.stderr, /^\s+at /m, "a one-line refusal, not a stack trace");
  assert.doesNotMatch(r.stderr, /profile=dev/, "it did not start as dev");
}

const SERVICES = [
  ["the broker", ["broker/brokerd.mjs"], 1, (dir) => ({
    BROKER_AUDIT_DB: join(dir, "broker.db"),
    BROKER_GATEWAY_SOCKET: join(dir, "gateway.sock"),
    BROKER_HELPER_SOCKET: join(dir, "helper.sock"),
    BROKER_PROXY_SOCKET: join(dir, "proxy.sock"),
  })],
  ["the approver", ["approver/approverd.mjs"], 2, (dir) => ({
    APPROVER_GATEWAY_SOCKET: join(dir, "approver-gateway.sock"),
    APPROVER_ADMIN_SOCKET: join(dir, "approver-admin.sock"),
    APPROVER_LOG: join(dir, "decisions.jsonl"),
  })],
  ["the standalone tool plane", ["gateway/tool_plane/server.js"], 2, (dir) => ({ AUDIT_DB: join(dir, "audit.db") })],
  ["the unified gateway", ["gateway/unified_server.js"], 2, (dir) => ({ AUDIT_DB: join(dir, "audit.db") })],
  ["the start gate", ["scripts/start_gate.mjs"], 1, () => ({})],
];

for (const [name, script, status, envFor] of SERVICES) {
  test(`${name} refuses to start with a GAS_PROFILE that is neither production nor dev`, (t) => {
    const dir = mkdtempSync(join(tmpdir(), "gas-profile-refusal-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    for (const value of BAD) {
      const r = start([process.execPath, ...script], { ...envFor(dir), GAS_PROFILE: value });
      assertRefused(r, value, status);
    }
  });
}

test("the bash start gate refuses a GAS_PROFILE that is neither production nor dev", { skip: process.platform === "win32" && "the gate is bash" }, () => {
  for (const value of BAD) {
    const r = start(["bash", "-c", "source scripts/require_policy_digest.sh && require_catalog_digest"], { GAS_PROFILE: value });
    assertRefused(r, value, 1);
    assert.doesNotMatch(r.stderr, /SKIP/);
  }
});
