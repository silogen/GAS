// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Each process that reads GAS_PROFILE, started with a value that is neither
// production nor dev, refuses in one line that names the value, and does not
// fall back to dev. gas_profile.test.js covers gasProfile() itself.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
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
  ["the standalone inference plane", ["gateway/inference_plane/server.js"], 2, (dir) => ({ AUDIT_DB: join(dir, "audit.db") })],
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
      if (name === "the start gate") assert.equal(r.stderr.trim().split("\n").length, 1, r.stderr);
    }
  });
}

test("the shell gates and launcher refuse an invalid profile before checking other settings", { skip: process.platform === "win32" && "the launchers use bash" }, () => {
  for (const command of [
    ["bash", "scripts/require_policy_digest.sh"],
    ["bash", "-c", "source scripts/require_policy_digest.sh && require_catalog_digest"],
    ["bash", "gateway/run_unified.sh"],
  ]) {
    for (const value of BAD) {
      const r = start(command, { GAS_PROFILE: value });
      assertRefused(r, value, 1);
      assert.equal(r.stderr.trim().split("\n").length, 1, r.stderr);
    }
  }
});

test("the production launcher gives migration advice for the configured legacy classifier", { skip: process.platform === "win32" && "the launcher uses bash" }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-launch-selector-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // Only the AXIS load probe needs an installed binary. Run the real shell
  // launcher, digest checks and gateway's startup validation.
  writeFileSync(join(dir, "node"), `#!/bin/sh
case "$1" in */probe_envelope_policies.mjs) exit 0 ;; esac
exec "$REAL_NODE" "$@"
`, { mode: 0o700 });
  const r = start(["bash", "gateway/run_unified.sh"], {
    PATH: `${dir}${delimiter}${process.env.PATH}`,
    REAL_NODE: process.execPath,
    GAS_PROFILE: "production",
    HARNESS_IN_VM: "0",
    AUDIT_DB: join(dir, "audit.db"),
    LEMON_CLASSIFY_MODE: "laya",
  });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /LEMON_CLASSIFY_MODE was renamed GAS_SELECTOR: set GAS_SELECTOR=laya instead/);
});

test("both start gates require a catalog pin for production even with whitespace padding", { skip: process.platform === "win32" && "one gate uses bash" }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-profile-pin-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const command of [
    [process.execPath, "scripts/start_gate.mjs"],
    ["bash", "-c", "source scripts/require_policy_digest.sh && require_catalog_digest"],
  ]) {
    const r = start(command, { GAS_PROFILE: " \tproduction\n", AXIS_CATALOG_DIGEST: join(dir, "missing.digest") });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, /profile=production/);
    assert.match(r.stderr, /catalog pin missing/);
    assert.doesNotMatch(r.stderr, /is not a profile/);
  }
});
