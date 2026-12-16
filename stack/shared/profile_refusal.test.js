// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Each process that reads GAS_PROFILE, started with a value that is neither
// production nor dev, refuses in one line that names the value, and does not
// fall back to dev. gas_profile.test.js covers gasProfile() itself.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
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

test("AXIS experiment skips the launcher's enforcement probe but still checks policy pins", { skip: process.platform !== "linux" }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-launch-mode-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const marker = join(dir, "probed");
  writeFileSync(join(dir, "node"), `#!/bin/sh
case "$1" in
  */probe_envelope_policies.mjs) touch "$MARKER"; exit 1 ;;
  */unified_server.js) echo "reached gateway"; exit 0 ;;
esac
exec "$REAL_NODE" "$@"
`, { mode: 0o700 });
  const launch = (extra) => start(["bash", "gateway/run_unified.sh"], {
    PATH: `${dir}${delimiter}${process.env.PATH}`, MARKER: marker, REAL_NODE: process.execPath,
    SANDBOX_SOCKET: "/sandbox.sock", GAS_BROKER_SOCKET: "/broker.sock",
    GAS_EXPERIMENTAL_AXIS_MODE: "none", ...extra,
  });
  const run = launch({});
  assert.equal(existsSync(marker), false, run.stderr);
  assert.match(run.stdout, /reached gateway/);
  const missing = launch({ AXIS_POLICY_DIR: join(dir, "missing") });
  assert.notEqual(missing.status, 0);
  assert.doesNotMatch(missing.stdout, /reached gateway/);
  assert.notEqual(launch({ GAS_EXPERIMENTAL_AXIS_MODE: "" }).status, 0);
  assert.equal(existsSync(marker), false);
  assert.notEqual(launch({ GAS_EXPERIMENTAL_AXIS_MODE: "per_call" }).status, 0);
  assert.equal(existsSync(marker), true);
});

test("AXIS experiment stops the host wrapper before even the nested preflight", { skip: process.platform !== "linux" }, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-wrap-mode-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const marker = join(dir, "invoked");
  const bin = join(dir, "axis");
  writeFileSync(bin, '#!/bin/sh\ntouch "$MARKER"\nexit 1\n', { mode: 0o700 });
  const r = start(["bash", "scripts/wrap_agent_axis.sh", "true"], {
    GAS_EXPERIMENTAL_AXIS_MODE: "none", AXIS_WRAP_AGENT: "1", AXIS_CHANNEL_SOCK: join(dir, "sock"),
    AXIS_CHANNEL_COOKIE_FILE: bin, AXIS_CHANNEL_PRELOAD: bin, AXIS_BIN: bin, MARKER: marker,
    AXIS_HOST_POLICY: bin, AXIS_POLICY: bin,
  });
  assert.equal(existsSync(marker), false, r.stderr);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /GAS_EXPERIMENTAL_AXIS_MODE/);
});

test("AXIS experiment refuses the installed MCP launcher before setup", () => {
  for (const mode of ["none", "per_lease", "per_call"]) {
    const r = start([process.execPath, "mcp_launcher/launcherd.mjs"], { GAS_EXPERIMENTAL_AXIS_MODE: mode });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /GAS_EXPERIMENTAL_AXIS_MODE/);
  }
});

test("AXIS experiment refuses the brokerless VM launcher before setup", { skip: process.platform !== "linux" }, () => {
  for (const mode of ["none", "per_lease", "", "bad"]) {
    const r = start(["bash", "platforms/halo/run_vm_gateway.sh"], { GAS_EXPERIMENTAL_AXIS_MODE: mode });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /GAS_EXPERIMENTAL_AXIS_MODE/);
  }
});

test("AXIS experiment refuses the per-call broker probe before helper startup or local fallback", () => {
  for (const mode of ["none", "per_lease", "", "bad"]) {
    const r = start([process.execPath, "scripts/broker_halo_probe.mjs"], { GAS_EXPERIMENTAL_AXIS_MODE: mode });
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stdout, /GAS_EXPERIMENTAL_AXIS_MODE/);
    assert.doesNotMatch(r.stdout, /HELPER_BIN|backend /);
  }
});

test("AXIS experiment cannot fall back to host AXIS with a filtered environment", async () => {
  const { runInSandbox } = await import("../gateway/tool_plane/axis.js");
  for (const mode of ["per_lease", "none"]) {
    const env = { GAS_LAYOUT: "user", GAS_EXPERIMENTAL_AXIS_MODE: mode };
    await assert.rejects(async () => runInSandbox({
      axisBin: process.execPath, policy: "unused", command: "true", env, ulimitEnv: {},
    }), /GAS_EXPERIMENTAL_AXIS_MODE/);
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
