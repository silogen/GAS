// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  applyProductHarnessDefaults,
  envFlagOff,
  envFlagOn,
  harnessInVmEnabled,
  leaseChannelSock,
  resolveChannelDir,
} from "./unified_server.js";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";

const here = dirname(fileURLToPath(import.meta.url));
const unified = join(here, "unified_server.js");

test("resolveChannelDir is under tmpdir unless AXIS_CHANNEL_DIR is set", () => {
  const env = { AUDIT_DB: "/var/lib/axis/audit.db" };
  const dir = resolveChannelDir(env);
  assert.equal(dir.startsWith(join(tmpdir(), "axis-channel")), true);
  assert.notEqual(dir, stateRootFromAuditDb(env.AUDIT_DB, env));
  assert.equal(resolveChannelDir({ ...env, AXIS_CHANNEL_DIR: "/tmp/pinned-ch" }), "/tmp/pinned-ch");
});

test("GATEWAY_CHANNEL=1 fails closed without axis-channel", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gw-ch-"));
  try {
    const r = spawnSync(process.execPath, [unified], {
      env: {
        ...process.env,
        HARNESS_IN_VM: "0",
        GATEWAY_CHANNEL: "1",
        AXIS_CHANNEL_BIN: join(dir, "no-such-axis-channel"),
        AUDIT_DB: join(dir, "audit.db"),
        AXIS_STATE_ROOT: join(dir, "state"),
      },
      encoding: "utf8",
      timeout: 15_000,
    });
    assert.equal(r.status, 2);
    assert.match(String(r.stderr || ""), /axis-channel binary not found/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("HARNESS_IN_VM=1 fails closed without GATEWAY_CHANNEL", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gw-hvm-"));
  try {
    const r = spawnSync(process.execPath, [unified], {
      env: {
        ...process.env,
        HARNESS_IN_VM: "1",
        GATEWAY_CHANNEL: "0",
        SANDBOX_SOCKET: join(dir, "helper.sock"),
        AUDIT_DB: join(dir, "audit.db"),
        AXIS_STATE_ROOT: join(dir, "state"),
      },
      encoding: "utf8",
      timeout: 15_000,
    });
    assert.equal(r.status, 2);
    assert.match(String(r.stderr || ""), /HARNESS_IN_VM=1 needs GATEWAY_CHANNEL=1/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("product default HARNESS_IN_VM fails closed without SANDBOX_SOCKET", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gw-hvm-default-"));
  try {
    const env = {
      ...process.env,
      AUDIT_DB: join(dir, "audit.db"),
      AXIS_STATE_ROOT: join(dir, "state"),
    };
    delete env.HARNESS_IN_VM;
    delete env.GATEWAY_CHANNEL;
    const r = spawnSync(process.execPath, [unified], {
      env,
      encoding: "utf8",
      timeout: 15_000,
    });
    assert.equal(r.status, 2);
    assert.match(String(r.stderr || ""), /HARNESS_IN_VM=1 needs SANDBOX_SOCKET/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("HARNESS_IN_VM=1 fails closed without HARNESS_ARGV, rather than start a probe", async () => {
  const dir = await mkdtemp(join(tmpdir(), "gw-hvm-argv-"));
  try {
    const env = {
      ...process.env,
      HARNESS_IN_VM: "1",
      GATEWAY_CHANNEL: "1",
      SANDBOX_SOCKET: join(dir, "helper.sock"),
      AUDIT_DB: join(dir, "audit.db"),
      AXIS_STATE_ROOT: join(dir, "state"),
    };
    delete env.HARNESS_ARGV;
    const r = spawnSync(process.execPath, [unified], { env, encoding: "utf8", timeout: 15_000 });
    assert.equal(r.status, 2);
    assert.match(String(r.stderr || ""), /needs HARNESS_ARGV/);
    assert.match(String(r.stderr || ""), /HARNESS_IN_VM=0 keeps the harness on the host/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("leaseChannelSock is per minted lease, not the session http.sock", () => {
  const dir = "/tmp/axis-channel/demo";
  assert.equal(leaseChannelSock(dir, "L103"), join(dir, "lease.L103.sock"));
  assert.equal(leaseChannelSock(dir, "L102"), join(dir, "lease.L102.sock"));
  assert.notEqual(leaseChannelSock(dir, "L103"), join(dir, "http.sock"));
});

test("envFlagOn matches wrap/channel flags", () => {
  assert.equal(envFlagOn("1"), true);
  assert.equal(envFlagOn("yes"), true);
  assert.equal(envFlagOn("0"), false);
  assert.equal(envFlagOn(""), false);
  assert.equal(envFlagOff("0"), true);
  assert.equal(envFlagOff(""), false);
  assert.equal(harnessInVmEnabled({}), true);
  assert.equal(harnessInVmEnabled({ HARNESS_IN_VM: "0" }), false);
  const env = {};
  applyProductHarnessDefaults(env);
  assert.equal(env.HARNESS_IN_VM, "1");
  assert.equal(env.GATEWAY_CHANNEL, "1");
  assert.equal(env.SANDBOX_PROFILE, "high_assurance");
});
