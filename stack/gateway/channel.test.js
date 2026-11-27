// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { statSync } from "node:fs";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  applyProductHarnessDefaults,
  envFlagOff,
  envFlagOn,
  gatewayPipe,
  harnessInVmEnabled,
  leaseChannelSock,
  resolveChannelDir,
  shareChannel,
  channelHttpSock,
} from "./unified_server.js";
import { stateRootFromAuditDb } from "../shared/state_namespace.js";
import { harnessStartReasons } from "./tool_plane/session_sandbox.js";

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

test("shareChannel: with a gid, the group may reach http.sock (dir 0710, socket 0660) and nothing else; without, the dir is the gateway's", { skip: process.platform === "win32" && "unix sockets" }, async () => {
  const root = await mkdtemp(join(tmpdir(), "gw-share-"));
  const mode = (p) => statSync(p).mode & 0o777;
  const listen = (path) => new Promise((resolve) => { const s = createServer(); s.listen(path, () => resolve(s)); });
  try {
    const gid = process.getgid();
    const shared = join(root, "shared");
    await mkdir(shared, { mode: 0o700 });
    shareChannel(shared, gid);
    assert.deepEqual([mode(shared), statSync(shared).gid], [0o710, gid]);
    const http = await listen(join(shared, "http.sock"));
    const other = await listen(join(shared, "lease.L1.sock"));
    const otherMode = mode(join(shared, "lease.L1.sock"));
    shareChannel(join(shared, "http.sock"), gid, { socket: true });
    assert.deepEqual([mode(join(shared, "http.sock")), statSync(join(shared, "http.sock")).gid], [0o660, gid]);
    assert.equal(mode(join(shared, "lease.L1.sock")), otherMode, "the other sockets keep listen's mode");
    http.close();
    other.close();

    const own = join(root, "own");
    await mkdir(own, { mode: 0o755 });
    shareChannel(own, null);
    assert.equal(mode(own), 0o700);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("channelHttpSock: http.sock in the channel dir, or AXIS_CHANNEL_HTTP_SOCK; a gid shares only a dir outside it", () => {
  const dir = "/run/gas-channel/private";
  assert.equal(channelHttpSock({}, dir), join(dir, "http.sock"));
  const pinned = { AXIS_CHANNEL_HTTP_SOCK: "/run/gas-channel/http.sock" };
  assert.equal(channelHttpSock(pinned, dir), "/run/gas-channel/http.sock");
  assert.equal(channelHttpSock({ ...pinned, GATEWAY_CHANNEL_GID: "961" }, dir), "/run/gas-channel/http.sock");
  assert.throws(() => channelHttpSock({ GATEWAY_CHANNEL_GID: "961" }, dir), /axis-channel keeps 0700/);
  assert.throws(() => channelHttpSock({ AXIS_CHANNEL_HTTP_SOCK: `${dir}/h.sock`, GATEWAY_CHANNEL_GID: "961" }, dir), /axis-channel keeps 0700/);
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

test("GATEWAY_PIPE serves the harness on Windows instead of the channel", () => {
  const pipe = "\\\\.\\pipe\\gas-gateway-alice";
  assert.equal(gatewayPipe({}, "win32"), null);
  assert.equal(gatewayPipe({ GATEWAY_PIPE: pipe }, "win32"), pipe);
  assert.throws(() => gatewayPipe({ GATEWAY_PIPE: pipe }, "linux"), /Windows'/);
  assert.throws(() => gatewayPipe({ GATEWAY_PIPE: "C:\\gas\\gw.sock" }, "win32"), /not \\\\\.\\pipe/);
  assert.throws(() => gatewayPipe({ GATEWAY_PIPE: "\\\\.\\pipe\\a/b" }, "win32"), /not \\\\\.\\pipe/);
  assert.throws(() => gatewayPipe({ GATEWAY_PIPE: pipe, GATEWAY_CHANNEL: "1" }, "win32"), /set one/);
  const env = { GATEWAY_PIPE: pipe };
  applyProductHarnessDefaults(env);
  assert.equal(env.HARNESS_IN_VM, "1");
  assert.equal(env.GATEWAY_CHANNEL, undefined);
  const base = { HARNESS_IN_VM: "1", SANDBOX_SOCKET: "\\\\.\\pipe\\gas-sandbox-alice", HARNESS_ARGV: '["/harness/bin/claude"]' };
  assert.deepEqual(harnessStartReasons({ ...base, GATEWAY_CHANNEL: "0", GATEWAY_PIPE: pipe }), []);
  assert.match(harnessStartReasons({ ...base, GATEWAY_CHANNEL: "0" }).join("; "), /needs GATEWAY_CHANNEL=1 \(GATEWAY_PIPE on Windows\)/);
});
