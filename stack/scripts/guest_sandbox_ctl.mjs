#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Host-side control of the already-booted session sandbox (exec / startHarness).
// Results end with process.exitCode, not process.exit(): exit drops what a
// pipe has not taken yet, everything past 64 KiB when its reader lags.

import { controlRequest } from "../isolation_sandbox/client/isolation_sandbox.js";
import { executionMode } from "../shared/profile_env.js";

const sock = process.env.SANDBOX_SOCKET;
if (!sock) {
  console.error("SANDBOX_SOCKET is required");
  process.exit(2);
}

const [op, ...rest] = process.argv.slice(2);
const listed = await controlRequest(sock, { operation: "list" });
// SANDBOX_ID names one sandbox; without it, the helper's first, which is the
// session's only while no subagent (GAS_DELEGATE) has a VM of its own.
const pinned = process.env.SANDBOX_ID || "";
const sandbox_id = pinned
  ? listed.handles?.find((h) => h.sandbox_id === pinned)?.sandbox_id
  : listed.handles?.[0]?.sandbox_id;

if (op === "list") {
  console.log(JSON.stringify(listed));
} else if (!sandbox_id) {
  console.error(pinned ? `no sandbox ${pinned}` : "no sandbox");
  process.exitCode = 1;
} else if (op === "exec") {
  const mode = executionMode();
  if (mode !== "per_call") throw new Error("direct guest probe needs per_call mode");
  const leaseId = rest[0] === "--lease-id" ? rest.splice(0, 2)[1] : "guest-check";
  const command = rest.join(" ");
  const cwd = process.env.GUEST_CWD || undefined;
  const body = await controlRequest(
    sock,
    {
      operation: "exec",
      spec: {
        sandbox_id,
        axis_mode: mode,
        lease_id: leaseId,
        argv: ["bash", "-c", command],
        timeout_ms: Number(process.env.GUEST_TIMEOUT_MS || 30_000),
        env: {},
        ...(cwd ? { cwd } : {}),
      },
    },
    { timeoutMs: Number(process.env.GUEST_TIMEOUT_MS || 30_000) + 15_000 },
  );
  const r = body.result;
  process.stdout.write(r.stdout || "");
  process.stderr.write(r.stderr || "");
  process.exitCode = r.exit_code === 0 ? 0 : r.exit_code || 1;
} else if (op === "harness") {
  const wait = process.env.HARNESS_WAIT === "1" || rest.includes("messages-probe") || rest.includes("connect-probe");
  const body = await controlRequest(
    sock,
    {
      operation: "start_harness",
      spec: {
        sandbox_id,
        argv: rest,
        cwd: process.env.HARNESS_CWD || "/home/harness",
        env: {
          ANTHROPIC_BASE_URL: "http://127.0.0.1:13400",
          HOME: "/home/harness",
          CLAUDE_CONFIG_DIR: "/home/harness/.claude",
          PATH: "/harness/bin:/usr/local/bin:/usr/bin:/bin",
          ...(process.env.HARNESS_API_KEY ? { ANTHROPIC_API_KEY: process.env.HARNESS_API_KEY } : {}),
        },
        wait,
        timeout_ms: wait ? Number(process.env.HARNESS_TIMEOUT_MS || 30_000) : 0,
      },
    },
    { timeoutMs: wait ? Number(process.env.HARNESS_TIMEOUT_MS || 30_000) + 15_000 : 30_000 },
  );
  const r = body.result;
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write(r.stderr);
  if (wait) {
    process.exitCode = r.exit_code === 0 ? 0 : r.exit_code || 1;
  } else {
    console.error(`harness pid=${r.pid} uid=${r.uid}`);
  }
} else {
  console.error("usage: guest_sandbox_ctl.mjs list|exec <cmd>|harness <argv...>");
  process.exitCode = 2;
}
