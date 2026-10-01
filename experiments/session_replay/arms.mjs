// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// arms.mjs — the execution paths compared by replay.mjs and probe.mjs.
// Each arm runs one session in its own environment; start/exec/stop take a
// ctx holding the session's lease and host lease workspace.
//
//   bare_host_axis          runInSandbox(): host `axis run` per call, in the
//                           host lease workspace (what the connector does today).
//   container_exec          one rootless podman container per session (no
//                           network, the VM's memory size, workspace
//                           bind-mounted); every call is `podman exec … axis
//                           run`, the usual docker pattern.
//   container_runner        the same container running sandbox-runner over a
//                           bind-mounted unix socket: the microVM's guest
//                           stack, with a container instead of a VM around it.
//   lease_microvm           LeaseSandboxPool: one Firecracker VM per lease,
//                           AXIS per call inside it (socket, cold boot).
//   lease_microvm_snapshot  the same, helper restoring from a snapshot template.
//   helper_container        LeaseSandboxPool against a helper with the oci
//                           backend (runc): the product's container path.
//
// Container arms use `image`, built from guest/Containerfile --target guest,
// so they run the guest's AXIS, policy and runner.

import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { runInSandbox } from "../../stack/axis_mcp_connector/src/axis.js";
import { LeaseSandboxPool } from "../../stack/axis_mcp_connector/src/lease_sandbox.js";

export const ARMS = [
  "bare_host_axis",
  "container_exec",
  "container_runner",
  "helper_container",
  "lease_microvm",
  "lease_microvm_snapshot",
];
const GUEST_WORK = "/work/session";
const GUEST_POLICY = "/etc/axis/policy.yaml";

function podman(argv) {
  return new Promise((resolve) =>
    execFile("podman", argv, { maxBuffer: 16 << 20 }, (error, stdout, stderr) =>
      resolve({ code: error ? (typeof error.code === "number" ? error.code : 1) : 0, stdout, stderr }),
    ),
  );
}

// Same confinement for both container arms: rootless, no network, the VM's
// memory size, host user mapped to the guest tool user so the bind-mounted
// workspace is writable.
function containerArgs(opts, ctx, extra, command) {
  return ["run", "-d", "--rm", "--network", "none", "--memory", `${opts.memMib || 1024}m`,
    "--userns", "keep-id:uid=10001,gid=10001", "-v", `${ctx.workspace}:${GUEST_WORK}`, ...extra, opts.image, ...command];
}

function lineReader(socket) {
  let buffer = "";
  const waiting = [];
  const lines = [];
  socket.setEncoding("utf8");
  socket.on("data", (chunk) => {
    buffer += chunk;
    for (let i; (i = buffer.indexOf("\n")) >= 0; ) {
      const line = buffer.slice(0, i);
      buffer = buffer.slice(i + 1);
      if (waiting.length) waiting.shift().resolve(line);
      else lines.push(line);
    }
  });
  const fail = (error) => waiting.splice(0).forEach((w) => w.reject(error || new Error("runner closed")));
  socket.on("close", () => fail());
  socket.on("error", fail);
  return () => (lines.length ? Promise.resolve(lines.shift()) : new Promise((resolve, reject) => waiting.push({ resolve, reject })));
}

async function runnerCall(ctx, request) {
  ctx.socket.write(`${JSON.stringify({ version: 1, request_id: crypto.randomUUID(), ...request })}\n`);
  return JSON.parse(await ctx.readLine());
}

/**
 * @param {string} arm
 * @param {{ socket?: string, image?: string, memMib?: number, axisBin?: string, axisPolicy?: string, sessionId: string }} opts
 */
export function openArm(arm, opts) {
  if (!ARMS.includes(arm)) throw new Error(`unknown arm ${arm}`);
  if (arm.startsWith("lease_microvm") || arm.startsWith("helper_")) {
    if (!opts.socket) throw new Error(`${arm} needs a helper socket`);
    const pool = new LeaseSandboxPool({ socketPath: opts.socket, sessionId: opts.sessionId });
    return {
      work: () => GUEST_WORK,
      start: (ctx) => pool.warm({ lease: ctx.lease, workspace: ctx.workspace }),
      exec: (command, ctx) => pool.exec({ command, workspace: ctx.workspace, lease: ctx.lease, env: {} }),
      stop: (ctx) => pool.release(ctx.lease.lease_id, { reason: "session_end" }),
      close: () => pool.closeAll(),
    };
  }
  if (arm === "bare_host_axis") {
    return {
      work: (ctx) => ctx.workspace,
      start: async () => true,
      exec: (command, ctx) => {
        const tmp = path.join(ctx.workspace, "tmp");
        return runInSandbox({ axisBin: opts.axisBin, policy: opts.axisPolicy, command, cwd: ctx.workspace,
          env: { ...process.env, TMPDIR: tmp, TMP: tmp, TEMP: tmp } });
      },
      stop: async () => {},
      close: async () => {},
    };
  }
  if (!opts.image) throw new Error(`${arm} needs an image`);
  const stop = async (ctx) => {
    if (ctx.socket) {
      await runnerCall(ctx, { operation: "shutdown" }).catch(() => {});
      ctx.socket.destroy();
    }
    if (ctx.container) await podman(["rm", "-f", "-t", "0", ctx.container]);
    if (ctx.server) ctx.server.close();
    if (ctx.sockDir) fs.rmSync(ctx.sockDir, { recursive: true, force: true });
  };
  if (arm === "container_exec") {
    return {
      work: () => GUEST_WORK,
      start: async (ctx) => {
        const started = await podman(containerArgs(opts, ctx, [], ["sleep", "infinity"]));
        ctx.container = started.stdout.trim();
        return started.code === 0;
      },
      exec: (command, ctx) =>
        podman(["exec", "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp", "-w", GUEST_WORK, ctx.container,
          "axis", "run", "--policy", GUEST_POLICY, "--", "bash", "-c", command]),
      stop,
      close: async () => {},
    };
  }
  return {
    work: () => GUEST_WORK,
    // The runner dials a socket on a bind-mounted host dir, reads its token
    // from there and says hello, as in the VM over vsock.
    start: async (ctx) => {
      ctx.sockDir = fs.mkdtempSync(path.join(os.tmpdir(), "rr-"));
      const token = crypto.randomBytes(16).toString("hex");
      fs.writeFileSync(path.join(ctx.sockDir, "token"), `${token}\n`, { mode: 0o600 });
      const server = net.createServer();
      const accepted = new Promise((resolve) => server.once("connection", resolve));
      await new Promise((resolve) => server.listen(path.join(ctx.sockDir, "r.sock"), resolve));
      ctx.server = server;
      const started = await podman(
        containerArgs(opts, ctx, ["--user", "0", "-v", `${ctx.sockDir}:/run/host`,
          "-e", "SANDBOX_RUNNER_TRANSPORT=unix:/run/host/r.sock", "-e", "SANDBOX_RUNNER_TOKEN_FILE=/run/host/token",
          "-e", "SANDBOX_RUNNER_TOOL_USER=10001:10001", "-e", "SANDBOX_RUNNER_CANARY=/var/lib/session-sandbox/canary"],
        ["/usr/local/bin/sandbox-runner"]),
      );
      ctx.container = started.stdout.trim();
      if (started.code !== 0) return false;
      const socket = await Promise.race([accepted, new Promise((resolve) => setTimeout(resolve, 10_000, null))]);
      if (!socket) return false;
      ctx.socket = socket;
      ctx.readLine = lineReader(socket);
      const hello = JSON.parse(await ctx.readLine());
      return hello.token === token && hello.enforcement.probed && hello.enforcement.canary_blocked;
    },
    exec: async (command, ctx) => {
      const reply = await runnerCall(ctx, { operation: "exec", argv: ["bash", "-c", command], cwd: GUEST_WORK, env: {}, timeout_ms: 120_000 });
      if (reply.status !== "executed") return { code: -1, stdout: "", stderr: JSON.stringify(reply.error) };
      return { code: reply.exit_code, stdout: reply.stdout, stderr: reply.stderr };
    },
    stop,
    close: async () => {},
  };
}
