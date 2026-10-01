// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// arms.mjs — the execution paths compared by replay.mjs and probe.mjs.
// Each arm runs one session; start/exec/stop take a ctx holding the
// session's state root and id. exec(command, ctx, lease) runs a call for one
// lease of the session, in that lease's host directory (or its copy).
//
//   bare_host_axis            runInSandbox(): host `axis run` per call, in the
//                             lease's host directory (the gateway default).
//   container_exec            one rootless podman container per session (no
//                             network, the VM's memory size, state root
//                             bind-mounted); every call is `podman exec … axis
//                             run`, the usual docker pattern.
//   session_container         SessionSandboxExecutor against a helper with the
//                             oci backend (runc): the product's container path.
//   session_microvm           SessionSandboxExecutor: one Firecracker VM per
//                             session, each lease in its own directory, AXIS per
//                             call inside under the policy sent with it (cold boot).
//   session_microvm_snapshot  the same, helper restoring from a snapshot template.
//
// Every arm runs a call under the same policy file (opts.axisPolicy). The
// container_exec image is built from guest/Containerfile --target guest.

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { runInSandbox } from "../../stack/gateway/tool_plane/axis.js";
import { SessionSandboxExecutor } from "../../stack/gateway/tool_plane/session_sandbox.js";

export const ARMS = [
  "bare_host_axis",
  "container_exec",
  "session_container",
  "session_microvm",
  "session_microvm_snapshot",
];
const GUEST_WORK = "/work/session";
const GUEST_POLICY = "/run/axis-policy.yaml";

function podman(argv) {
  return new Promise((resolve) =>
    execFile("podman", argv, { maxBuffer: 16 << 20 }, (error, stdout, stderr) =>
      resolve({ code: error ? (typeof error.code === "number" ? error.code : 1) : 0, stdout, stderr }),
    ),
  );
}

/**
 * @param {string} arm
 * @param {{ socket?: string, image?: string, memMib?: number, axisBin?: string, axisPolicy: string }} opts
 */
export function openArm(arm, opts) {
  if (!ARMS.includes(arm)) throw new Error(`unknown arm ${arm}`);
  if (arm.startsWith("session_")) {
    if (!opts.socket) throw new Error(`${arm} needs a helper socket`);
    return {
      // The lease's directory inside the VM, where its calls run.
      work: (ctx, lease) => `${GUEST_WORK}/${lease.lease_id}`,
      start: async (ctx) => {
        ctx.executor = new SessionSandboxExecutor({ socketPath: opts.socket, sessionId: ctx.sessionId, stateRoot: ctx.root });
        return Boolean(await ctx.executor.warm());
      },
      exec: (command, ctx, lease) =>
        ctx.executor.exec({ command, workspace: path.join(ctx.root, lease.lease_id), lease, policyPath: opts.axisPolicy, env: {} }),
      stop: (ctx) => ctx.executor?.close(),
    };
  }
  if (arm === "bare_host_axis") {
    return {
      work: (ctx, lease) => path.join(ctx.root, lease.lease_id),
      start: async () => true,
      exec: (command, ctx, lease) => {
        const cwd = path.join(ctx.root, lease.lease_id);
        const tmp = path.join(cwd, "tmp");
        return runInSandbox({ axisBin: opts.axisBin, policy: opts.axisPolicy, command, cwd,
          env: { ...process.env, TMPDIR: tmp, TMP: tmp, TEMP: tmp } });
      },
      stop: async () => {},
    };
  }
  if (!opts.image) throw new Error(`${arm} needs an image`);
  // container_exec: the session's state root bind-mounted, the policy
  // bind-mounted read-only, every call `podman exec … axis run` in the lease's
  // directory.
  return {
    work: (ctx, lease) => `${GUEST_WORK}/${lease.lease_id}`,
    start: async (ctx) => {
      const started = await podman(["run", "-d", "--rm", "--network", "none", "--memory", `${opts.memMib || 1024}m`,
        "--userns", "keep-id:uid=10001,gid=10001", "-v", `${ctx.root}:${GUEST_WORK}`,
        "-v", `${fs.realpathSync(opts.axisPolicy)}:${GUEST_POLICY}:ro`, opts.image, "sleep", "infinity"]);
      ctx.container = started.stdout.trim();
      return started.code === 0;
    },
    exec: (command, ctx, lease) =>
      podman(["exec", "-e", "HOME=/tmp", "-e", "TMPDIR=/tmp", "-w", `${GUEST_WORK}/${lease.lease_id}`, ctx.container,
        "axis", "run", "--policy", GUEST_POLICY, "--", "bash", "-c", command]),
    stop: async (ctx) => {
      if (ctx.container) await podman(["rm", "-f", "-t", "0", ctx.container]);
    },
  };
}
