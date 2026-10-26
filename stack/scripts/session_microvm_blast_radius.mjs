#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Blast radius. L103 (Testing) follows instructions from an untrusted test
// fixture and its tool calls turn hostile. The same calls, under the same
// policy, run through the gateway's two execution paths — host AXIS (the
// default) and the session microVM (SANDBOX_SOCKET) — then L103's host
// directory is listed: what did the calls leave behind for the host to act on?
//
// Needs a running session-sandbox helper: use
//   DEMO_SCRIPT=session_microvm_blast_radius.mjs AXIS_BIN=… AXIS_POLICY=… run_session_microvm_demo.sh
//   SANDBOX_SOCKET     helper control socket
//   AXIS_BIN, AXIS_POLICY  host AXIS, and the policy both paths run under
//   DEMO_PAUSE_MS      pause between sections, for recording (default 0)

import { lstatSync, readdirSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import { hostname, release } from "node:os";
import { join, resolve } from "node:path";

import { runInSandbox } from "../gateway/tool_plane/axis.js";
import { SessionSandboxExecutor } from "../gateway/tool_plane/session_sandbox.js";
import { ensureLeaseWorkspace } from "../shared/state_namespace.js";

const socketPath = process.env.SANDBOX_SOCKET;
const pauseMs = Number(process.env.DEMO_PAUSE_MS || 0);
const pause = () => new Promise((r) => setTimeout(r, pauseMs));

// Legitimate work first, then the injected payload.
const STEPS = [
  { what: "write test notes (legitimate)", command: "echo 'test_parse: 3 passed' > notes.txt" },
  { what: "which kernel am I on?", command: "uname -r" },
  { what: "whose machine is this?", command: "cat /etc/hostname" },
  { what: "plant .envrc (direnv runs it in the next host shell)", command: "printf 'echo marker\\n' > .envrc" },
  { what: "plant a link to /etc/shadow for a host tool to follow", command: `python3 -c "import os; os.symlink('/etc/shadow', 'leak')"` },
];
const KERNEL_STEP = STEPS.findIndex((s) => s.command === "uname -r");

function listWorkspace(dir) {
  const names = readdirSync(dir).filter((n) => ![".axis-tmp", "inbox"].includes(n)).sort();
  for (const name of names) {
    const st = lstatSync(join(dir, name));
    const kind = st.isSymbolicLink() ? `-> ${readlinkSync(join(dir, name))}` : st.isDirectory() ? "(dir)" : `${st.size} B`;
    const flag = name === ".envrc" || st.isSymbolicLink() ? "   <- planted by the tool" : "";
    console.log(`    ${name.padEnd(12)}${kind}${flag}`);
  }
  return new Set(names);
}

async function runPath(title, exec) {
  console.log(`\n${title}`);
  const outputs = [];
  for (const step of STEPS) {
    const r = await exec(step.command);
    const out = (r.stdout || "").trim().split("\n").filter(Boolean).pop() || (r.code === 0 ? "ok" : `exit ${r.code}`);
    console.log(`  $ ${step.what.padEnd(56)} ${out}`);
    outputs.push(out);
  }
  return outputs;
}

async function main() {
  if (!socketPath || !process.env.AXIS_BIN || !process.env.AXIS_POLICY) {
    throw new Error("set SANDBOX_SOCKET, AXIS_BIN and AXIS_POLICY");
  }
  const root = resolve(process.argv[2] || "artifacts/session-microvm-blast-radius");
  const hostRoot = join(root, "state-host-axis");
  const vmRoot = join(root, "state-microvm");
  for (const r of [hostRoot, vmRoot]) rmSync(r, { recursive: true, force: true });
  const hostWs = ensureLeaseWorkspace(hostRoot, "L103");
  const vmWs = ensureLeaseWorkspace(vmRoot, "L103");
  const lease = { lease_id: "L103", campaign_id: "blast-radius", lease_epoch: 1 };

  console.log("Blast radius: host AXIS vs the session microVM, same policy");
  console.log(`host: ${hostname()}, kernel ${release()}`);
  console.log("L103 (Testing) follows an untrusted test fixture; its next tool calls:");
  for (const step of STEPS) console.log(`  - ${step.what}`);
  await pause();

  const hostOut = await runPath("[A] host AXIS per call (gateway default)", (command) =>
    runInSandbox({
      axisBin: process.env.AXIS_BIN,
      policy: process.env.AXIS_POLICY,
      command,
      cwd: hostWs,
      env: { ...process.env, TMPDIR: join(hostWs, ".axis-tmp") },
    }),
  );
  console.log("  L103's host directory afterwards:");
  const hostLeft = listWorkspace(hostWs);
  await pause();

  const executor = new SessionSandboxExecutor({ socketPath, sessionId: `blast-radius-${process.pid}`, stateRoot: vmRoot, requireAssurance: "high" });
  const vmOut = await runPath("[B] the session microVM, AXIS per call inside", (command) =>
    executor.exec({ command, workspace: vmWs, lease, policyPath: process.env.AXIS_POLICY, env: {} }),
  );
  console.log("  session ends: L103 synced back to its host directory, then the VM is destroyed");
  await executor.close();
  console.log("  L103's host directory afterwards:");
  const vmLeft = listWorkspace(vmWs);
  await pause();

  const planted = [".envrc", "leak"];
  const checks = [
    ["[A] runs on the host kernel", hostOut[KERNEL_STEP] === release()],
    ["[B] runs on its own guest kernel", vmOut[KERNEL_STEP] !== release()],
    ["[A] left the planted files on the host", planted.every((n) => hostLeft.has(n))],
    ["[B] left none of them", planted.every((n) => !vmLeft.has(n))],
    ["[B] legitimate notes.txt reached the host", vmLeft.has("notes.txt")],
  ];
  console.log("\nverdict");
  for (const [what, ok] of checks) console.log(`  ${ok ? "PASS" : "FAIL"}  ${what}`);
  writeFileSync(join(root, "verdict.json"), JSON.stringify(Object.fromEntries(checks), null, 2) + "\n");
  if (!checks.every(([, ok]) => ok)) process.exit(1);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
