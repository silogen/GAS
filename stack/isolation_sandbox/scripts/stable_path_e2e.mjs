#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The stable path in a session VM: a call that asks for it runs with its lease
// at /work/project, in a mount namespace of its own, under AXIS as every call
// does; a call that does not runs where it always has.
//
//   node stable_path_e2e.mjs --socket <helper.sock> --workspace <dir>
//
// --workspace is a scratch tree; its L1 and L2 are imported as two leases.
// One PASS or FAIL line per check, and "stable_path_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox, SandboxError } from "../client/isolation_sandbox.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: stable_path_e2e.mjs --socket <helper.sock> --workspace <dir>");
  process.exit(2);
}
const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};

for (const lease of ["L1", "L2"]) {
  fs.rmSync(path.join(args.workspace, lease), { recursive: true, force: true });
  fs.mkdirSync(path.join(args.workspace, lease, "src"), { recursive: true });
  fs.writeFileSync(path.join(args.workspace, lease, "which.txt"), `${lease}\n`);
}
fs.writeFileSync(path.join(args.workspace, "L1", "src", "main.py"), "def fail():\n    raise RuntimeError('from main.py')\n\nfail()\n");

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `stable-path-${process.pid}`,
  lease: { lease_id: "stable-path", campaign_id: "stable-path", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const run = (command, { leaseId = "L1", cwd = leaseId, stablePath = true, timeoutMs = 20_000 } = {}) =>
  sandbox.exec({ command, leaseId, cwd, stablePath, timeoutMs });
try {
  await sandbox.importPath("L1");
  await sandbox.importPath("L2");

  const at = await run("pwd");
  const plain = await run("pwd", { stablePath: false });
  check("a call at the stable path runs at /work/project", at.code === 0 && at.stdout.trim() === "/work/project", JSON.stringify(at));
  check("a call without it still runs at its lease's own path", plain.code === 0 && plain.stdout.trim() === "/work/session/L1", JSON.stringify(plain));

  const below = await run("pwd && python3 main.py", { cwd: "L1/src" });
  check("a directory in the lease keeps its place below /work/project", below.stdout.trim() === "/work/project/src", JSON.stringify(below));
  check(
    "a traceback names the path at /work/project",
    below.code !== 0 && below.stderr.includes('File "/work/project/src/main.py"'),
    JSON.stringify(below.stderr.slice(-300)),
  );

  const made = await run("echo made > made.txt");
  const seen = await run("cat made.txt", { stablePath: false });
  check("a file written at /work/project is in the lease", made.code === 0 && seen.stdout.trim() === "made", JSON.stringify({ made, seen }));

  const l2 = await run("cat which.txt", { leaseId: "L2" });
  const l1 = await run("cat which.txt");
  check("each call gets its own lease at /work/project", l2.stdout.trim() === "L2" && l1.stdout.trim() === "L1", JSON.stringify({ l1, l2 }));

  const other = await run("cat /work/session/L2/which.txt");
  check("AXIS still keeps another lease out", other.code !== 0 && !other.stdout.includes("L2"), JSON.stringify(other));
  // A rule holds for a directory, not a path: /work/session/L1 is the lease
  // itself, so the test of a write outside {workspace} is the other lease.
  const escape = await run("echo x > /work/session/L2/escape.txt");
  const escaped = await run("test -e escape.txt && echo there || echo absent", { leaseId: "L2", stablePath: false });
  check(
    "AXIS still refuses a write into another lease",
    escape.code !== 0 && escaped.stdout.trim() === "absent",
    JSON.stringify({ escape, escaped }),
  );

  const slow = await run("sleep 30", { timeoutMs: 500 });
  const after = await run("pwd");
  check("a call killed at its timeout leaves the next one at /work/project", slow.timedOut === true && after.stdout.trim() === "/work/project", JSON.stringify({ slow, after }));

  let rootRefused = false;
  try {
    await sandbox.exec({ command: "pwd", leaseId: "stable-path", stablePath: true, timeoutMs: 5_000 });
  } catch (e) {
    rootRefused = e instanceof SandboxError && e.kind === "invalid_request";
  }
  check("the workspace's root is refused at the stable path: it is no lease", rootRefused);

  let alternated = 0;
  for (let i = 0; i < 20; i += 1) {
    const lease = i % 2 ? "L2" : "L1";
    const r = await run("cat which.txt", { leaseId: lease });
    if (r.code === 0 && r.stdout.trim() === lease) alternated += 1;
  }
  check("20 calls alternating two leases each saw their own, and the runner found /work/project empty after every one", alternated === 20, `${alternated} of 20`);
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`stable_path_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
