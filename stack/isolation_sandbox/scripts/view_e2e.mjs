#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The view in a session VM: a harness started with it works at /work/project
// on the view drive, with the leases covered, and nothing it writes there
// runs; a tool call at the stable path still sees its own lease there; a
// helper without the view drive refuses such a start.
//
//   node view_e2e.mjs --socket <helper.sock> [--plain-socket <helper.sock>] --workspace <dir>
//
// --socket is a helper with "view_drive": true; --plain-socket, if given, one
// without it. --workspace is a scratch tree; its L1 is imported as a lease.
// One PASS or FAIL line per check, and "view_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox, SandboxError } from "../client/isolation_sandbox.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_e2e.mjs --socket <helper.sock> [--plain-socket <helper.sock>] --workspace <dir>");
  process.exit(2);
}
const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};

const PROBE = ["/usr/local/bin/axis-channel", "harness-probe"];
const ENV = {
  ANTHROPIC_BASE_URL: "http://127.0.0.1:13400",
  HOME: "/home/harness",
  CLAUDE_CONFIG_DIR: "/home/harness/.claude",
  PATH: "/harness/bin:/usr/local/bin:/usr/bin:/bin",
};
// One waited probe as the harness; its stdout, and the start's result.
const probe = async (sandbox, probeArgs, { view = true, cwd } = {}) => {
  const r = await sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, cwd, wait: true, timeoutMs: 15_000, view });
  return { out: (r.stdout ?? "").trim(), r };
};
// `<check>\t<result>` lines, by check.
const checks = (out) => Object.fromEntries(out.split("\n").map((line) => line.split("\t")).filter((pair) => pair.length === 2));
const refusedWith = async (start) => {
  try {
    await start();
    return null;
  } catch (error) {
    return error instanceof SandboxError ? error : null;
  }
};

fs.rmSync(path.join(args.workspace, "L1"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L1", "src"), { recursive: true });
fs.writeFileSync(path.join(args.workspace, "L1", "which.txt"), "L1\n");

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-${process.pid}`,
  lease: { lease_id: "view", campaign_id: "view", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
try {
  await sandbox.importPath("L1");

  const first = await probe(sandbox, ["view"]);
  const seen = checks(first.out);
  check("a harness with the view starts at /work/project", seen.cwd === "/work/project", first.out);
  check("its TMPDIR is /tmp, not the view", seen.TMPDIR === "/tmp", first.out);
  check("the view is empty at first: no lease and no lost+found", seen["names in /work/project"] === "-", first.out);
  const mount = seen["mount at /work/project"] ?? "";
  check(
    "the project path is the view drive, nosuid, nodev and noexec",
    mount.startsWith("ext4 ") && ["nosuid", "nodev", "noexec"].every((flag) => mount.split(/[ ,]/).includes(flag)),
    mount,
  );
  check("the leases are out of its sight", seen["names in /work/session"] === "-", first.out);
  check("they are covered by an empty read-only tmpfs", /^tmpfs ro\b/.test(seen["mount at /work/session"] ?? ""), seen["mount at /work/session"]);
  check("it cannot write where the leases are", seen["write in /work/session"] && seen["write in /work/session"] !== "written", first.out);
  check("it writes in the view", seen["write in /work/project"] === "written", first.out);
  const mapped = seen["map a copy of itself executable in /work/project"] ?? "";
  check("a copy of itself in the view does not map executable", /^E[A-Z]+$/.test(mapped), mapped);
  const exec = seen["exec a copy of itself in /work/project"] ?? "";
  check("a copy of itself in the view does not run", /^E[A-Z]+$/.test(exec) && !first.out.includes("EXECUTED"), first.out);

  await probe(sandbox, ["put", "/work/project/kept.txt", "kept"]);
  const kept = await probe(sandbox, ["cat", "/work/project/kept.txt"]);
  check("what it leaves in the view is there at its next start", kept.out === "kept", JSON.stringify(kept.r));
  const below = await probe(sandbox, ["view"], { cwd: "/work/project/src-absent" }).catch((error) => ({ error }));
  check("a cwd in the view that does not exist fails the start", Boolean(below.error) || below.r?.exit_code !== 0, JSON.stringify(below));

  await sandbox.startHarness({ argv: [...PROBE, "put", "/work/project/detached.txt", "detached"], env: ENV, view: true });
  let detached = "";
  for (let i = 0; i < 50 && detached !== "detached"; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 200));
    detached = (await probe(sandbox, ["cat", "/work/project/detached.txt"])).out;
  }
  check("a detached harness with the view works in it too", detached === "detached", detached);

  const call = await sandbox.exec({ command: "cat which.txt; ls", leaseId: "L1", cwd: "L1", stablePath: true, timeoutMs: 20_000 });
  check(
    "a tool call at the stable path sees its lease there, not the view",
    call.code === 0 && call.stdout.startsWith("L1\n") && !call.stdout.includes("kept.txt"),
    JSON.stringify(call),
  );
  const leaseFiles = await sandbox.exec({ command: "ls -A", leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
  check("nothing the harness wrote reached the lease", leaseFiles.code === 0 && !/kept|detached|harness-probe/.test(leaseFiles.stdout), leaseFiles.stdout);

  const plain = await probe(sandbox, ["view"], { view: false, cwd: "/home/harness" });
  const plainSeen = checks(plain.out);
  check(
    "a harness without the view finds /work/project empty and unmounted",
    plainSeen["names in /work/project"] === "-" && plainSeen["mount at /work/project"] === "none",
    plain.out,
  );
  check("and still cannot read the leases", plainSeen["names in /work/session"] === "EACCES", plain.out);

  const outside = await refusedWith(() =>
    sandbox.startHarness({ argv: [...PROBE, "say", "ran"], env: ENV, cwd: "/home/harness", wait: true, timeoutMs: 15_000, view: true }),
  );
  check("a harness with the view is refused a cwd outside /work/project", outside?.kind === "invalid_request", outside?.message);

  const after = await sandbox.exec({ command: "pwd", leaseId: "L1", cwd: "L1", stablePath: true, timeoutMs: 20_000 });
  check("the runner still finds /work/project empty for the next call", after.code === 0 && after.stdout.trim() === "/work/project", JSON.stringify(after));
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}

if (args["plain-socket"]) {
  const plain = await createSessionSandbox({
    socketPath: args["plain-socket"],
    sessionId: `view-plain-${process.pid}`,
    lease: { lease_id: "view", campaign_id: "view", lease_epoch: 1 },
    workspaceSource: args.workspace,
    emptyWorkspace: true,
  });
  try {
    const refused = await refusedWith(() => probe(plain, ["say", "ran"]));
    check("a helper without the view drive refuses a harness with the view", Boolean(refused) && /view/.test(refused.message), refused?.message);
    const without = await probe(plain, ["say", "ran"], { view: false, cwd: "/home/harness" });
    check("and still starts one without it", without.out === "ran", JSON.stringify(without.r));
  } catch (error) {
    check("the run without the view drive finished", false, `${error.kind ?? ""} ${error.message}`);
  } finally {
    await plain.close();
  }
} else {
  console.log("SKIP a helper without the view drive (no --plain-socket)");
}
console.log(`view_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
