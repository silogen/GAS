#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The view's fill and scan in a session VM: a fill makes the view hold the
// lease, in place, without what GAS never syncs and without writing through
// a link the harness planted; a scan reports each change the harness made
// against the fill, by hash, and names what no native file tool makes.
//
//   node view_sync_e2e.mjs --socket <helper.sock> --workspace <dir>
//
// --socket is a helper with "view_drive": true. --workspace is a scratch
// tree; its L1 is imported as a lease. One PASS or FAIL line per check, and
// "view_sync_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox, SandboxError } from "../client/isolation_sandbox.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_sync_e2e.mjs --socket <helper.sock> --workspace <dir>");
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
const P = "/work/project";

fs.rmSync(path.join(args.workspace, "L1"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L1", "src"), { recursive: true });
fs.writeFileSync(path.join(args.workspace, "L1", "which.txt"), "L1\n");
fs.writeFileSync(path.join(args.workspace, "L1", "src", "main.py"), "print('lease')\n");
fs.writeFileSync(path.join(args.workspace, "L1", "run.sh"), "#!/bin/sh\necho run\n");
fs.rmSync(path.join(args.workspace, "L2"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L2"), { recursive: true });
fs.writeFileSync(path.join(args.workspace, "L2", "which.txt"), "L2\n");

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-sync-${process.pid}`,
  lease: { lease_id: "view-sync", campaign_id: "view-sync", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const probe = async (...probeArgs) => {
  const r = await sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true });
  return (r.stdout ?? "").trim();
};
const viewNames = async () => {
  const line = (await probe("view")).split("\n").find((l) => l.startsWith(`names in ${P}\t`)) ?? "";
  return line.split("\t")[1] ?? "";
};
const tool = (command) => sandbox.exec({ command, leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
const changed = (scan) => Object.fromEntries(scan.changes.map((c) => [c.path, c]));
const irregular = (scan) => Object.fromEntries(scan.irregular.map((i) => [i.path, i.kind]));
const refusedWith = async (call) => {
  try {
    await call();
    return null;
  } catch (error) {
    return error instanceof SandboxError ? error : null;
  }
};

try {
  await sandbox.importPath("L1");
  const planted = await tool("chmod +x run.sh && mkdir -p .vscode && echo '{}' > .vscode/settings.json && echo '{}' > .mcp.json");
  check("the lease holds a refused config and an MCP file", planted.code === 0, JSON.stringify(planted));
  // AXIS refuses coreutils ln, not python's os.symlink.
  const link = await tool(`python3 -c "import os; os.symlink('/etc/passwd', 'link')"`);
  check("a tool can make a link in its lease", link.code === 0, JSON.stringify(link.stderr));

  const fill = await sandbox.viewFill({ lease: "L1" });
  check("a fill copies the lease's files into the view", fill.files === 3 && fill.written === 3, JSON.stringify(fill));
  check(
    "and leaves out what GAS never syncs, and the link",
    [".vscode (refused)", ".mcp.json (refused)", "link (symlink)"].every((s) => fill.skipped.includes(s)),
    JSON.stringify(fill.skipped),
  );
  check("the harness sees the lease's files at /work/project", (await probe("cat", `${P}/src/main.py`)) === "print('lease')", "");
  check("and nothing else there", (await viewNames()) === "run.sh,src,which.txt", await viewNames());

  const clean = await sandbox.viewScan();
  check("a scan right after the fill finds no change", clean.changes.length === 0 && clean.irregular.length === 0 && clean.files === 3, JSON.stringify(clean));

  await probe("put", `${P}/which.txt`, "edited");
  await probe("put", `${P}/src/new.py`, "x = 1");
  await probe("rm", `${P}/run.sh`);
  await probe("chmod", "755", `${P}/src/main.py`);
  await probe("mkdir", `${P}/.claude`);
  await probe("put", `${P}/.claude/settings.local.json`, "{}");
  const edits = await sandbox.viewScan();
  const c = changed(edits);
  check("a scan reports each of the harness's changes, and only those", Object.keys(c).sort().join(",") === ".claude/settings.local.json,run.sh,src/main.py,src/new.py,which.txt", JSON.stringify(edits.changes));
  check("a modified file has its before and after", c["which.txt"]?.before && c["which.txt"]?.after && c["which.txt"].before.hash !== c["which.txt"].after.hash, JSON.stringify(c["which.txt"]));
  check(
    "each hash is BLAKE3, and the size is the bytes'",
    /^blake3:[0-9a-f]{64}$/.test(c["which.txt"]?.after?.hash ?? "") && c["which.txt"]?.after?.size === "edited\n".length,
    JSON.stringify(c["which.txt"]),
  );
  check("a created file has no before, a deleted one no after", c["src/new.py"] && !c["src/new.py"].before && c["run.sh"] && !c["run.sh"].after && c["run.sh"].before.executable === true, JSON.stringify([c["src/new.py"], c["run.sh"]]));
  check(
    "a mode change alone keeps the hash and flips the executable bit",
    c["src/main.py"]?.before.hash === c["src/main.py"]?.after.hash && c["src/main.py"]?.after.executable === true,
    JSON.stringify(c["src/main.py"]),
  );
  check("a change GAS never syncs is marked refused", c[".claude/settings.local.json"]?.refused === true && !c["which.txt"]?.refused, JSON.stringify(c[".claude/settings.local.json"]));
  check("each scan has its own id", edits.scan_id > clean.scan_id, `${clean.scan_id} then ${edits.scan_id}`);

  await probe("put", `${P}/which.txt`, "L1");
  const back = await sandbox.viewScan();
  check("a file put back as it was is no change: the hash is of the bytes", !changed(back)["which.txt"], JSON.stringify(changed(back)["which.txt"]));

  await probe("symlink", "/home/harness", `${P}/to-home`);
  await probe("symlink", "/etc/passwd", `${P}/to-file`);
  await probe("mkfifo", `${P}/pipe`);
  await probe("link", `${P}/which.txt`, `${P}/src/twin`);
  await probe("put", "/home/harness/mine.txt", "mine");
  const across = await probe("link", "/home/harness/mine.txt", `${P}/from-home`);
  check("a hard link from the harness's home into the view is refused: the view is its own drive", across === "errno 18", across);
  const started = Date.now();
  const odd = await sandbox.viewScan();
  const kinds = irregular(odd);
  check(
    "a scan names each link, FIFO and second name, and never reads through them",
    kinds["to-home"] === "symlink" && kinds["to-file"] === "symlink" && kinds.pipe === "fifo" && kinds["src/twin"] === "hardlink" && kinds["which.txt"] === "hardlink",
    JSON.stringify(odd.irregular),
  );
  check("a FIFO in the view does not stall the scan", Date.now() - started < 10_000, `${Date.now() - started} ms`);
  check("nothing under a linked directory is walked", !odd.changes.some((x) => x.path.startsWith("to-home/")), JSON.stringify(odd.changes));

  const reset = await sandbox.viewFill({ lease: "L1" });
  check("a fill resets the view to the lease", (await viewNames()) === ".claude,run.sh,src,which.txt" && reset.removed >= 5, `${await viewNames()} ${JSON.stringify(reset)}`);
  check("what GAS never syncs stays in the view", (await probe("cat", `${P}/.claude/settings.local.json`)) === "{}", "");
  const afterReset = await sandbox.viewScan();
  check(
    "after the fill the only change left is that refused file",
    afterReset.changes.length === 1 && afterReset.changes[0].path === ".claude/settings.local.json" && afterReset.irregular.length === 0,
    JSON.stringify(afterReset),
  );

  await probe("rm", `${P}/src`);
  await probe("symlink", "/home/harness", `${P}/src`);
  await sandbox.viewFill({ lease: "L1" });
  check("a fill never writes through a link the harness put where a directory was", (await probe("open", "/home/harness/main.py")) === "ENOENT", "");
  check("and puts the directory back", (await probe("cat", `${P}/src/main.py`)) === "print('lease')", "");

  const write = await tool("echo changed > which.txt");
  const refill = await sandbox.viewFill({ lease: "L1" });
  check("a tool's change to the lease reaches the view at the next fill, and only that file is written", write.code === 0 && refill.written === 1 && (await probe("cat", `${P}/which.txt`)) === "changed", JSON.stringify(refill));

  await probe("put", `${P}/only-in-view.txt`, "mine");
  // AXIS refuses coreutils mkdir -p: one level at a time.
  const ran = await tool("echo copied > which.txt && rm run.sh && mkdir build && mkdir build/out && echo obj > build/out/a.o && mkdir .idea && echo x > .idea/workspace.xml");
  const copied = await sandbox.viewCopyBack({ lease: "L1" });
  check(
    "a copy back brings a tool's changes into the view: a modify, a delete, a create in new directories",
    ran.code === 0 && copied.changes.map((c) => c.path).join(",") === "build/out/a.o,run.sh,which.txt",
    JSON.stringify({ ran: { code: ran.code, stderr: ran.stderr }, copied }),
  );
  check("and not the link the tool made", copied.skipped.includes("link (symlink)"), JSON.stringify(copied.skipped));
  check(
    "the harness sees them",
    (await probe("cat", `${P}/which.txt`)) === "copied" && (await probe("cat", `${P}/build/out/a.o`)) === "obj" && (await probe("open", `${P}/run.sh`)) === "ENOENT",
    "",
  );
  check("what GAS never syncs is not copied back", (await probe("open", `${P}/.idea/workspace.xml`)) === "ENOENT", "");
  check(
    "a copy back is never a mirror: what is only in the view stays",
    (await probe("cat", `${P}/only-in-view.txt`)) === "mine" && (await probe("cat", `${P}/.claude/settings.local.json`)) === "{}",
    "",
  );
  const afterCopy = await sandbox.viewScan();
  check(
    "what was copied back is what the view holds: a scan sees only the view's own files",
    afterCopy.changes.map((c) => c.path).sort().join(",") === ".claude/settings.local.json,only-in-view.txt",
    JSON.stringify(afterCopy.changes),
  );
  const idle = await sandbox.viewCopyBack({ lease: "L1" });
  check("a copy back after nothing changed copies nothing", idle.changes.length === 0, JSON.stringify(idle));
  await tool("printf ab > same.txt");
  await sandbox.viewCopyBack({ lease: "L1" });
  await tool("printf cd > same.txt");
  const sameSize = await sandbox.viewCopyBack({ lease: "L1" });
  check("a rewrite of the same size is copied back", sameSize.changes.length === 1 && (await probe("cat", `${P}/same.txt`)) === "cd", JSON.stringify(sameSize));
  await sandbox.importPath("L2");
  const otherLease = await refusedWith(() => sandbox.viewCopyBack({ lease: "L2" }));
  check("a copy back from a lease the view does not hold is refused", otherLease?.kind === "rejected" && /holds lease L1/.test(otherLease.message), otherLease?.message);

  for (const bad of ["", "..", "L1/src", "missing"]) {
    const refused = await refusedWith(() => sandbox.viewFill({ lease: bad }));
    check(`a fill from ${JSON.stringify(bad)} is refused`, refused?.kind === "invalid_request", refused?.message);
  }
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`view_sync_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
