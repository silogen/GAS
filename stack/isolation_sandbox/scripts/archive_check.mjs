#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A session sandbox whose state tree stays on this side (treeBin, as the
// gateway runs it when the helper has its own account): import a lease
// directory as a tar, change it in the sandbox, sync it back, and check that
// the host inbox was kept.
//
//   node archive_check.mjs --socket <helper.sock> --tree-bin <sandbox-helper>

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { createSessionSandbox } from "../client/isolation_sandbox.js";

const argv = process.argv.slice(2);
const arg = (name) => {
  const i = argv.indexOf(name);
  return i === -1 ? null : argv[i + 1];
};
const socketPath = arg("--socket");
const treeBin = arg("--tree-bin");
if (!socketPath || !treeBin) {
  console.error("usage: archive_check.mjs --socket <helper.sock> --tree-bin <sandbox-helper>");
  process.exit(2);
}

const failures = [];
const check = (ok, what) => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${what}`);
  if (!ok) failures.push(what);
};

const root = fs.mkdtempSync(path.join(os.tmpdir(), "sbx-archive-state-"));
const lease = path.join(root, "L1");
fs.mkdirSync(path.join(lease, "inbox"), { recursive: true });
fs.writeFileSync(path.join(lease, "notes.txt"), "from the host\n");
fs.writeFileSync(path.join(lease, "inbox", "envelope"), "host delivery\n");
const read = (p) => fs.readFileSync(path.join(lease, p), "utf8");

const sandbox = await createSessionSandbox({
  socketPath,
  sessionId: "archive-check",
  workspaceSource: root,
  emptyWorkspace: true,
  treeBin,
});
try {
  const imported = await sandbox.importPath("L1");
  check(imported.files === 2, `import packed the lease here (${imported.files} files)`);
  const ran = await sandbox.exec({
    leaseId: "L1",
    command: "cat notes.txt && echo changed > notes.txt && echo new > made.txt && echo planted > inbox/envelope",
    cwd: "L1",
    timeoutMs: 20_000,
  });
  check(ran.code === 0 && ran.stdout.includes("from the host"), "the sandbox saw the imported file and changed it");
  await sandbox.releaseLease("L1");
  const synced = await sandbox.syncBack({ path: "L1", keep: ["inbox"] });
  check(synced.path === lease, `sync-back replaced ${synced.path}`);
  check(read("notes.txt") === "changed\n" && read("made.txt") === "new\n", "the sandbox's changes are on the host");
  check(read("inbox/envelope") === "host delivery\n", "the host inbox was kept");
} finally {
  await sandbox.close();
  fs.rmSync(root, { recursive: true, force: true });
}

if (failures.length) {
  console.error(`archive check: ${failures.length} failed`);
  process.exit(1);
}
console.log("archive check: ok");
