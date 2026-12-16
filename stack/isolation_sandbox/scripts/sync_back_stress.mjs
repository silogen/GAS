#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Round trips of a large lease directory through a session sandbox: import it,
// then each round change a file in the sandbox and sync it back, and check
// that the host tree is the sandbox's, byte for byte. A transport that
// duplicates or drops part of the stream fails here even when every archive
// still extracts.
//
//   node sync_back_stress.mjs --socket <helper.sock> --root <dir in workspace_roots>
//       [--tree-bin <sandbox-helper>] [--rounds 10] [--big-mib 5] [--files 3000]

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox } from "../client/isolation_sandbox.js";

const argv = process.argv.slice(2);
const arg = (name, fallback = null) => {
  const i = argv.indexOf(name);
  return i === -1 ? fallback : argv[i + 1];
};
const socketPath = arg("--socket");
const rootArg = arg("--root");
const treeBin = arg("--tree-bin");
const rounds = Number(arg("--rounds", 10));
const bigMib = Number(arg("--big-mib", 5));
const smallFiles = Number(arg("--files", 3000));
if (!socketPath || !rootArg) {
  console.error("usage: sync_back_stress.mjs --socket <helper.sock> --root <dir> [--tree-bin <bin>] [--rounds N] [--big-mib N] [--files N]");
  process.exit(2);
}

const root = fs.mkdtempSync(path.join(rootArg, "sync-stress-"));
const lease = path.join(root, "L1");
fs.mkdirSync(path.join(lease, "many"), { recursive: true });
// One long line, as in a minified bundle or a data file.
fs.writeFileSync(path.join(lease, "big.txt"), "A".repeat(bigMib * 1024 * 1024));
for (let i = 0; i < smallFiles; i += 1) {
  fs.writeFileSync(path.join(lease, "many", `f${String(i).padStart(5, "0")}.txt`), `small file ${i}\n`);
}

/** The same digest as `find . -type f | sort | xargs sha256sum | sha256sum` in the guest. */
function treeDigest(dir) {
  const files = [];
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(child);
      else if (entry.isFile()) files.push(`./${child}`);
    }
  };
  walk("");
  files.sort((a, b) => (Buffer.from(a) < Buffer.from(b) ? -1 : Buffer.from(a) > Buffer.from(b) ? 1 : 0));
  const listing = files
    .map((rel) => `${createHash("sha256").update(fs.readFileSync(path.join(dir, rel))).digest("hex")}  ${rel}\n`)
    .join("");
  return createHash("sha256").update(listing).digest("hex");
}

const GUEST_DIGEST = "find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1";

const failures = [];
const sandbox = await createSessionSandbox({
  socketPath,
  sessionId: "sync-back-stress",
  workspaceSource: root,
  emptyWorkspace: true,
  treeBin,
});
try {
  const imported = await sandbox.importPath("L1");
  const guest = await sandbox.exec({ command: GUEST_DIGEST, leaseId: "L1", cwd: "L1", timeoutMs: 120_000 });
  const host = treeDigest(lease);
  if (guest.code !== 0 || guest.stdout.trim() !== host) {
    failures.push(`import: the sandbox's tree is ${guest.stdout.trim() || guest.stderr.trim()}, the host's ${host}`);
  }
  console.log(`import: ${imported.files ?? "?"} files, ${bigMib} MiB in one file`);
  for (let round = 1; round <= rounds; round += 1) {
    const changed = await sandbox.exec({
      leaseId: "L1",
      command: `echo round ${round} >> big.txt && echo ${round} > many/f00000.txt && ${GUEST_DIGEST}`,
      cwd: "L1",
      timeoutMs: 120_000,
    });
    const want = changed.stdout.trim();
    const started = Date.now();
    let error = null;
    let retries = [];
    try {
      await sandbox.releaseLease("L1");
      retries = (await sandbox.syncBack({ path: "L1" }))?.retries ?? [];
    } catch (e) {
      error = e;
    }
    const got = error ? null : treeDigest(lease);
    const ok = changed.code === 0 && !error && got === want;
    const again = retries.length ? ` after ${retries.length} re-export(s): ${retries.map((r) => r.error).join("; ")}` : "";
    console.log(`round ${round}: ${ok ? "PASS" : "FAIL"} ${Date.now() - started} ms${again}${error ? ` ${error.message}` : ""}`);
    if (!ok) failures.push(`round ${round}: ${error ? error.message : `host ${got}, sandbox ${want}`}`);
  }
} finally {
  await sandbox.close().catch((e) => failures.push(`close: ${e.message}`));
  fs.rmSync(root, { recursive: true, force: true });
}

if (failures.length) {
  for (const failure of failures) console.error(`FAIL  ${failure}`);
  console.error(`sync-back stress: ${failures.length} failed`);
  process.exit(1);
}
console.log(`sync-back stress: ${rounds} rounds ok`);
