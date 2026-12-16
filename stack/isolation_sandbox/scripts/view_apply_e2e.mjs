#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The apply step in a session VM: what the harness changed in the view, as a
// scan saw it, written into the lease by the tool user under the lease's AXIS
// policy, each file checked first against the lease file it was based on.
//
//   node view_apply_e2e.mjs --socket <helper.sock> --workspace <dir>
//
// --socket is a helper with "view_drive": true. --workspace is a scratch
// tree; its L1 is imported as a lease. One PASS or FAIL line per check, and
// "view_apply_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createSessionSandbox, SandboxError } from "../client/isolation_sandbox.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_apply_e2e.mjs --socket <helper.sock> --workspace <dir>");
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
// The baked guest policy with the lease read-only, as the ReadOnly envelope
// grants it (platforms/halo/axis-policy-readonly.yaml): AXIS refuses the
// apply's writes. {tmpdir} stays writable inside it.
const baked = fs
  .readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../guest/axis-policy.yaml"), "utf8")
  .replace(/\r\n/g, "\n");
const readOnly = baked.replace('    - "{workspace}"\n', "").replace("  deny:\n", "  workspace_read_only: true\n  deny:\n");
if (readOnly === baked || readOnly.includes("{workspace}")) {
  throw new Error("the baked policy no longer has the shape the read-only one is made from");
}

fs.rmSync(path.join(args.workspace, "L1"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L1", "src"), { recursive: true });
fs.writeFileSync(path.join(args.workspace, "L1", "which.txt"), "L1\n");
fs.writeFileSync(path.join(args.workspace, "L1", "src", "main.py"), "print('lease')\n");
fs.writeFileSync(path.join(args.workspace, "L1", "run.sh"), "#!/bin/sh\n");

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-apply-${process.pid}`,
  lease: { lease_id: "view-apply", campaign_id: "view-apply", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const probe = async (...probeArgs) => {
  const r = await sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true });
  return (r.stdout ?? "").trim();
};
const tool = (command) => sandbox.exec({ command, leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
/** The scan's changes as apply entries, and its refused paths as the baseline. */
const commit = (scan) => ({
  policy: baked,
  scanId: scan.scan_id,
  entries: scan.changes.filter((c) => !c.refused).map((c) => ({ path: c.path, expect: c.before?.hash ?? null, after: c.after?.hash ?? null })),
  baseline: scan.changes.filter((c) => c.refused).map((c) => c.path),
});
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
  await sandbox.viewFill({ lease: "L1" });

  await probe("put", `${P}/which.txt`, "harness");
  await probe("mkdir", `${P}/src/new`);
  await probe("put", `${P}/src/new/deep.py`, "x = 1");
  await probe("rm", `${P}/run.sh`);
  await probe("mkdir", `${P}/.claude`);
  await probe("put", `${P}/.claude/settings.local.json`, "{}");
  const scan = await sandbox.viewScan();
  const first = commit(scan);
  const applied = await sandbox.viewApply({ lease: "L1", ...first });
  check(
    "an apply writes a modify, a create in a new directory and a delete, and takes the baseline as the view's",
    applied.applied.length === 3 && applied.conflicts.length === 0 && applied.baseline.join(",") === ".claude/settings.local.json",
    JSON.stringify(applied),
  );
  const lease = await tool("cat which.txt src/new/deep.py; test -e run.sh && echo run || echo no-run; test -e .claude && echo claude || echo no-claude; stat -c %u which.txt src/new/deep.py");
  check(
    "the lease holds them, written by the tool user, and never the baseline",
    lease.stdout.trim().split("\n").join(" ") === "harness x = 1 no-run no-claude 10001 10001",
    JSON.stringify(lease),
  );
  const clean = await sandbox.viewScan();
  check("the next scan finds nothing left", clean.changes.length === 0, JSON.stringify(clean.changes));
  await tool("true");
  const back = await sandbox.viewCopyBack({ lease: "L1" });
  check("the apply's writes are recorded: a copy back after a call that changed nothing copies nothing", back.changes.length === 0, JSON.stringify(back));

  await probe("put", `${P}/which.txt`, "first");
  const before = await sandbox.viewScan();
  await probe("put", `${P}/which.txt`, "second");
  await sandbox.viewApply({ lease: "L1", ...commit(before) });
  const afterApply = await tool("cat which.txt");
  const later = await sandbox.viewScan();
  check(
    "a write after the scan is not in the apply: it lands at the next scan",
    afterApply.stdout.trim() === "first" && later.changes.length === 1 && later.changes[0].path === "which.txt",
    JSON.stringify({ lease: afterApply.stdout, later: later.changes }),
  );
  await sandbox.viewApply({ lease: "L1", ...commit(later) });

  await probe("put", `${P}/which.txt`, "mine");
  await tool("echo theirs > which.txt");
  const stale = await sandbox.viewScan();
  const conflicted = await sandbox.viewApply({ lease: "L1", ...commit(stale) });
  check(
    "a lease file a call changed since the view's copy is a conflict, not applied",
    conflicted.applied.length === 0 && conflicted.conflicts.length === 1 && conflicted.conflicts[0].path === "which.txt",
    JSON.stringify(conflicted),
  );
  check("the view's copy is reset to the lease's", (await probe("cat", `${P}/which.txt`)) === "theirs", "");
  check("and the next scan finds nothing", (await sandbox.viewScan()).changes.length === 0, "");

  await tool(`python3 -c "import os; os.symlink('src', 'linked')"`);
  await probe("mkdir", `${P}/linked`);
  await probe("put", `${P}/linked/x.py`, "x");
  const linked = await sandbox.viewApply({ lease: "L1", ...commit(await sandbox.viewScan()) });
  const through = await tool("test -e src/x.py && echo through || echo not-through");
  check(
    "a link in the lease where the view has a directory is a conflict, and nothing goes through it",
    linked.conflicts[0]?.found === "symlink" && through.stdout.trim() === "not-through",
    JSON.stringify({ linked, through: through.stdout }),
  );
  check("and the view's file is gone, as the lease has none", (await probe("open", `${P}/linked/x.py`)) === "ENOENT", "");

  await probe("put", `${P}/which.txt`, "again");
  const older = await sandbox.viewScan();
  const newer = await sandbox.viewScan();
  const old = await refusedWith(() => sandbox.viewApply({ lease: "L1", ...commit(older) }));
  check("an apply of a scan that is not the last is refused", old?.kind === "rejected" && /not the last scan/.test(old.message), old?.message);
  const wrong = commit(newer);
  wrong.entries[0].after = `blake3:${"0".repeat(64)}`;
  const otherwise = await refusedWith(() => sandbox.viewApply({ lease: "L1", ...wrong }));
  check("an entry the scan saw otherwise is refused", otherwise?.kind === "invalid_request", otherwise?.message);

  const refused = await refusedWith(() => sandbox.viewApply({ lease: "L1", ...commit(newer), policy: readOnly }));
  check(
    "a write AXIS refuses is apply_refused, named by its path",
    refused?.kind === "rejected" && /\bapply_refused: which\.txt: (open|write|rename|chmod)/.test(refused.message),
    refused?.message,
  );
  check("and the lease is as it was", (await tool("cat which.txt")).stdout.trim() === "theirs", "");
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`view_apply_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
