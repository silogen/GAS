#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Check 6 of the native file tools plan, and check 12 in the guest: in a
// session VM, what do the view's sync point and the copy back cost on a tree
// of the budget's size? One call runs guest_cost.py as the tool user, under
// the sandbox's own policy, in the lease's directory:
//
//   a tree of 10,000 files, 200 MB (9,000 of 4 KiB, 900 of 64 KiB, 100 of
//   about 1 MiB) in 100 directories;
//   the stat walk (no hashing), and a read and hash of every file (BLAKE2b
//   and SHA-256, Python's hashlib: an upper bound on the runner's BLAKE3);
//   a full copy into a second directory (the view's refill), then the walk
//   that finds that nothing differs;
//   10 and 2,000 files changed, then the stat walk against a record taken
//   before, and those files copied (the copy back);
//   20,000 back-to-back writes of one file, and how often its change time
//   did not move.
//
// Each step's time is compared with section 10's budget. The VM runs no
// harness here, so it has more memory free than a session would.
//
//   node vm_cost.mjs --socket <helper.sock> --workspace <dir>

import { readFileSync } from "node:fs";

import { createSessionSandbox } from "../../stack/isolation_sandbox/client/isolation_sandbox.js";

const GUEST = readFileSync(new URL("./guest_cost.py", import.meta.url), "utf8");

// Section 10's budget (p95), for the tree above. Each step is timed in Python
// and, where the guest has the C tool, in C; the faster stands for the runner.
const BUDGET = [
  ["a sync point with no changes: a read and hash of every file", ["c_hash_b2_ms", "c_hash_sha256_ms", "hash_blake2b_ms", "hash_sha256_ms"], 150],
  ["the stat walk of the lease after a GAS call", ["c_stat_walk_ms", "stat_walk_again_ms"], 50],
  ["the copy back after a run that changed 10 files, walk included", ["copy_back_10_ms"], 150],
  ["the copy back after a build that changed 2,000 files, walk included", ["copy_back_2000_ms"], 2000],
  ["a turn switch whose new lease matches the view: both walked", ["refill_identical_walk_ms"], 150],
];

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: vm_cost.mjs --socket <helper.sock> --workspace <dir>");
  process.exit(2);
}
const say = (kind, text) => console.log(`  ${kind}  ${text}`);
const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `vm-cost-${process.pid}`,
  lease: { lease_id: "vm-cost-lease", campaign_id: "vm-cost", lease_epoch: 1 },
  workspaceSource: args.workspace,
});
try {
  const info = sandbox.bindInfo();
  // A call returns at most 1 MiB, and AXIS logs to the call what it refuses;
  // so the program's own output goes to files, and only its result line and
  // the end of its errors come back.
  const command = `python3 - >cost.out 2>cost.err <<'PY'\n${GUEST}\nPY\nrc=$?\ncat cost.out\ntail -c 2000 cost.err >&2\nexit $rc`;
  let r;
  try {
    r = await sandbox.exec({ command, leaseId: "vm-cost-lease", timeoutMs: 900_000 });
  } catch (error) {
    say("FAIL", `the call failed: ${error.kind ?? ""} ${error.message}`);
    process.exit(1);
  }
  const line = (r.stdout || "").split("\n").find((l) => l.startsWith("VMCOST "));
  if (r.code !== 0 || !line) {
    say("FAIL", `the guest program did not finish (exit ${r.code}): ${(r.stderr || "").slice(-300)}`);
    process.exitCode = 1;
  } else {
    const m = JSON.parse(line.slice(7));
    if (m.error) say("FAIL", `the guest program stopped: ${m.error} (what it measured before that follows)`);
    say(
      "NOTE",
      `session VM ${info.sandbox_id} (${info.backend}): ${m.nproc} vCPUs, ${m.MemTotal} MiB (${m.MemAvailable} available, no harness running), kernel ${m.kernel}, workspace ${m.workspace_fs ?? "?"}; tree ${m.files} files, ${m.mb} MB, written in ${m.generate_ms} ms`,
    );
    const v = (key) => m[key] ?? "-";
    say(
      "NOTE",
      `stat walk ${v("stat_walk_ms")} ms in Python (again ${v("stat_walk_again_ms")}), ${v("c_stat_walk_ms")} ms with du; read and hash ${v("hash_blake2b_ms")} ms BLAKE2b, ${v("hash_sha256_ms")} ms SHA-256 in Python, ${v("c_hash_b2_ms")} ms b2sum, ${v("c_hash_sha256_ms")} ms sha256sum; full refill ${v("refill_full_ms")} ms; copy back found ${v("copy_back_10_found")} and ${v("copy_back_2000_found")} changed files`,
    );
    for (const [what, keys, limit] of BUDGET) {
      const timed = keys.filter((k) => typeof m[k] === "number").map((k) => [k, m[k]]);
      if (!timed.length) {
        say("NOTE", `budget: ${what}: not measured, the program stopped first`);
        continue;
      }
      const [key, best] = timed.reduce((a, b) => (b[1] < a[1] ? b : a));
      say(best <= limit ? "PASS" : "FAIL", `budget: ${what}: ${best} ms (${key}; target ${limit} ms)`);
    }
    if (m.refill_identical_found_same === false) say("FAIL", "the walk after a full refill found the view and the lease different");
    if (m.ctime_writes) {
      say(
        "NOTE",
        `change time in the guest: ${m.ctime_unchanged} of ${m.ctime_writes} back-to-back writes left it unchanged; the smallest step was ${m.ctime_smallest_step_ms} ms`,
      );
    }
  }
} finally {
  await sandbox.close();
}
