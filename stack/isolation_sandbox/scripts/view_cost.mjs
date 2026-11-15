#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the view's fill and scan cost in a session VM, on a lease of --files
// files and --mib MiB: a turn switch to a lease the view already holds, a
// sync point with no change, and one with ten changed files. Each is
// measured --n times, alone and then beside a harness holding --hold MiB.
// Times are the runner's own, in the guest.
//
//   node view_cost.mjs --socket <helper.sock> --workspace <dir> [--files 10000] [--mib 200] [--hold 400] [--n 10]
//
// --socket is a helper with "view_drive": true. Prints one "COST" line per
// measurement, PASS or FAIL for whether the run finished, and
// "view_cost: PASS" at the end. The budget's targets are reported, not
// enforced.

import fs from "node:fs";
import path from "node:path";

import { createSessionSandbox } from "../client/isolation_sandbox.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_cost.mjs --socket <helper.sock> --workspace <dir> [--files N] [--mib N] [--hold N] [--n N]");
  process.exit(2);
}
const FILES = Number(args.files ?? 10_000);
const MIB = Number(args.mib ?? 200);
const HOLD = Number(args.hold ?? 400);
const N = Number(args.n ?? 10);
const PROBE = ["/usr/local/bin/axis-channel", "harness-probe"];
const ENV = { ANTHROPIC_BASE_URL: "http://127.0.0.1:13400", HOME: "/home/harness", PATH: "/usr/local/bin:/usr/bin:/bin" };

const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};
const pct = (values, p) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
};
const cost = (step, values, target) =>
  console.log(
    `COST ${step}: p50 ${pct(values, 50)} ms, p95 ${pct(values, 95)} ms over ${values.length}` +
      (target ? ` (target ${target} ms: ${pct(values, 95) <= target ? "within" : "over"})` : ""),
  );

fs.rmSync(path.join(args.workspace, "L1"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L1"), { recursive: true });
fs.writeFileSync(path.join(args.workspace, "L1", ".keep"), "");

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-cost-${process.pid}`,
  lease: { lease_id: "view-cost", campaign_id: "view-cost", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const probe = (...probeArgs) =>
  sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true });

const measure = async (label) => {
  const switches = [];
  for (let i = 0; i < N; i += 1) switches.push((await sandbox.viewFill({ lease: "L1" })).duration_ms);
  cost(`${label}: turn switch, the lease identical to the view`, switches, 150);
  const quiet = [];
  for (let i = 0; i < N; i += 1) quiet.push((await sandbox.viewScan()).duration_ms);
  cost(`${label}: sync point, no change`, quiet, 150);
  const busy = [];
  const resets = [];
  for (let i = 0; i < N; i += 1) {
    for (let f = 0; f < 10; f += 1) await probe("put", `/work/project/d${String(f).padStart(3, "0")}/f000`, `edit ${i}`);
    const scan = await sandbox.viewScan();
    if (scan.changes.length !== 10) throw new Error(`expected 10 changes, saw ${scan.changes.length}`);
    busy.push(scan.duration_ms);
    resets.push((await sandbox.viewFill({ lease: "L1" })).duration_ms);
  }
  cost(`${label}: sync point, 10 changed files`, busy, 250);
  cost(`${label}: turn switch putting back 10 files`, resets, 150);
};

try {
  await sandbox.importPath("L1");
  const per = Math.floor((MIB * 1024 * 1024) / FILES);
  const dirs = Math.ceil(FILES / 100);
  const made = await sandbox.exec({
    command: `python3 -c "
import os
n = 0
for d in range(${dirs}):
    os.makedirs('d%03d' % d, exist_ok=True)
    for f in range(100):
        if n == ${FILES}: break
        with open('d%03d/f%03d' % (d, f), 'wb') as out: out.write(os.urandom(${per}))
        n += 1
print(n)
"`,
    cwd: "L1",
    timeoutMs: 280_000,
  });
  check(`the lease holds ${FILES} files of ${per} bytes`, made.code === 0 && made.stdout.trim() === String(FILES), JSON.stringify(made).slice(0, 300));

  const first = await sandbox.viewFill({ lease: "L1" });
  console.log(`COST first fill (${first.files} files, ${Math.round(first.bytes / 1048576)} MiB, all written): ${first.duration_ms} ms`);
  check("the first fill copied the whole lease", first.files === FILES + 1 && first.written === FILES + 1, JSON.stringify({ ...first, skipped: first.skipped.length }));

  await measure("alone");

  await sandbox.startHarness({ argv: [...PROBE, "hold", String(HOLD), "1800"], env: ENV, view: true });
  await new Promise((resolve) => setTimeout(resolve, 3000));
  await measure(`beside a harness holding ${HOLD} MiB`);
  check("the measurements finished", true);
} catch (error) {
  check("the measurements finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`view_cost: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
