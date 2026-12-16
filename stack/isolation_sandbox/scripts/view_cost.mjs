#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the view's operations cost in a session VM, on a lease of --files
// files and --mib MiB written on the host and imported, as a turn's lease is:
// a turn switch to a lease the view already holds, and to a new lease
// imported with the same files; a sync point with no change, and with ten
// changed files committed (scan and apply); a copy back after a call that
// changed nothing, ten files, and 2,000 files. Each is measured --n times,
// alone and then beside a harness holding --hold MiB. Times are the
// runner's own, in the guest.
//
//   node view_cost.mjs --socket <helper.sock> --workspace <dir> [--files 10000] [--mib 200] [--hold 400] [--n 10]
//
// --socket is a helper with "view_drive": true. Prints one "COST" line per
// measurement, PASS or FAIL for whether the run finished, and
// "view_cost: PASS" at the end. The budget's targets are reported, not
// enforced.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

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
// The guest policy, sent as the lease's: an apply always names one.
const POLICY = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../guest/axis-policy.yaml"), "utf8");

const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};
const pct = (values, p) => {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
};
const cost = (step, values, target, extra = "") =>
  console.log(
    `COST ${step}: p50 ${pct(values, 50)} ms, p95 ${pct(values, 95)} ms over ${values.length}` +
      (target ? ` (target ${target} ms: ${pct(values, 95) <= target ? "within" : "over"})` : "") +
      extra,
  );
const name = (n) => `d${String(Math.floor(n / 100)).padStart(3, "0")}/f${String(n % 100).padStart(3, "0")}`;

const per = Math.floor((MIB * 1024 * 1024) / FILES);
for (const lease of ["L1", "L2", "L3"]) fs.rmSync(path.join(args.workspace, lease), { recursive: true, force: true });
for (let n = 0; n < FILES; n += 1) {
  const file = path.join(args.workspace, "L1", name(n));
  if (n % 100 === 0) fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, crypto.randomBytes(per));
}
for (const lease of ["L2", "L3"]) fs.cpSync(path.join(args.workspace, "L1"), path.join(args.workspace, lease), { recursive: true });

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-cost-${process.pid}`,
  lease: { lease_id: "view-cost", campaign_id: "view-cost", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const probe = (...probeArgs) =>
  sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true });
const tool = (command) => sandbox.exec({ command, leaseId: "L1", cwd: "L1", timeoutMs: 280_000 });
const settle = () => new Promise((resolve) => setTimeout(resolve, 200));

let round = 0;
const measure = async (label) => {
  const switches = [];
  const hashed = [];
  for (let i = 0; i < N; i += 1) {
    const fill = await sandbox.viewFill({ lease: "L1" });
    switches.push(fill.duration_ms);
    hashed.push(fill.hashed);
  }
  cost(`${label}: turn switch, the lease identical to the view`, switches, 150, `; files read p50 ${pct(hashed, 50)}`);
  const quiet = [];
  for (let i = 0; i < N; i += 1) quiet.push((await sandbox.viewScan()).duration_ms);
  cost(`${label}: sync point, no change`, quiet, 150);
  const busy = [];
  const applies = [];
  const commits = [];
  for (let i = 0; i < N; i += 1) {
    for (let f = 0; f < 10; f += 1) await probe("put", `/work/project/${name(f * 100)}`, `edit ${label} ${i}`);
    const scan = await sandbox.viewScan();
    if (scan.changes.length !== 10) throw new Error(`expected 10 changes, saw ${scan.changes.length}`);
    const entries = scan.changes.map((c) => ({ path: c.path, expect: c.before?.hash ?? null, after: c.after?.hash ?? null }));
    const apply = await sandbox.viewApply({ lease: "L1", scanId: scan.scan_id, entries, policy: POLICY });
    if (apply.applied.length !== 10) throw new Error(`expected 10 applied, saw ${JSON.stringify(apply)}`);
    busy.push(scan.duration_ms);
    applies.push(apply.duration_ms);
    commits.push(scan.duration_ms + apply.duration_ms);
  }
  cost(`${label}: sync point, 10 changed files (the scan)`, busy);
  cost(`${label}: apply of those 10 files (axis-channel apply under AXIS)`, applies);
  cost(`${label}: sync point, 10 changed files, committed (scan and apply)`, commits, 250);

  const idle = [];
  for (let i = 0; i < N; i += 1) {
    await tool("true");
    idle.push((await sandbox.viewCopyBack({ lease: "L1" })).duration_ms);
  }
  cost(`${label}: copy back after a call that changed nothing (the stat walk)`, idle, 50);
  const ten = [];
  for (let i = 0; i < N; i += 1) {
    round += 1;
    await tool(`for d in 000 001 002 003 004 005 006 007 008 009; do echo r${round} > d$d/f001; done`);
    const copy = await sandbox.viewCopyBack({ lease: "L1" });
    if (copy.changes.length !== 10) throw new Error(`expected 10 copied, saw ${copy.changes.length}`);
    ten.push(copy.duration_ms);
  }
  cost(`${label}: copy back after a call that changed 10 files`, ten, 150);
  const many = [];
  const count = Math.min(2000, FILES);
  for (let i = 0; i < 3; i += 1) {
    round += 1;
    await tool(`python3 -c "
for n in range(${count}):
    open('d%03d/f%03d' % (n // 100, n % 100), 'w').write('r${round}')
"`);
    const copy = await sandbox.viewCopyBack({ lease: "L1" });
    if (copy.changes.length !== count) throw new Error(`expected ${count} copied, saw ${copy.changes.length}`);
    many.push(copy.duration_ms);
  }
  cost(`${label}: copy back after a call that changed ${count} files`, many, 2000);
  await settle();
};

/** A turn switch to `lease`, imported now with the files the view holds. */
const nextTurn = async (label, lease) => {
  const started = Date.now();
  await sandbox.importPath(lease);
  console.log(`COST ${label}: import of the next turn's lease, the same files, from the host: ${Date.now() - started} ms`);
  await settle();
  const next = await sandbox.viewFill({ lease });
  if (next.written !== 0) throw new Error(`the next turn's lease differs from the view in ${next.written} files`);
  console.log(`COST ${label}: turn switch to that lease: ${next.duration_ms} ms (target 150 ms: ${next.duration_ms <= 150 ? "within" : "over"}); files read ${next.hashed}`);
  await sandbox.viewFill({ lease: "L1" });
  await settle();
};

try {
  const started = Date.now();
  await sandbox.importPath("L1");
  console.log(`COST import of the lease (${FILES} files, ${MIB} MiB, from the host): ${Date.now() - started} ms`);
  await settle();
  const first = await sandbox.viewFill({ lease: "L1" });
  console.log(`COST first fill (${first.files} files, all written; lease files read ${first.hashed - first.written}): ${first.duration_ms} ms`);
  check("the first fill copied the whole lease", first.files === FILES && first.written === FILES, JSON.stringify({ ...first, skipped: first.skipped.length }));
  await settle();

  await nextTurn("alone", "L2");
  await measure("alone");

  // Back to the files on the host, for a next turn with the same files.
  await sandbox.importPath("L1");
  await sandbox.viewFill({ lease: "L1" });
  await settle();
  await sandbox.startHarness({ argv: [...PROBE, "hold", String(HOLD), "1800"], env: ENV, view: true });
  await new Promise((resolve) => setTimeout(resolve, 3000));
  const beside = `beside a harness holding ${HOLD} MiB`;
  await nextTurn(beside, "L3");
  await measure(beside);
  check("the measurements finished", true);
} catch (error) {
  check("the measurements finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`view_cost: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
