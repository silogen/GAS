#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// lease_bench.mjs — per-lease microVM latency, through the connector's own
// LeaseSandboxPool (../../stack/axis_mcp_connector/src/lease_sandbox.js)
// against a running sandbox-helper. Driven by lease-bench.sh.
//
// Per lease: the first `run` boots the lease's microVM and runs the command;
// the next N-1 calls reuse it; release syncs the workspace back to the host
// lease workspace and destroys the VM. Also times warm calls that must push a
// new envelope (inbox import) first, and warm calls with SANDBOX_SYNC=each.
//
//   node lease_bench.mjs --socket <helper.sock> --root <state root> \
//     [--n 50] [--leases 5] [--workload true|realistic] [--out results/lease_bench.csv]

import fs from "node:fs";
import path from "node:path";

import { LeaseSandboxPool } from "../../stack/axis_mcp_connector/src/lease_sandbox.js";
import { ensureLeaseWorkspace } from "../../stack/shared/state_namespace.js";

const args = Object.fromEntries(
  process.argv
    .slice(2)
    .reduce((pairs, value, i, all) => (i % 2 === 0 ? [...pairs, [value.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
const socketPath = args.socket;
const stateRoot = args.root;
const n = Number(args.n || 50);
const leases = Number(args.leases || 5);
const workload = args.workload || "realistic";
const out = args.out || path.join(path.dirname(new URL(import.meta.url).pathname), "results", `lease_bench_${workload}.csv`);
if (!socketPath || !stateRoot) {
  console.error("usage: lease_bench.mjs --socket <helper.sock> --root <state root> [--n 50] [--leases 5] [--workload true|realistic]");
  process.exit(2);
}
const command = { true: "true", realistic: "echo probe && grep -c . /etc/hostname" }[workload];
if (!command) {
  console.error(`unknown workload ${workload}`);
  process.exit(2);
}

const ms = (start) => Number(process.hrtime.bigint() - start) / 1e6;
const series = { first_call: [], warm_call: [], warm_call_import: [], warm_call_sync_each: [], release: [] };
let errors = 0;

async function timedExec(pool, lease, workspace) {
  const start = process.hrtime.bigint();
  const r = await pool.exec({ command, workspace, lease, env: {} });
  const took = ms(start);
  if (r.code !== 0 || (workload === "realistic" && !r.stdout.startsWith("probe"))) {
    errors += 1;
    console.error(`exit ${r.code}: ${JSON.stringify(r.stdout)} ${r.stderr}`);
  }
  if (process.env.LEASE_BENCH_DEBUG) console.error(`${took.toFixed(1)} ms ${JSON.stringify(r.stdout)} ${JSON.stringify(r.stderrRaw).slice(0, 200)}`);
  return took;
}

for (let i = 0; i < leases; i += 1) {
  const lease = { lease_id: `bench-L${process.pid}-${i}`, campaign_id: "bench", lease_epoch: 1 };
  const workspace = ensureLeaseWorkspace(stateRoot, lease.lease_id);

  const pool = new LeaseSandboxPool({ socketPath, sessionId: `bench-${process.pid}` });
  series.first_call.push(await timedExec(pool, lease, workspace));
  for (let j = 1; j < n; j += 1) series.warm_call.push(await timedExec(pool, lease, workspace));
  for (let j = 0; j < 10; j += 1) {
    fs.writeFileSync(path.join(workspace, "inbox", `env-${j}.json`), `{"seq":${j}}\n`);
    series.warm_call_import.push(await timedExec(pool, lease, workspace));
  }
  const start = process.hrtime.bigint();
  await pool.release(lease.lease_id, { reason: "bench" });
  series.release.push(ms(start));

  const eachLease = { ...lease, lease_id: `${lease.lease_id}-each` };
  const eachWorkspace = ensureLeaseWorkspace(stateRoot, eachLease.lease_id);
  const each = new LeaseSandboxPool({ socketPath, sessionId: `bench-${process.pid}`, syncEach: true });
  await timedExec(each, eachLease, eachWorkspace);
  for (let j = 0; j < 10; j += 1) series.warm_call_sync_each.push(await timedExec(each, eachLease, eachWorkspace));
  await each.release(eachLease.lease_id, { reason: "bench" });
}

const pctl = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1))];
const row = (tier, samples) => {
  const s = [...samples].sort((a, b) => a - b);
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  return [tier, pctl(s, 50), pctl(s, 95), pctl(s, 99), mean, s[0], s[s.length - 1]]
    .map((v) => (typeof v === "number" ? v.toFixed(1) : v))
    .concat([s.length, errors])
    .join(",");
};
const p50 = (samples) => pctl([...samples].sort((a, b) => a - b), 50);

const lines = ["tier,p50_ms,p95_ms,p99_ms,mean_ms,min_ms,max_ms,iters,errors"];
for (const [name, samples] of Object.entries(series)) lines.push(row(`lease_${name}`, samples));
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, lines.join("\n") + "\n");
console.log(`# lease bench workload=${workload} cmd="${command}" leases=${leases} calls/lease=${n}`);
console.log(lines.join("\n"));

// Cost per call when a lease makes K calls: boot once, K-1 warm calls,
// release once. Agent-visible excludes release (it happens at revoke /
// session end, after the last result was returned).
console.log("\n# amortised per call (p50 inputs), K calls per lease");
console.log("K,agent_visible_ms_per_call,total_ms_per_call");
for (const k of [1, 10, 50, 200]) {
  const visible = p50(series.first_call) + (k - 1) * p50(series.warm_call);
  console.log(`${k},${(visible / k).toFixed(1)},${((visible + p50(series.release)) / k).toFixed(1)}`);
}
console.log(`# CSV written to ${out}`);
if (errors) process.exit(1);
