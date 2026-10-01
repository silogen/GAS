#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// session_bench.mjs — per-session microVM latency, through the gateway's own
// SessionSandboxExecutor (../../stack/gateway/tool_plane/session_sandbox.js)
// against a running sandbox-helper. Driven by session-bench.sh.
//
// Per session: the first call boots the session's VM (empty workspace),
// imports the lease's directory and runs the command. Every later lease of the
// session is only imported on its first call; every call runs under the
// policy given here, sent with the call. Lease release syncs that lease's
// directory back; session close syncs the rest back and destroys the VM.
// Also times calls that must push a new envelope (inbox import) first, and
// calls with SANDBOX_SYNC=each.
//
//   node session_bench.mjs --socket <helper.sock> --root <state root> --policy <axis policy> \
//     [--sessions 5] [--leases 3] [--n 30] [--workload true|realistic] [--out results/session_bench.csv]

import fs from "node:fs";
import path from "node:path";

import { SessionSandboxExecutor } from "../../stack/gateway/tool_plane/session_sandbox.js";
import { ensureLeaseWorkspace } from "../../stack/shared/state_namespace.js";

const args = Object.fromEntries(
  process.argv
    .slice(2)
    .reduce((pairs, value, i, all) => (i % 2 === 0 ? [...pairs, [value.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
const socketPath = args.socket;
const stateRoot = args.root;
const policyPath = args.policy;
const sessions = Number(args.sessions || 5);
const leasesPerSession = Number(args.leases || 3);
const n = Number(args.n || 30);
const workload = args.workload || "realistic";
const out = args.out || path.join(path.dirname(new URL(import.meta.url).pathname), "results", `session_bench_${workload}.csv`);
if (!socketPath || !stateRoot || !policyPath) {
  console.error("usage: session_bench.mjs --socket <helper.sock> --root <state root> --policy <axis policy> [--sessions 5] [--leases 3] [--n 30]");
  process.exit(2);
}
const command = { true: "true", realistic: "echo probe && grep -c . /etc/hostname" }[workload];
if (!command) {
  console.error(`unknown workload ${workload}`);
  process.exit(2);
}

const ms = (start) => Number(process.hrtime.bigint() - start) / 1e6;
const series = {
  session_boot: [],
  lease_first_call: [],
  warm_call: [],
  warm_call_inbox_import: [],
  warm_call_sync_each: [],
  lease_release: [],
  session_close: [],
  cold_first_call: [],
};
let errors = 0;
const sandboxIds = new Set();

async function timed(ex, lease, workspace) {
  const start = process.hrtime.bigint();
  const r = await ex.exec({ command, workspace, lease, policyPath, env: {} });
  const took = ms(start);
  if (r.code !== 0 || (workload === "realistic" && !r.stdout.startsWith("probe"))) {
    errors += 1;
    console.error(`exit ${r.code}: ${JSON.stringify(r.stdout)} ${r.stderr}`);
  }
  if (r.sandboxId) sandboxIds.add(r.sandboxId);
  return took;
}

const executor = (sessionId, extra = {}) =>
  new SessionSandboxExecutor({ socketPath, sessionId, stateRoot, ...extra });
const leaseOf = (s, l) => {
  const lease = { lease_id: `bench-${process.pid}-s${s}-L${l}`, campaign_id: `bench-${s}`, lease_epoch: 1 };
  return { lease, workspace: ensureLeaseWorkspace(stateRoot, lease.lease_id) };
};

for (let s = 0; s < sessions; s += 1) {
  const ex = executor(`bench-${process.pid}-${s}`);
  let start = process.hrtime.bigint();
  const info = await ex.warm();
  series.session_boot.push(ms(start));
  if (!info) {
    errors += 1;
    console.error(`session ${s}: sandbox did not start`);
    continue;
  }
  for (let l = 0; l < leasesPerSession; l += 1) {
    const { lease, workspace } = leaseOf(s, l);
    series.lease_first_call.push(await timed(ex, lease, workspace));
    for (let j = 1; j < n; j += 1) series.warm_call.push(await timed(ex, lease, workspace));
    for (let j = 0; j < 5; j += 1) {
      fs.writeFileSync(path.join(workspace, "inbox", `env-${j}.json`), `{"seq":${j}}\n`);
      series.warm_call_inbox_import.push(await timed(ex, lease, workspace));
    }
    if (l < leasesPerSession - 1) {
      start = process.hrtime.bigint();
      await ex.release(lease.lease_id, { reason: "bench" });
      series.lease_release.push(ms(start));
    }
  }
  start = process.hrtime.bigint();
  await ex.close();
  series.session_close.push(ms(start));

  // No prewarm: the agent's first call pays boot + import + exec.
  const cold = executor(`bench-${process.pid}-${s}-cold`);
  const c = leaseOf(s, "cold");
  series.cold_first_call.push(await timed(cold, c.lease, c.workspace));
  await cold.close();

  const each = executor(`bench-${process.pid}-${s}-each`, { syncEach: true });
  const e = leaseOf(s, "each");
  await timed(each, e.lease, e.workspace);
  for (let j = 0; j < 10; j += 1) series.warm_call_sync_each.push(await timed(each, e.lease, e.workspace));
  await each.close();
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
for (const [name, samples] of Object.entries(series)) if (samples.length) lines.push(row(`session_${name}`, samples));
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, lines.join("\n") + "\n");
console.log(
  `# session bench workload=${workload} cmd="${command}" sessions=${sessions} leases/session=${leasesPerSession} ` +
    `calls/lease=${n} policy=${path.basename(policyPath)} sandboxes=${sandboxIds.size}`,
);
console.log(lines.join("\n"));

// Agent-visible cost per call for a session of L leases with K calls each,
// with prewarm (boot overlaps the model's first turn) and without. Release
// and close happen after the results were returned and are not counted.
console.log("\n# amortised per call (p50 inputs), L leases x K calls per session");
console.log("L,K,prewarm_ms_per_call,no_prewarm_ms_per_call");
for (const l of [1, 3, 10]) {
  for (const k of [1, 10, 50]) {
    const calls = l * k;
    const warm = l * p50(series.lease_first_call) + (calls - l) * p50(series.warm_call);
    const cold = warm - p50(series.lease_first_call) + p50(series.cold_first_call);
    console.log(`${l},${k},${(warm / calls).toFixed(1)},${(cold / calls).toFixed(1)}`);
  }
}
console.log(`# CSV written to ${out}`);
if (errors) process.exit(1);
