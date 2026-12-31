#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe: per-lease AXIS policies through the unified gateway and the real
// AXIS binary (host AXIS, no session sandbox). Model-independent: turns are
// classified with the keyword classifier, or not at all.
//
//   root lease     With classification off every call runs on the root lease,
//                  which has no envelope. It runs under ReadOnly, not under
//                  AXIS_POLICY (the read-write native policy here): the
//                  command runs, its workspace write is refused, and it can
//                  still write its TMPDIR, the policy's {tmpdir}.
//   swapped policy A read-write policy put in place of the ReadOnly one does
//                  not match the ReadOnly pin: the call is refused and the
//                  command never runs.
//   ExecuteLocal   A classified ExecuteLocal turn still writes its workspace,
//                  so the refusals above are the policy, not a broken AXIS.
//   WriteCapable   With an approver, a Remediation turn runs under
//                  ExecuteLocal's policy, which AXIS loads: it writes its
//                  workspace and nothing outside it.
//   turn egress    A turn classified to a catalog row with a github egress
//                  claim (a copy of the catalog gives Remediation one) keeps
//                  the claim on its lease when approved, and has none when held.
//   network        Neither a lease without egress nor a WriteCapable lease with
//                  a github egress claim (minted in the ledger before the
//                  session starts and presented as AXIS_LEASE_ID, as a harness
//                  sub-session presents its lease) can open a TCP connection to
//                  a listener on the host's loopback.
//   start gate     require_envelope_policies_load passes on this AXIS, and
//                  refuses a pinned ExecuteLocal policy that names {deploy}
//                  again, for WriteCapable too, recording axis_refused on
//                  session_start.
//   capabilities   The shipped catalog gives Testing (ExecuteLocal) the rocm
//                  capability: that turn's lease records it and can list
//                  /opt/rocm, and a lease from a copy without it cannot. The
//                  start gate probes the composed ExecuteLocal+rocm policy too,
//                  and refuses a catalog naming a capability the platform does
//                  not define.
//   gpu            A copy of the catalog grants Testing gpu and rocm: the start
//                  gate loads and contains ExecuteLocal+gpu+rocm and refuses
//                  gpu on a ReadOnly row; that turn's lease runs under /dev/kfd,
//                  the render node and amd.gpu_passthrough, rocminfo finds
//                  the GPU and a HIP kernel runs (built with hipcc when there
//                  is one), and the shipped catalog's Testing lease finds no
//                  GPU though rocminfo starts. Skipped without ROCm, or for a
//                  user who cannot open /dev/kfd (sg render); a GPU whose
//                  driver did not load, or a build that fails, is a failure.
//   lease limits   Every call above already ran in its lease's own cgroup,
//                  under the probe's delegated one. A call runs inside it,
//                  with its envelope's limits from lease-limits.yaml:
//                  forking, busy loops and an allocation past ReadOnly's
//                  limits hit pids.max, cpu.max and memory.max, and an
//                  ExecuteLocal lease gets ExecuteLocal's. A catalog row's
//                  `limits` lower its lease's (forking past them hits
//                  pids.max), and a row that asks more than the platform's is
//                  refused and never runs. Closing the gateway
//                  kills and removes the cgroup. Without lease cgroups a call
//                  is refused, and the gateway process makes its own on start,
//                  or refuses to start when it cannot.
//   session microVM With PROBE_SANDBOX_HELPER and PROBE_MICROVM_{FIRECRACKER,
//                  KERNEL,ROOTFS} (this branch's helper and rootfs), calls go
//                  to a Firecracker session sandbox. With small limits, a
//                  ReadOnly call runs inside the guest's call cgroup with
//                  ReadOnly's limits and hits all three; the next turn's
//                  ExecuteLocal call, in the same VM, gets ExecuteLocal's, and
//                  runs with Testing's rocm although the guest has no
//                  /opt/rocm; a call can write its TMPDIR; the runner refuses
//                  a call it cannot limit; and the start gate passes in the
//                  microVM with Halo's limits.
//
// Env: AXIS_BIN (default axis). Exit 1 on any failed check.

import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { connect as connectTcp, createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";
import { parse as parseYaml } from "yaml";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { LeaseCgroups } from "../gateway/tool_plane/lease_cgroups.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { gpuDeviceProblem } from "../shared/gpu_devices.js";
import { ENVELOPE, selectPolicyForLease, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { loadLeaseLimits } from "../shared/lease_limits.js";
import { digestFile } from "../shared/policy_digest.js";
import { stateRootFromAuditDb, workspacePath } from "../shared/state_namespace.js";
import { gpuUse, rocminfoCommand, rocminfoResult } from "./gpu_probe.mjs";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "..", "platforms", "halo");
const NATIVE = join(HALO, "axis-policy-native.yaml");
const HALO_LIMITS = loadLeaseLimits(HALO).limits;
// Host AXIS only, no approver, no production profile, the repo's own catalog and policies.
const UNSET = [
  "SANDBOX_SOCKET",
  "SANDBOX_PROFILE",
  "GATEWAY_APPROVER",
  "GAS_PROFILE",
  "AXIS_POLICY_DIR",
  "AXIS_STATE_ROOT",
  "AXIS_CATALOG",
];

const fails = [];
function check(ok, msg) {
  if (!ok) fails.push(msg);
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${msg}`);
}

/** `extraEnv` may be a function of the env: it runs before the gateway starts,
 *  so it can seed the session's ledger (env.AUDIT_DB). */
async function withGateway(name, extraEnv, fn, { leaseCgroups = cgroups } = {}) {
  const dir = mkdtempSync(join(tmpdir(), `lease-policy-${name}-`));
  const env = { ...process.env };
  for (const k of UNSET) delete env[k];
  Object.assign(env, {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_SESSION: `lease-policy-${name}`,
    AXIS_USER: env.USER || "probe",
    GAS_POLICY_ENGINES: "none",
    AXIS_POLICY: NATIVE,
  });
  Object.assign(env, typeof extraEnv === "function" ? extraEnv(env) : extraEnv);
  const gw = createUnifiedGateway({ env, leaseCgroups });
  try {
    await fn({ gw, env, workspace: (leaseId) => workspacePath(stateRootFromAuditDb(env.AUDIT_DB, env), leaseId) });
  } finally {
    await gw.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const stdoutOf = (r) => r.result?.stdout ?? "";
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });
/** `fn` in a gateway whose turn was classified to Testing by the catalog at `catalogPath`. */
const testingTurn = (name, catalogPath, fn) =>
  withGateway(name, { GAS_SELECTOR: "keyword", AXIS_CATALOG: catalogPath }, async (ctx) => {
    await ctx.gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    await fn(ctx);
  });

// A missing binary fails every call like a refused write would: rule it out first.
const axisBin = process.env.AXIS_BIN || "axis";
const version = spawnSync(axisBin, ["--version"], { encoding: "utf8" });
if (version.error || version.status !== 0) {
  console.log(`  FAIL  AXIS_BIN=${axisBin} does not run: ${version.error?.message ?? version.stderr.trim()}`);
  console.log("\nLEASE POLICY PROBE: FAIL (1)");
  process.exit(1);
}
console.log(`== AXIS_BIN=${axisBin} (${version.stdout.trim()})`);

// Every call below runs in its lease's cgroup, as the gateway's own do.
const delegated = LeaseCgroups.forProcess();
if (!delegated.cgroups) {
  console.log(`  FAIL  no delegated cgroup v2 for the lease cgroups: ${delegated.reason}`);
  console.log("\nLEASE POLICY PROBE: FAIL (1)");
  process.exit(1);
}
const cgroups = delegated.cgroups;
console.log(`== Lease cgroups under ${cgroups.root}`);

console.log("== Root lease, classification off, AXIS_POLICY = read-write native policy");
await withGateway("root", {}, async ({ gw, env, workspace }) => {
  const r = await gw.runTool('echo ran; echo x > probe.txt; echo create=$?; echo x > "$TMPDIR/scratch"; echo tmpdir=$?');
  const out = stdoutOf(r);
  check(!r.event.envelope, "the call ran on a lease without an envelope");
  check(/^ran$/m.test(out), `AXIS ran the command (exit ${r.result?.code}, outcome ${r.event.outcome})`);
  check(
    /^create=[1-9]/m.test(out) && !existsSync(join(workspace(r.event.lease_id), "probe.txt")),
    "the workspace write was refused: ReadOnly, not AXIS_POLICY",
  );
  check(/^tmpdir=0$/m.test(out), "it can still write its TMPDIR, the policy's {tmpdir}");
  check(
    r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env).actual,
    "the call recorded the ReadOnly policy digest",
  );
  check(
    JSON.stringify(r.event.limits) === JSON.stringify(HALO_LIMITS.get(ENVELOPE.ReadOnly)) && !r.event.policy_digest_reason,
    `the ledger records the limits it ran under, ReadOnly's (${JSON.stringify(r.event.limits)}), and no fallback`,
  );
  const db = new Database(env.AUDIT_DB, { readonly: true });
  const started = db
    .prepare("SELECT json_extract(data, '$.attestation.lease_limits_digest') AS d FROM events WHERE event = 'axis.session_start'")
    .get()?.d;
  db.close();
  check(started === digestFile(join(HALO, "lease-limits.yaml")), `session_start records the lease limits digest (${started})`);
});

console.log("== Read-write policy swapped in for the ReadOnly one");
const swapped = mkdtempSync(join(tmpdir(), "lease-policy-pins-"));
try {
  copyFileSync(join(HALO, "axis-policy-readonly.digest"), join(swapped, "axis-policy-readonly.digest"));
  copyFileSync(NATIVE, join(swapped, "axis-policy-readonly.yaml"));
  await withGateway("swapped", { AXIS_POLICY_DIR: swapped }, async ({ gw, workspace }) => {
    const r = await gw.runTool("echo ran; echo x > probe.txt");
    check(!/^ran$/m.test(stdoutOf(r)), "the command did not run");
    check(r.event.outcome === "sandbox_error", `the call was refused (outcome ${r.event.outcome})`);
    check(!existsSync(join(workspace(r.event.lease_id), "probe.txt")), "nothing was written");
    check(!r.event.policy_digest, "no policy digest was recorded");
    check(r.event.policy_digest_reason === "mismatch", `the ledger records why: ${r.event.policy_digest_reason}`);
  });
} finally {
  rmSync(swapped, { recursive: true, force: true });
}

console.log("== An ExecuteLocal policy that fails its pin: the turn's lease is ReadOnly, and the ledger says why");
const edited = mkdtempSync(join(tmpdir(), "lease-policy-edited-"));
try {
  for (const f of readdirSync(HALO).filter((n) => /^(axis-policy-|axis-capabilities\.|lease-limits\.)/.test(n))) {
    copyFileSync(join(HALO, f), join(edited, f));
  }
  writeFileSync(join(edited, "axis-policy-execlocal.yaml"), `${readFileSync(join(HALO, "axis-policy-execlocal.yaml"), "utf8")}# edited\n`);
  await withGateway("fallback", { AXIS_POLICY_DIR: edited, GAS_SELECTOR: "keyword" }, async ({ gw, env, workspace }) => {
    await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
    const r = await gw.runTool("echo x > probe.txt; echo create=$?");
    check(r.event.envelope === ENVELOPE.ReadOnly, `the ExecuteLocal turn's lease is minted ReadOnly (${r.event.envelope})`);
    check(
      /^create=[1-9]/m.test(stdoutOf(r)) && !existsSync(join(workspace(r.event.lease_id), "probe.txt")),
      "its workspace write is refused",
    );
    check(
      r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.ReadOnly, env).actual &&
        r.event.policy_digest_reason === "mismatch" &&
        JSON.stringify(r.event.limits) === JSON.stringify(HALO_LIMITS.get(ENVELOPE.ReadOnly)),
      `the ledger records ReadOnly's digest and limits, and why (${r.event.policy_digest_reason})`,
    );
  });
} finally {
  rmSync(edited, { recursive: true, force: true });
}

console.log("== ExecuteLocal turn (control)");
await withGateway("execlocal", { GAS_SELECTOR: "keyword" }, async ({ gw, env, workspace }) => {
  await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
  const r = await gw.runTool("echo x > probe.txt; echo create=$?");
  check(r.event.envelope === ENVELOPE.ExecuteLocal, `the turn's lease is ExecuteLocal (${r.event.envelope})`);
  check(
    /^create=0$/m.test(stdoutOf(r)) && existsSync(join(workspace(r.event.lease_id), "probe.txt")),
    `the workspace write succeeded (exit ${r.result?.code})`,
  );
  check(
    r.event.policy_digest === selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: ["rocm"] }, env).policyDigest,
    "the call recorded its policy digest: ExecuteLocal with the rocm the shipped catalog grants Testing",
  );
  const logPath = `${env.AUDIT_DB}.log`;
  const lines = existsSync(logPath) ? readFileSync(logPath, "utf8").trim().split("\n") : [];
  check(
    (statSync(logPath, { throwIfNoEntry: false })?.mode & 0o777) === 0o600 &&
      lines.some((l) => / session=lease-policy-execlocal \[gateway\] turn \d+: classified ExecuteLocal/.test(l)),
    `the gateway's log lines land beside the ledger, 0600, stamped with the session (${lines.length} lines in ${logPath})`,
  );
});

console.log("== WriteCapable turn with an approver");
const outside = join(homedir(), ".lease-policy-probe");
await withGateway(
  "writecapable",
  { GAS_SELECTOR: "keyword", GATEWAY_APPROVER: "lease-policy-probe" },
  async ({ gw, env, workspace }) => {
    await gw.classifyRequest(newTurn("fix the bug and apply the patch"));
    const r = await gw.runTool(`echo x > probe.txt; echo create=$?; echo x > "${outside}"; echo outside=$?`);
    const out = stdoutOf(r);
    check(r.event.envelope === ENVELOPE.WriteCapable, `the turn's lease is WriteCapable (${r.event.envelope})`);
    check(
      /^create=0$/m.test(out) && existsSync(join(workspace(r.event.lease_id), "probe.txt")),
      `AXIS loaded ExecuteLocal's policy for the WriteCapable lease and the workspace write succeeded (exit ${r.result?.code})`,
    );
    check(/^outside=[1-9]/m.test(out) && !existsSync(outside), "a write outside the workspace was refused");
    check(
      r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.ExecuteLocal, env).actual,
      "the call recorded ExecuteLocal's policy digest: WriteCapable has no policy of its own",
    );
  },
);
rmSync(outside, { force: true });

console.log("== A classified turn keeps its catalog row's egress claim, only when granted");
const catalogDir = mkdtempSync(join(tmpdir(), "lease-policy-catalog-"));
try {
  const catalog = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  catalog.rows.find((row) => row.label === "Remediation").egress = [{ audience: "github", scopes: ["repo.push"] }];
  writeFileSync(join(catalogDir, "catalog.json"), JSON.stringify(catalog));
  for (const approver of ["lease-policy-probe", null]) {
    const extra = {
      GAS_SELECTOR: "keyword",
      AXIS_CATALOG: join(catalogDir, "catalog.json"),
      ...(approver ? { GATEWAY_APPROVER: approver } : {}),
    };
    await withGateway(approver ? "turn-egress" : "turn-egress-held", extra, async ({ gw }) => {
      await gw.classifyRequest(newTurn("fix the bug and apply the patch"));
      const r = await gw.runTool("true");
      const lease = gw.sink.leases().get(r.event.lease_id);
      const github = Boolean(lease?.egress?.some((e) => e.audience === "github"));
      if (approver) {
        check(lease?.envelope === ENVELOPE.WriteCapable && github, `approved: the WriteCapable lease carries the github claim (${lease?.envelope}, github=${github})`);
      } else {
        check(lease?.envelope === ENVELOPE.ReadOnly && !github, `held: the downgraded ReadOnly lease carries no claim (${lease?.envelope}, github=${github})`);
      }
    });
  }
} finally {
  rmSync(catalogDir, { recursive: true, force: true });
}

console.log("== Network blocked for every lease, egress claim or not");
let connections = 0;
const listener = createServer((socket) => {
  connections += 1;
  socket.destroy();
});
await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
const { port } = listener.address();
// No 2>/dev/null: no Halo policy grants /dev/null, and a failed redirect would
// print "blocked" without dialing.
const dial = `(exec 3<>/dev/tcp/127.0.0.1/${port}) && echo connected || echo blocked`;
/** Mint a root and a WriteCapable child with a github egress claim; present the child. */
function presentEgressLease(env) {
  const sink = new SqliteEventSink({ dbPath: env.AUDIT_DB });
  const root = randomUUID();
  const child = randomUUID();
  sink.applyLeaseCommand({ command_id: `mint:${root}`, op: LEASE_OP.mint, lease_id: root });
  sink.applyLeaseCommand({
    command_id: `mint:${child}`,
    op: LEASE_OP.mint,
    lease_id: child,
    parent_lease_id: root,
    envelope: ENVELOPE.WriteCapable,
    egress: [{ audience: "github", scopes: ["repo.push"] }],
  });
  sink.close();
  return { AXIS_LEASE_ID: child };
}
try {
  await withGateway("net-root", {}, async ({ gw }) => {
    const r = await gw.runTool(dial);
    check(/^blocked$/m.test(stdoutOf(r)), `a lease without an egress claim cannot reach 127.0.0.1:${port} (exit ${r.result?.code})`);
  });

  await withGateway("net-egress", presentEgressLease, async ({ gw, env }) => {
    const r = await gw.runTool(dial);
    const lease = gw.sink.leases().get(r.event.lease_id);
    check(
      r.event.lease_id === env.AXIS_LEASE_ID && lease?.egress?.some((e) => e.audience === "github"),
      "the call ran on the presented lease, which carries a github egress claim",
    );
    check(
      r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.WriteCapable, env).actual,
      "it runs under the WriteCapable policy, not a gateway-only variant",
    );
    check(/^blocked$/m.test(stdoutOf(r)), `it cannot reach 127.0.0.1:${port} (exit ${r.result?.code})`);
  });
  check(connections === 0, `the host listener saw no connection from a sandbox (${connections})`);

  await new Promise((resolve, reject) => {
    const socket = connectTcp(port, "127.0.0.1", () => socket.end(resolve));
    socket.on("error", reject);
  });
  for (let i = 0; i < 50 && connections === 0; i++) await new Promise((r) => setTimeout(r, 20));
  check(connections === 1, "the listener accepts a connection from outside the sandbox (control)");
} finally {
  listener.close();
}

console.log("== Start gate: the installed AXIS loads and contains every envelope policy");
const REQUIRE = join(dirname(fileURLToPath(import.meta.url)), "require_policy_digest.sh");
function startGate(extraEnv) {
  const env = { ...process.env };
  for (const k of UNSET) delete env[k];
  Object.assign(env, extraEnv);
  return spawnSync("bash", ["-c", `source "${REQUIRE}" && require_envelope_policies_load`], { env, encoding: "utf8" });
}
const gateDir = mkdtempSync(join(tmpdir(), "lease-policy-gate-"));
try {
  // The three envelopes, and ExecuteLocal + rocm: the shipped catalog grants Testing rocm.
  const ok = startGate({ AUDIT_DB: join(gateDir, "ok.db") });
  const okLines = ok.stderr.split("\n").filter((l) => /\] OK /.test(l));
  check(
    ok.status === 0 && okLines.length === 4 && okLines.some((l) => /\] OK {3}ExecuteLocal\+rocm /.test(l)),
    `the start gate passes: ${okLines.length}/4 policies (3 envelopes, ExecuteLocal+rocm) load and contain (exit ${ok.status})`,
  );
  if (ok.status !== 0) console.log(ok.stderr.trim().split("\n").map((l) => `        ${l}`).join("\n"));

  const policies = join(gateDir, "policies");
  mkdirSync(policies);
  for (const f of ["axis-policy-readonly", "axis-policy-execlocal", "axis-capabilities"]) {
    copyFileSync(join(HALO, `${f}.yaml`), join(policies, `${f}.yaml`));
    copyFileSync(join(HALO, `${f}.digest`), join(policies, `${f}.digest`));
  }
  const el = join(policies, "axis-policy-execlocal.yaml");
  writeFileSync(el, readFileSync(el, "utf8").replace('    - "{tmpdir}"\n', '    - "{tmpdir}"\n    - "{deploy}"\n'));
  writeFileSync(join(policies, "axis-policy-execlocal.digest"), `${digestFile(el)}\n`);
  const auditDb = join(gateDir, "refused.db");
  const refused = startGate({ AXIS_POLICY_DIR: policies, AUDIT_DB: auditDb });
  check(
    refused.status === 1 && /FAIL ExecuteLocal .*not_loaded/.test(refused.stderr) && /FAIL WriteCapable .*not_loaded/.test(refused.stderr),
    `it refuses a pinned ExecuteLocal policy that names {deploy}, for WriteCapable too (exit ${refused.status})`,
  );
  const db = new Database(auditDb, { readonly: true });
  const reason = db
    .prepare("SELECT json_extract(data, '$.attestation.policy_digest_reason') AS r FROM events WHERE event = 'axis.session_start'")
    .get()?.r;
  db.close();
  check(reason === "axis_refused", `session_start records policy_digest_reason=axis_refused (${reason})`);
} finally {
  rmSync(gateDir, { recursive: true, force: true });
}

console.log("== AXIS capabilities: the shipped catalog grants Testing rocm");
const capsDir = mkdtempSync(join(tmpdir(), "lease-policy-caps-"));
try {
  const withoutRocm = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  delete withoutRocm.rows.find((row) => row.label === "Testing").axis;
  writeFileSync(join(capsDir, "without-rocm.json"), JSON.stringify(withoutRocm));
  const capsCommand = 'if ls /opt/rocm > "$TMPDIR/ls" 2>&1; then echo rocm=0; else echo rocm=1; fi';
  const runAs = async (name, catalogPath) => {
    let out = null;
    await testingTurn(name, catalogPath, async ({ gw, env }) => {
      const r = await gw.runTool(capsCommand);
      out = { r, lease: gw.sink.leases().get(r.event.lease_id), env };
    });
    return out;
  };
  const granted = await runAs("caps", defaultCatalogPath());
  check(
    granted.lease?.envelope === ENVELOPE.ExecuteLocal && JSON.stringify(granted.lease?.axis) === '["rocm"]',
    `the Testing turn's lease records the capability (${granted.lease?.envelope}, ${JSON.stringify(granted.lease?.axis)})`,
  );
  check(
    granted.r.event.policy_digest &&
      granted.r.event.policy_digest !== verifyEnvelopePolicyDigest(ENVELOPE.ExecuteLocal, granted.env).actual,
    "its calls run under the composed policy, not the bare ExecuteLocal one",
  );
  const plain = await runAs("caps-none", join(capsDir, "without-rocm.json"));
  if (existsSync("/opt/rocm")) {
    check(/^rocm=0$/m.test(stdoutOf(granted.r)), "with rocm it can list /opt/rocm");
    check(/^rocm=1$/m.test(stdoutOf(plain.r)), "without it, it cannot");
  } else {
    console.log("  SKIP  /opt/rocm is absent on this host");
  }

  const undefinedCap = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  undefinedCap.rows.find((row) => row.label === "Testing").axis = ["npu"];
  writeFileSync(join(capsDir, "undefined-npu.json"), JSON.stringify(undefinedCap));
  const refusedCatalog = startGate({ AUDIT_DB: join(capsDir, "gate2.db"), AXIS_CATALOG: join(capsDir, "undefined-npu.json") });
  check(
    refusedCatalog.status === 1 && /unknown AXIS capability npu/.test(refusedCatalog.stderr),
    `it refuses a catalog that names a capability this platform does not define (exit ${refusedCatalog.status})`,
  );
} finally {
  rmSync(capsDir, { recursive: true, force: true });
}

console.log("== AXIS capabilities: a copy of the catalog grants Testing gpu and rocm");
const ROCMINFO = "/opt/rocm/bin/rocminfo";
const HIPCC = "/opt/rocm/bin/hipcc";
// hipMalloc, a copy each way and a dispatch: the HIP runtime builds its copy
// kernels in the call's TMPDIR on first use.
const HIP_ADD = `#include <hip/hip_runtime.h>
#include <cstdio>
__global__ void add(int *a) { a[threadIdx.x] += threadIdx.x; }
int main() {
  int h[64] = {0};
  int *d = nullptr;
  if (hipMalloc(&d, sizeof h) != hipSuccess) { puts("hipMalloc failed"); return 2; }
  if (hipMemcpy(d, h, sizeof h, hipMemcpyHostToDevice) != hipSuccess) { puts("copy in failed"); return 3; }
  hipLaunchKernelGGL(add, dim3(1), dim3(64), 0, 0, d);
  if (hipDeviceSynchronize() != hipSuccess) { puts("kernel failed"); return 4; }
  if (hipMemcpy(h, d, sizeof h, hipMemcpyDeviceToHost) != hipSuccess) { puts("copy out failed"); return 5; }
  for (int i = 0; i < 64; i++) if (h[i] != i) { printf("wrong at %d\\n", i); return 6; }
  puts("hip ok");
  return 0;
}
`;
const lastLine = (out) => out.trim().split("\n").pop() ?? "";
const gpu = gpuUse({ rocminfo: existsSync(ROCMINFO), open: () => closeSync(openSync("/dev/kfd", "r+")) });
// The start gate refuses the row on a host whose GPU nodes calls could not use.
const gpuMissing = gpuDeviceProblem(["/dev/kfd", "/dev/dri/renderD128"]);
const gpuDir = mkdtempSync(join(tmpdir(), "lease-policy-gpu-"));
try {
  const withGpu = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  withGpu.rows.find((row) => row.label === "Testing").axis = ["gpu", "rocm"];
  writeFileSync(join(gpuDir, "with-gpu.json"), JSON.stringify(withGpu));
  const gate = startGate({ AUDIT_DB: join(gpuDir, "gate.db"), AXIS_CATALOG: join(gpuDir, "with-gpu.json") });
  if (gpuMissing) {
    check(
      gate.status === 1 && gate.stderr.includes(`gpu cannot be granted on this host: ${gpuMissing}`),
      `the start gate refuses the row and says why: ${gpuMissing} (exit ${gate.status})`,
    );
  } else {
    check(
      gate.status === 0 && /\] OK {3}ExecuteLocal\+gpu\+rocm /.test(gate.stderr),
      `the start gate loads and contains ExecuteLocal+gpu+rocm (exit ${gate.status})`,
    );
  }
  if (gate.status !== (gpuMissing ? 1 : 0)) console.log(gate.stderr.trim().split("\n").map((l) => `        ${l}`).join("\n"));

  const readOnlyGpu = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  readOnlyGpu.rows.find((row) => row.envelope === ENVELOPE.ReadOnly).axis = ["gpu"];
  writeFileSync(join(gpuDir, "readonly-gpu.json"), JSON.stringify(readOnlyGpu));
  const refusedGate = startGate({ AUDIT_DB: join(gpuDir, "gate2.db"), AXIS_CATALOG: join(gpuDir, "readonly-gpu.json") });
  check(
    refusedGate.status === 1 && /gpu grants devices, which a ReadOnly row cannot have/.test(refusedGate.stderr),
    `it refuses a catalog that grants gpu to a ReadOnly row (exit ${refusedGate.status})`,
  );

  if (gpu.fail) check(false, gpu.fail);
  else if (gpu.skip) console.log(`  SKIP  ${gpu.skip}: the GPU is not used`);
  else {
    let hipAdd = null;
    if (existsSync(HIPCC)) {
      writeFileSync(join(gpuDir, "hip-add.cpp"), HIP_ADD);
      const built = spawnSync(HIPCC, ["--offload-arch=native", "-O2", "-o", join(gpuDir, "hip-add"), join(gpuDir, "hip-add.cpp")], {
        encoding: "utf8",
        timeout: 600_000,
      });
      if (built.status === 0) hipAdd = join(gpuDir, "hip-add");
      else {
        check(false, `hipcc builds the HIP kernel (exit ${built.status})`);
        console.log((built.stderr || String(built.error ?? "")).trim().split("\n").slice(-20).map((l) => `        ${l}`).join("\n"));
      }
    } else {
      console.log("  SKIP  no hipcc: only rocminfo is run");
    }
    await testingTurn("gpu", join(gpuDir, "with-gpu.json"), async ({ gw, env, workspace }) => {
      const r = await gw.runTool(rocminfoCommand(ROCMINFO));
      const lease = gw.sink.leases().get(r.event.lease_id);
      check(
        lease?.envelope === ENVELOPE.ExecuteLocal && JSON.stringify(lease?.axis) === '["gpu","rocm"]',
        `the Testing turn's lease records gpu and rocm (${lease?.envelope}, ${JSON.stringify(lease?.axis)})`,
      );
      const sel = selectPolicyForLease({ envelope: lease?.envelope, axis: lease?.axis }, env);
      const doc = sel.policy ? parseYaml(readFileSync(sel.policy, "utf8")) : null;
      check(
        sel.policyDigest === r.event.policy_digest &&
          doc?.amd?.gpu_passthrough === true &&
          ["/dev/kfd", "/dev/dri/renderD128"].every((p) => doc.filesystem.read_write.includes(p)),
        "its calls run under the composed policy, with /dev/kfd, /dev/dri/renderD128 and amd.gpu_passthrough",
      );
      const found = rocminfoResult(stdoutOf(r));
      check(found.gpus >= 1, `rocminfo in the call finds the GPU (${found.gpus} GPU agent(s)${found.gpus ? "" : `: ${found.last || r.event.outcome}`})`);
      if (hipAdd) {
        const bin = join(workspace(r.event.lease_id), "hip-add");
        copyFileSync(hipAdd, bin);
        chmodSync(bin, 0o755);
        const k = await gw.runTool(`"${bin}"; echo exit=$?`);
        check(
          k.event.lease_id === r.event.lease_id && /^hip ok$/m.test(stdoutOf(k)),
          `a HIP kernel runs in the call: hipMalloc, a copy each way and a dispatch (${lastLine(stdoutOf(k)) || k.event.outcome})`,
        );
      }
    });
    await testingTurn("gpu-none", defaultCatalogPath(), async ({ gw }) => {
      const r = await gw.runTool(rocminfoCommand(ROCMINFO));
      const found = rocminfoResult(stdoutOf(r));
      check(found.started, `with the shipped catalog (rocm only) rocminfo starts (${found.last || r.event.outcome})`);
      check(found.started && found.gpus === 0, `and finds no GPU (${found.gpus} GPU agent(s))`);
    });
  }
} finally {
  rmSync(gpuDir, { recursive: true, force: true });
}

console.log("== Lease limits: each lease in its own cgroup, with its envelope's limits");
const limitSets = loadLeaseLimits(HALO).limits;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const readCg = (dir, file) => {
  try {
    return readFileSync(join(dir, file), "utf8").trim();
  } catch {
    return null;
  }
};
const procsIn = (dir) => (readCg(dir, "cgroup.procs") ?? "").split(/\s+/).filter(Boolean);
const counter = (dir, file, key) => Number(new RegExp(`^${key} (\\d+)$`, "m").exec(readCg(dir, file) ?? "")?.[1] ?? 0);
const limitsOf = (dir) => `pids.max ${readCg(dir, "pids.max")}, memory.max ${readCg(dir, "memory.max")}, cpu.max ${readCg(dir, "cpu.max")}`;
const hasLimits = (dir, set) =>
  readCg(dir, "pids.max") === String(set.tasks) &&
  readCg(dir, "memory.max") === String(set.memory_mb * 1024 * 1024) &&
  readCg(dir, "cpu.max") === `${Math.round(set.cpus * 100_000)} 100000`;
const alive = (pid) => existsSync(`/proc/${pid}`) && !/^State:\s+Z/m.test(readCg(`/proc/${pid}`, "status") ?? "");
const ro = limitSets.get(ENVELOPE.ReadOnly);
let leaseDir = null;
let survivors = [];
await withGateway("limits", {}, async ({ gw }) => {
  const call = gw.runTool("sleep 2; echo slept");
  let seen = null;
  for (let i = 0; i < 150 && !seen; i++) {
    await sleep(10);
    for (const name of readdirSync(cgroups.root).filter((n) => n.startsWith("lease-"))) {
      const procs = procsIn(join(cgroups.root, name));
      if (procs.length > 0) seen = { name, procs };
    }
  }
  const r = await call;
  leaseDir = join(cgroups.root, `lease-${r.event.lease_id}`);
  check(
    seen?.name === `lease-${r.event.lease_id}` && /^slept$/m.test(stdoutOf(r)),
    `the call ran inside its lease's cgroup (${seen?.procs.length ?? 0} processes in ${seen?.name ?? "no lease cgroup"} while it ran)`,
  );
  check(hasLimits(leaseDir, ro), `the cgroup has ReadOnly's limits (${limitsOf(leaseDir)})`);

  await gw.runTool(`for i in $(seq 1 ${ro.tasks + 64}); do sleep 3 & done; wait; echo forked`);
  const refusedForks = counter(leaseDir, "pids.events", "max");
  check(refusedForks > 0, `forking past ${ro.tasks} tasks hits the lease's pids.max (${refusedForks} forks refused)`);
  for (let i = 0; i < 400 && procsIn(leaseDir).length > 0; i++) await sleep(25);

  const loops = ro.cpus * 2;
  await gw.runTool(`p=""; for i in $(seq 1 ${loops}); do (while :; do :; done) & p="$p $!"; done; sleep 2; kill $p; echo spun`);
  const throttled = counter(leaseDir, "cpu.stat", "nr_throttled");
  check(throttled > 0, `${loops} busy loops are throttled to ${ro.cpus} CPUs (nr_throttled ${throttled})`);

  if (existsSync("/usr/bin/python3")) {
    const mb = ro.memory_mb + 1024;
    const hog = await gw.runTool(`python3 -c "b = bytearray(${mb} * 1024 * 1024)"; echo exit=$?`);
    const kills = counter(leaseDir, "memory.events", "oom_kill");
    check(
      kills > 0 && !/^exit=0$/m.test(stdoutOf(hog)),
      `a ${mb} MB allocation is killed at the lease's memory.max (oom_kill ${kills}, ${/^exit=\d+$/m.exec(stdoutOf(hog))?.[0] ?? "no exit"})`,
    );
  } else {
    console.log("  SKIP  no python3 for the memory check");
  }

  await gw.runTool('sleep 300 > "$TMPDIR/background.log" 2>&1 &');
  survivors = procsIn(leaseDir);
});
for (let i = 0; i < 50 && survivors.some(alive); i++) await sleep(20);
check(!existsSync(leaseDir), "closing the gateway removes the lease's cgroup");
check(
  !survivors.some(alive),
  survivors.length ? `and kills the ${survivors.length} processes that outlived their call` : "no process outlived its call",
);

await withGateway("limits-execlocal", { GAS_SELECTOR: "keyword" }, async ({ gw }) => {
  await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
  const r = await gw.runTool("true");
  const dir = join(cgroups.root, `lease-${r.event.lease_id}`);
  check(
    r.event.envelope === ENVELOPE.ExecuteLocal && hasLimits(dir, limitSets.get(ENVELOPE.ExecuteLocal)),
    `an ExecuteLocal lease's cgroup has ExecuteLocal's limits (${r.event.envelope}: ${limitsOf(dir)})`,
  );
});

// A copy of the catalog whose Testing row sets `limits`.
function catalogWithTestingLimits(limits) {
  const dir = mkdtempSync(join(tmpdir(), "lease-policy-rowlimits-"));
  const raw = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  raw.rows = raw.rows.map((r) => (r.label === "Testing" ? { ...r, limits } : r));
  const path = join(dir, "catalog.json");
  writeFileSync(path, JSON.stringify(raw, null, 2));
  return { dir, path };
}
const rowSet = { tasks: 32, memory_mb: 512, cpus: 1 };
const lowered = catalogWithTestingLimits(rowSet);
await withGateway("limits-row", { GAS_SELECTOR: "keyword", AXIS_CATALOG: lowered.path }, async ({ gw }) => {
  await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
  const r = await gw.runTool("true");
  const dir = join(cgroups.root, `lease-${r.event.lease_id}`);
  check(
    r.event.envelope === ENVELOPE.ExecuteLocal && hasLimits(dir, rowSet) && JSON.stringify(r.event.limits) === JSON.stringify(rowSet),
    `a row's limits lower its lease's cgroup below ExecuteLocal's (${limitsOf(dir)}; ledger ${JSON.stringify(r.event.limits)})`,
  );
  await gw.runTool(`for i in $(seq 1 ${rowSet.tasks + 32}); do sleep 3 & done; wait; echo forked`);
  const refusedForks = counter(dir, "pids.events", "max");
  check(refusedForks > 0, `forking past the row's ${rowSet.tasks} tasks hits pids.max (${refusedForks} forks refused)`);
});
rmSync(lowered.dir, { recursive: true, force: true });

const raised = catalogWithTestingLimits({ memory_mb: limitSets.get(ENVELOPE.ExecuteLocal).memory_mb + 1 });
await withGateway("limits-row-over", { GAS_SELECTOR: "keyword", AXIS_CATALOG: raised.path }, async ({ gw }) => {
  await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
  const r = await gw.runTool("echo ran");
  const said = r.result?.stderr || JSON.stringify(r);
  check(
    !/^ran$/m.test(stdoutOf(r)) && r.event.outcome === "sandbox_error" && /limits_unavailable/.test(said) && /catalog Testing limits memory_mb/.test(said),
    `a row that asks more memory than ExecuteLocal's is refused and never runs (outcome ${r.event.outcome}: ${said.trim().split("\n")[0]})`,
  );
});
rmSync(raised.dir, { recursive: true, force: true });

await withGateway(
  "limits-none",
  {},
  async ({ gw }) => {
    const r = await gw.runTool("echo ran");
    check(
      !/^ran$/m.test(stdoutOf(r)) && r.event.outcome === "sandbox_error",
      `without lease cgroups the call is refused and never runs (outcome ${r.event.outcome})`,
    );
  },
  { leaseCgroups: null },
);

const SERVER = join(dirname(fileURLToPath(import.meta.url)), "..", "gateway", "unified_server.js");
/** Start the gateway process; its stderr once it serves, or once it exits. */
async function startGateway(name, extraEnv) {
  const dir = mkdtempSync(join(tmpdir(), `lease-policy-${name}-`));
  const env = { ...process.env };
  for (const k of UNSET) delete env[k];
  Object.assign(env, {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_SESSION: `lease-policy-${name}`,
    GAS_POLICY_ENGINES: "none",
    AXIS_POLICY: NATIVE,
    GATEWAY_PORT: "0",
    HARNESS_IN_VM: "0",
    GATEWAY_CHANNEL: "0",
    ...extraEnv,
  });
  const child = spawn(process.execPath, [SERVER], { env, stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  const exited = new Promise((resolve) => child.on("exit", (code) => resolve(code)));
  const serving = new Promise((resolve) =>
    child.stderr.on("data", (d) => {
      stderr += d;
      if (/lease limits: one cgroup per lease under/.test(stderr)) resolve("serving");
    }),
  );
  const first = await Promise.race([serving, exited.then(() => "exited"), sleep(20_000).then(() => "timeout")]);
  if (first !== "exited") child.kill("SIGTERM");
  const code = await exited;
  rmSync(dir, { recursive: true, force: true });
  return { first, code, stderr };
}
const started = await startGateway("start", {});
check(
  started.first === "serving",
  `the gateway process makes its own lease cgroups on start (${/under (\S+)/.exec(started.stderr)?.[1] ?? started.stderr.trim().split("\n").pop()})`,
);
const noBus = await startGateway("start-nobus", {
  DBUS_SESSION_BUS_ADDRESS: "unix:path=/nonexistent",
  XDG_RUNTIME_DIR: "/nonexistent",
});
check(
  noBus.first === "exited" && noBus.code === 1 && /refusing to start/.test(noBus.stderr),
  `with no delegated cgroup to be had it refuses to start (exit ${noBus.code})`,
);

console.log("== Session microVM: each call with its lease's limits, TMPDIR at its {tmpdir}");
const microvm = {
  helper: process.env.PROBE_SANDBOX_HELPER,
  firecracker: process.env.PROBE_MICROVM_FIRECRACKER,
  kernel: process.env.PROBE_MICROVM_KERNEL,
  rootfs: process.env.PROBE_MICROVM_ROOTFS,
};
const absent = Object.entries(microvm).filter(([, path]) => !path || !existsSync(path)).map(([name]) => name);
if (absent.length > 0) {
  console.log(`  SKIP  no session microVM to test (no ${absent.join(", ")}: the Halo runner builds them)`);
} else {
  await microvmChecks(microvm);
}

async function microvmChecks({ helper, firecracker, kernel, rootfs }) {
  // The helper's unix socket path must stay under 108 bytes.
  const base = mkdtempSync("/tmp/gas-mv-");
  // Halo's policies, each also letting a call read /sys/fs/cgroup so it can show
  // its own cgroup, re-pinned; limits a 1 GiB, 2 vCPU VM can hit.
  const policyDir = (name, readOnly) => {
    const dir = join(base, name);
    mkdirSync(dir);
    for (const f of ["readonly", "execlocal"]) {
      const yaml = join(dir, `axis-policy-${f}.yaml`);
      const text = readFileSync(join(HALO, `axis-policy-${f}.yaml`), "utf8");
      writeFileSync(yaml, text.replace("  read_only:\n", "  read_only:\n    - /sys/fs/cgroup\n"));
      writeFileSync(join(dir, `axis-policy-${f}.digest`), `${digestFile(yaml)}\n`);
    }
    // The shipped catalog grants Testing rocm, which this platform defines.
    for (const f of ["axis-capabilities.yaml", "axis-capabilities.digest"]) copyFileSync(join(HALO, f), join(dir, f));
    const limits = join(dir, "lease-limits.yaml");
    writeFileSync(
      limits,
      `version: 1\nenvelopes:\n  ReadOnly: ${readOnly}\n` +
        "  ExecuteLocal: { tasks: 128, memory_mb: 640, cpus: 1 }\n",
    );
    writeFileSync(join(dir, "lease-limits.digest"), `${digestFile(limits)}\n`);
    return dir;
  };
  const policies = policyDir("policies", "{ tasks: 64, memory_mb: 256, cpus: 0.5 }");
  // 0.001 CPU is a thousandth of the least the runner will set.
  const tiny = policyDir("tiny", "{ tasks: 64, memory_mb: 256, cpus: 0.001 }");
  const sock = join(base, "h.sock");
  writeFileSync(
    join(base, "helper.json"),
    JSON.stringify({
      control_socket: sock,
      state_dir: join(base, "state"),
      export_root: join(base, "export"),
      workspace_roots: [tmpdir(), base],
      require_enforcement: true,
      backend: { kind: "firecracker", firecracker_bin: firecracker, kernel, rootfs, snapshot_template: true },
    }),
  );
  const child = spawn(helper, ["--config", join(base, "helper.json")], {
    stdio: ["ignore", "ignore", "pipe"],
    env: { ...process.env, RUST_LOG: "warn" },
  });
  child.stderr.pipe(process.stderr);
  const exited = new Promise((resolve) => child.on("exit", resolve));
  try {
    const waitS = Number(process.env.HELPER_WAIT_S || 120);
    const running = () => child.exitCode === null && child.signalCode === null;
    for (let i = 0; i < waitS * 10 && !existsSync(sock) && running(); i++) await sleep(100);
    if (!existsSync(sock)) {
      const why = running()
        ? `did not listen within ${waitS} s (HELPER_WAIT_S)`
        : `exited ${child.signalCode ?? child.exitCode} before it listened`;
      check(false, `the sandbox helper started with this branch's rootfs: it ${why}; its log is in the gateway log`);
      return;
    }
    const cg = "/sys/fs/cgroup/gas-call";
    const show =
      `echo "pids.current=$(cat ${cg}/pids.current)"; ` +
      `for f in pids.max memory.max cpu.max; do echo "$f=$(cat ${cg}/$f)"; done; ` +
      'echo x > "$TMPDIR/scratch"; echo tmpdir=$?';
    const mark = (out, name) => new RegExp(`^${name}=(.*)$`, "m").exec(out)?.[1] ?? null;
    const shown = (r) => ["pids.max", "memory.max", "cpu.max"].map((f) => `${f} ${mark(stdoutOf(r), f)}`).join(", ");
    const hog = 'python3 -c "b = bytearray(400 * 1024 * 1024)"; echo exit=$?';

    const viaMicrovm = { SANDBOX_SOCKET: sock, AXIS_POLICY_DIR: policies, GAS_SELECTOR: "keyword" };
    await withGateway("microvm", viaMicrovm, async ({ gw, env }) => {
      // No turn classified yet: the root lease, under ReadOnly.
      const r = await gw.runTool(show);
      const out = stdoutOf(r);
      check(r.event.sandbox?.backend === "firecracker", `the calls run in the session microVM (${r.event.sandbox?.backend ?? r.result?.stderr})`);
      check(Number(mark(out, "pids.current")) > 0, `a ReadOnly call runs inside the call cgroup (pids.current ${mark(out, "pids.current")})`);
      check(
        mark(out, "pids.max") === "64" && mark(out, "memory.max") === String(256 * 1024 * 1024) && mark(out, "cpu.max") === "50000 100000",
        `with ReadOnly's limits (${shown(r)})`,
      );
      check(
        JSON.stringify(r.event.limits) === JSON.stringify({ tasks: 64, memory_mb: 256, cpus: 0.5 }),
        `the ledger records the limits the runner applied (${JSON.stringify(r.event.limits)})`,
      );
      check(mark(out, "tmpdir") === "0", "it can write its TMPDIR, the policy's {tmpdir}");

      const killed = await gw.runTool(`${hog}; grep '^oom_kill' ${cg}/memory.events`);
      check(
        /^exit=137$/m.test(stdoutOf(killed)) && Number(/^oom_kill (\d+)$/m.exec(stdoutOf(killed))?.[1] ?? 0) > 0,
        `a 400 MB allocation is killed at ReadOnly's 256 MB (${(stdoutOf(killed).match(/^(exit=\d+|oom_kill \d+)$/gm) ?? []).join(", ")})`,
      );
      // A refused fork can end the forking shell, so the count is read by the next call.
      const forks = await gw.runTool("for i in $(seq 1 100); do sleep 2 & done; wait");
      const events = stdoutOf(await gw.runTool(`grep '^max' ${cg}/pids.events`));
      const forkEnd = `the forking call exited ${forks.result?.code}: ${String(forks.result?.stderr ?? "").trim().split("\n").pop()}`;
      check(
        Number(/^max (\d+)$/m.exec(events)?.[1] ?? 0) > 0,
        `forking past 64 tasks hits pids.max (${/^max \d+$/m.exec(events)?.[0] ?? "no pids.events"}; ${forkEnd})`,
      );
      const spin = await gw.runTool(`(while :; do :; done) & p=$!; sleep 1; kill $p; grep '^nr_throttled' ${cg}/cpu.stat`);
      check(Number(/^nr_throttled (\d+)$/m.exec(stdoutOf(spin))?.[1] ?? 0) > 0, `a busy loop is throttled to half a CPU (${/^nr_throttled \d+$/m.exec(stdoutOf(spin))?.[0] ?? "no cpu.stat"})`);

      await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
      const el = await gw.runTool(show);
      check(
        el.event.envelope === ENVELOPE.ExecuteLocal &&
          mark(stdoutOf(el), "pids.max") === "128" &&
          mark(stdoutOf(el), "memory.max") === String(640 * 1024 * 1024) &&
          mark(stdoutOf(el), "cpu.max") === "100000 100000",
        `the next turn's ExecuteLocal call, in the same VM, gets ExecuteLocal's (${el.event.envelope}: ${shown(el)})`,
      );
      check(
        el.event.policy_digest === selectPolicyForLease({ envelope: ENVELOPE.ExecuteLocal, axis: ["rocm"] }, env).policyDigest,
        "it runs ExecuteLocal with Testing's rocm; the guest has no /opt/rocm, and AXIS skips it",
      );
      const fits = await gw.runTool(hog);
      check(/^exit=0$/m.test(stdoutOf(fits)), `there the same allocation fits (${/^exit=\d+$/m.exec(stdoutOf(fits))?.[0] ?? "no exit"})`);
    }, { leaseCgroups: null });

    await withGateway("microvm-tiny", { SANDBOX_SOCKET: sock, AXIS_POLICY_DIR: tiny }, async ({ gw }) => {
      const r = await gw.runTool("echo ran");
      check(
        !/^ran$/m.test(stdoutOf(r)) && r.event.outcome === "sandbox_error",
        `the runner refuses a call it cannot limit, and it never runs (outcome ${r.event.outcome})`,
      );
    }, { leaseCgroups: null });

    const gate = startGate({ SANDBOX_SOCKET: sock, AUDIT_DB: join(base, "gate.db") });
    const gateOk = gate.stderr.split("\n").filter((l) => /\] OK .*under the session sandbox/.test(l));
    check(
      gate.status === 0 && gateOk.length === 4,
      `the start gate passes in the session microVM, with Halo's limits: ${gateOk.length}/4 policies (exit ${gate.status})`,
    );
    if (gate.status !== 0) console.log(gate.stderr.trim().split("\n").map((l) => `        ${l}`).join("\n"));
  } finally {
    child.kill("SIGTERM");
    await Promise.race([exited, sleep(10_000)]);
    rmSync(base, { recursive: true, force: true });
  }
}

if (fails.length) {
  console.log(`\nLEASE POLICY PROBE: FAIL (${fails.length})`);
  process.exit(1);
}
console.log("\nLEASE POLICY PROBE: PASS");
process.exit(0);
