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
//   WriteCapable   With an approver, a Remediation turn runs under the
//                  WriteCapable policy, which AXIS loads: it writes its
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
//                  refuses a pinned WriteCapable policy that names {deploy}
//                  again, recording axis_refused on session_start.
//   capabilities   A copy of the catalog gives Testing (ExecuteLocal) the
//                  rocm and gpu capabilities: that turn's lease records them,
//                  can list /opt/rocm and run rocminfo on the GPU, and a lease
//                  without them can do neither. The start gate probes the
//                  composed policy and refuses gpu on a ReadOnly row.
//
// Env: AXIS_BIN (default axis). Exit 1 on any failed check.

import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect as connectTcp, createServer } from "node:net";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { ENVELOPE, verifyEnvelopePolicyDigest } from "../shared/envelope_policy.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { digestFile } from "../shared/policy_digest.js";
import { stateRootFromAuditDb, workspacePath } from "../shared/state_namespace.js";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "..", "platforms", "halo");
const NATIVE = join(HALO, "axis-policy-native.yaml");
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
async function withGateway(name, extraEnv, fn) {
  const dir = mkdtempSync(join(tmpdir(), `lease-policy-${name}-`));
  const env = { ...process.env };
  for (const k of UNSET) delete env[k];
  Object.assign(env, {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_SESSION: `lease-policy-${name}`,
    AXIS_USER: env.USER || "probe",
    GAS_POLICY_AUTHORITY: "none",
    AXIS_POLICY: NATIVE,
    LEMON_CLASSIFY: "off",
  });
  Object.assign(env, typeof extraEnv === "function" ? extraEnv(env) : extraEnv);
  const gw = createUnifiedGateway({ env });
  try {
    await fn({ gw, env, workspace: (leaseId) => workspacePath(stateRootFromAuditDb(env.AUDIT_DB, env), leaseId) });
  } finally {
    await gw.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const stdoutOf = (r) => r.result?.stdout ?? "";
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

// A missing binary fails every call like a refused write would: rule it out first.
const axisBin = process.env.AXIS_BIN || "axis";
const version = spawnSync(axisBin, ["--version"], { encoding: "utf8" });
if (version.error || version.status !== 0) {
  console.log(`  FAIL  AXIS_BIN=${axisBin} does not run: ${version.error?.message ?? version.stderr.trim()}`);
  console.log("\nLEASE POLICY PROBE: FAIL (1)");
  process.exit(1);
}
console.log(`== AXIS_BIN=${axisBin} (${version.stdout.trim()})`);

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
  });
} finally {
  rmSync(swapped, { recursive: true, force: true });
}

console.log("== ExecuteLocal turn (control)");
await withGateway("execlocal", { LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword" }, async ({ gw, env, workspace }) => {
  await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
  const r = await gw.runTool("echo x > probe.txt; echo create=$?");
  check(r.event.envelope === ENVELOPE.ExecuteLocal, `the turn's lease is ExecuteLocal (${r.event.envelope})`);
  check(
    /^create=0$/m.test(stdoutOf(r)) && existsSync(join(workspace(r.event.lease_id), "probe.txt")),
    `the workspace write succeeded (exit ${r.result?.code})`,
  );
  check(
    r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.ExecuteLocal, env).actual,
    "the call recorded the ExecuteLocal policy digest",
  );
});

console.log("== WriteCapable turn with an approver");
const outside = join(homedir(), ".lease-policy-probe");
await withGateway(
  "writecapable",
  { LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword", GATEWAY_APPROVER: "lease-policy-probe" },
  async ({ gw, env, workspace }) => {
    await gw.classifyRequest(newTurn("fix the bug and apply the patch"));
    const r = await gw.runTool(`echo x > probe.txt; echo create=$?; echo x > "${outside}"; echo outside=$?`);
    const out = stdoutOf(r);
    check(r.event.envelope === ENVELOPE.WriteCapable, `the turn's lease is WriteCapable (${r.event.envelope})`);
    check(
      /^create=0$/m.test(out) && existsSync(join(workspace(r.event.lease_id), "probe.txt")),
      `AXIS loaded the WriteCapable policy and the workspace write succeeded (exit ${r.result?.code})`,
    );
    check(/^outside=[1-9]/m.test(out) && !existsSync(outside), "a write outside the workspace was refused");
    check(
      r.event.policy_digest === verifyEnvelopePolicyDigest(ENVELOPE.WriteCapable, env).actual,
      "the call recorded the WriteCapable policy digest",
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
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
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
  const ok = startGate({ AUDIT_DB: join(gateDir, "ok.db") });
  const okLines = ok.stderr.split("\n").filter((l) => /\] OK /.test(l));
  check(ok.status === 0 && okLines.length === 3, `the start gate passes: ${okLines.length}/3 envelopes load and contain (exit ${ok.status})`);
  if (ok.status !== 0) console.log(ok.stderr.trim().split("\n").map((l) => `        ${l}`).join("\n"));

  const policies = join(gateDir, "policies");
  mkdirSync(policies);
  for (const f of ["readonly", "execlocal", "writecapable"]) {
    copyFileSync(join(HALO, `axis-policy-${f}.yaml`), join(policies, `axis-policy-${f}.yaml`));
    copyFileSync(join(HALO, `axis-policy-${f}.digest`), join(policies, `axis-policy-${f}.digest`));
  }
  const wc = join(policies, "axis-policy-writecapable.yaml");
  writeFileSync(wc, readFileSync(wc, "utf8").replace('    - "{tmpdir}"\n', '    - "{tmpdir}"\n    - "{deploy}"\n'));
  writeFileSync(join(policies, "axis-policy-writecapable.digest"), `${digestFile(wc)}\n`);
  const auditDb = join(gateDir, "refused.db");
  const refused = startGate({ AXIS_POLICY_DIR: policies, AUDIT_DB: auditDb });
  check(
    refused.status === 1 && /FAIL WriteCapable .*not_loaded/.test(refused.stderr),
    `it refuses a pinned WriteCapable policy that names {deploy} (exit ${refused.status})`,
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

console.log("== AXIS capabilities from a catalog role: rocm and gpu on Testing");
const rocminfo = ["/opt/rocm/bin/rocminfo", "/usr/bin/rocminfo"].find((p) => existsSync(p)) ?? null;
const unsandboxed = rocminfo ? spawnSync(rocminfo, [], { encoding: "utf8", timeout: 60_000 }) : null;
const gpuVisible = Boolean(unsandboxed && unsandboxed.status === 0 && /gfx[0-9a-f]+/.test(unsandboxed.stdout));
console.log(
  `  host: /opt/rocm ${existsSync("/opt/rocm") ? "present" : "absent"}, /dev/kfd ${existsSync("/dev/kfd") ? "present" : "absent"}, ` +
    `rocminfo ${rocminfo ?? "absent"}${gpuVisible ? ` sees ${/gfx[0-9a-f]+/.exec(unsandboxed.stdout)[0]}` : " cannot reach the GPU outside the sandbox"}`,
);
const capsDir = mkdtempSync(join(tmpdir(), "lease-policy-caps-"));
try {
  const catalog = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  catalog.rows.find((row) => row.label === "Testing").axis = ["rocm", "gpu"];
  writeFileSync(join(capsDir, "catalog.json"), JSON.stringify(catalog));
  // On failure, say which of what the ROCm runtime opens the sandbox could open.
  const opens = ["/sys/module/amdgpu/initstate", "/proc/cpuinfo", "/sys/class/kfd/kfd/topology/system_properties", "/dev/kfd"]
    .map((p) => `if head -c1 ${p} > "$TMPDIR/open" 2>&1; then echo "open ${p}: ok"; else echo "open ${p}: refused"; fi`)
    .join("; ");
  const probeGpu = rocminfo
    ? `if ${rocminfo} > "$TMPDIR/rocminfo" 2>&1; then echo gpu=0; grep -m1 -o 'gfx[0-9a-f]*' "$TMPDIR/rocminfo"; else echo gpu=1; tail -3 "$TMPDIR/rocminfo"; ${opens}; fi`
    : "echo gpu=skip";
  const capsCommand = `if ls /opt/rocm > "$TMPDIR/ls" 2>&1; then echo rocm=0; else echo rocm=1; fi; ${probeGpu}`;
  const runAs = async (name, catalogPath) => {
    let out = null;
    await withGateway(name, { LEMON_CLASSIFY: "on", LEMON_CLASSIFY_MODE: "keyword", AXIS_CATALOG: catalogPath }, async ({ gw, env }) => {
      await gw.classifyRequest(newTurn("run the pytest suite and build the project"));
      const r = await gw.runTool(capsCommand);
      out = { r, lease: gw.sink.leases().get(r.event.lease_id), env };
    });
    return out;
  };
  const granted = await runAs("caps", join(capsDir, "catalog.json"));
  check(
    granted.lease?.envelope === ENVELOPE.ExecuteLocal && JSON.stringify(granted.lease?.axis) === '["gpu","rocm"]',
    `the Testing turn's lease records the capabilities (${granted.lease?.envelope}, ${JSON.stringify(granted.lease?.axis)})`,
  );
  check(
    granted.r.event.policy_digest &&
      granted.r.event.policy_digest !== verifyEnvelopePolicyDigest(ENVELOPE.ExecuteLocal, granted.env).actual,
    "its calls run under the composed policy, not the bare ExecuteLocal one",
  );
  const plain = await runAs("caps-none", defaultCatalogPath());
  if (existsSync("/opt/rocm")) {
    check(/^rocm=0$/m.test(stdoutOf(granted.r)), "with rocm it can list /opt/rocm");
    check(/^rocm=1$/m.test(stdoutOf(plain.r)), "without it, it cannot");
  } else {
    console.log("  SKIP  /opt/rocm is absent on this host");
  }
  if (gpuVisible) {
    const gpuOut = stdoutOf(granted.r);
    check(/^gpu=0$/m.test(gpuOut), `with gpu, rocminfo reaches the GPU in the sandbox (${/^gfx[0-9a-f]+$/m.exec(gpuOut)?.[0] ?? "no gfx agent"})`);
    if (!/^gpu=0$/m.test(gpuOut)) console.log(gpuOut.split("\n").filter((l) => l && !/^rocm=/.test(l)).map((l) => `        ${l}`).join("\n"));
    check(/^gpu=1$/m.test(stdoutOf(plain.r)), "without it, it cannot");
  } else {
    console.log("  SKIP  rocminfo cannot reach the GPU outside the sandbox either");
  }

  const gate = startGate({ AUDIT_DB: join(capsDir, "gate.db"), AXIS_CATALOG: join(capsDir, "catalog.json") });
  check(
    gate.status === 0 && /\] OK {3}ExecuteLocal\+gpu\+rocm /.test(gate.stderr),
    `the start gate also loads the composed ExecuteLocal+gpu+rocm policy (exit ${gate.status})`,
  );
  const readOnlyGpu = JSON.parse(readFileSync(defaultCatalogPath(), "utf8"));
  readOnlyGpu.rows.find((row) => row.label === "Investigation").axis = ["gpu"];
  writeFileSync(join(capsDir, "readonly-gpu.json"), JSON.stringify(readOnlyGpu));
  const refusedCatalog = startGate({ AUDIT_DB: join(capsDir, "gate2.db"), AXIS_CATALOG: join(capsDir, "readonly-gpu.json") });
  check(
    refusedCatalog.status === 1 && /grants devices, which a ReadOnly row cannot have/.test(refusedCatalog.stderr),
    `it refuses a catalog that gives gpu to a ReadOnly row (exit ${refusedCatalog.status})`,
  );
} finally {
  rmSync(capsDir, { recursive: true, force: true });
}

if (fails.length) {
  console.log(`\nLEASE POLICY PROBE: FAIL (${fails.length})`);
  process.exit(1);
}
console.log("\nLEASE POLICY PROBE: PASS");
process.exit(0);
