#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe: a work's files survive an idle sandbox and every new turn, with
// the real sandbox-helper and the unified gateway. No model: the keyword
// classifier picks each turn's envelope.
//
//   1. idle: SANDBOX_IDLE_CLOSE_MS after the last call the gateway syncs the
//      lease back and destroys the sandbox; the file is on the host and the
//      ledger records a synced release. With that off, the helper's own idle
//      reap exports the workspace to export_root first, never into the lease
//      directory, and the gateway's next call records the release unsynced.
//   2. turns: turn 2 sees turn 1's files, a ReadOnly turn reads them and cannot
//      write; after a restart of the helper and the gateway, AXIS_LEASE_ID
//      resumes the work and its next turn still sees them; AXIS_NEW_WORK
//      sees none of them.
//
//   HELPER_BIN=<release/sandbox-helper> MICROVM_ARTIFACTS=<dir with firecracker,
//     vmlinux, rootfs.ext4> node scripts/durability_halo_probe.mjs
//
// Without usable /dev/kvm or the artifacts, RUNNER_BIN=<release/sandbox-runner>
// runs the same checks on the local_dev backend with a stand-in AXIS, which
// isolates nothing (the ReadOnly write check is skipped). REQUIRE_MICROVM=1
// refuses that fallback. The run directory is kept on failure or with KEEP=1.

import { spawn } from "node:child_process";
import { accessSync, chmodSync, constants, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { commitLineageStart } from "../gateway/tool_plane/broker.js";
import { controlRequest } from "../isolation_sandbox/client/isolation_sandbox.js";

let fails = 0;
const check = (ok, what, detail) => {
  if (ok) {
    console.log(`  PASS  ${what}`);
  } else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

function kvmUsable() {
  try {
    accessSync("/dev/kvm", constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** Stand-in for `axis run --policy P -- argv`, as isolation_sandbox/scripts/e2e-local.sh. */
function standInAxis(run) {
  const axis = join(run, "axis");
  const policy = join(run, "axis-policy.yaml");
  const canary = join(run, "canary");
  writeFileSync(policy, "# stand-in policy\n");
  writeFileSync(canary, `canary-${process.pid}\n`);
  writeFileSync(
    axis,
    [
      "#!/bin/sh",
      '[ "$1" = run ] && [ "$2" = --policy ] && [ "$4" = -- ] || exit 64',
      "shift 4",
      `for arg in "$@"; do [ "$arg" = "${canary}" ] && { echo "Permission denied" >&2; exit 1; }; done`,
      'exec "$@"',
      "",
    ].join("\n"),
  );
  chmodSync(axis, 0o755);
  return { axis, policy, canary };
}

async function waitFor(fn, ms, every = 250) {
  const deadline = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v || Date.now() > deadline) return v;
    await sleep(every);
  }
}

function stop(child) {
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise((done) => {
    child.once("exit", () => done());
    child.kill("SIGTERM");
  });
}

async function main() {
  const helperBin = String(process.env.HELPER_BIN || "").trim();
  if (!helperBin || !existsSync(helperBin)) throw new Error("set HELPER_BIN to a built sandbox-helper");
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  const artifacts = String(process.env.MICROVM_ARTIFACTS || "").trim();
  const haveVm =
    kvmUsable() && artifacts && ["firecracker", "vmlinux", "rootfs.ext4"].every((f) => existsSync(join(artifacts, f)));
  const runnerBin = String(process.env.RUNNER_BIN || "").trim();
  if (!haveVm && process.env.REQUIRE_MICROVM === "1") {
    throw new Error(`REQUIRE_MICROVM=1: /dev/kvm ${kvmUsable() ? "usable" : "not usable"}, MICROVM_ARTIFACTS=${artifacts || "unset"}`);
  }
  if (!haveVm && (!runnerBin || !existsSync(runnerBin))) {
    throw new Error("no usable /dev/kvm + MICROVM_ARTIFACTS, and no RUNNER_BIN for the local_dev fallback");
  }

  // Unix socket paths must stay under 108 bytes: a short base, not $TMPDIR.
  const run = mkdtempSync("/tmp/gas-durability-probe-");
  const work = join(run, "work");
  mkdirSync(work);
  const helpers = [];
  const gateways = [];
  let kept = false;
  const backend = haveVm
    ? {
        kind: "firecracker",
        firecracker_bin: join(artifacts, "firecracker"),
        kernel: join(artifacts, "vmlinux"),
        rootfs: join(artifacts, "rootfs.ext4"),
        snapshot_template: process.env.SNAPSHOT_TEMPLATE !== "false",
        jail: { bwrap: process.env.BWRAP || "/usr/bin/bwrap" },
      }
    : { kind: "local_dev", runner_bin: runnerBin, ...standInAxis(run), i_understand_this_is_not_isolated: true };

  async function startHelper(name, idleTimeoutMs) {
    const socket = join(run, `${name}.sock`);
    const config = join(run, `${name}.json`);
    const log = join(run, `${name}.log`);
    const exportRoot = join(run, `${name}-export`);
    writeFileSync(
      config,
      JSON.stringify({
        control_socket: socket,
        state_dir: join(run, `${name}-state`),
        export_root: exportRoot,
        workspace_roots: [work],
        require_enforcement: true,
        idle_timeout_ms: idleTimeoutMs,
        ...(haveVm ? {} : { profile: "standard" }),
        backend,
      }),
    );
    const child = spawn(helperBin, ["--config", config], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "info" },
      stdio: ["ignore", "ignore", "pipe"],
    });
    let text = "";
    child.stderr.on("data", (c) => {
      text += c;
      writeFileSync(log, text);
    });
    const up = await waitFor(() => existsSync(socket) || child.exitCode !== null, 120_000, 100);
    if (!up || child.exitCode !== null) throw new Error(`sandbox-helper ${name} did not start:\n${text.slice(-2000)}`);
    const helper = { name, socket, exportRoot, child, log: () => text };
    helpers.push(helper);
    return helper;
  }

  function gatewayEnv(helper, name, extra = {}) {
    return {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: "/tmp",
      SANDBOX_SOCKET: helper.socket,
      SANDBOX_PROFILE: haveVm ? "high_assurance" : "standard",
      AUDIT_DB: join(run, name, "audit.db"),
      AXIS_STATE_ROOT: join(work, name),
      AXIS_WORKSPACE: join(run, name),
      AXIS_USER: "probe",
      GAS_POLICY_ENGINES: "none",
      GAS_SELECTOR: "keyword",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      // Turn 2 seeded from turn 1's lease; with staging, only a release moves the head.
      GAS_TURN_STAGING: "off",
      ...extra,
    };
  }
  function gateway(env) {
    mkdirSync(env.AXIS_STATE_ROOT, { recursive: true });
    mkdirSync(env.AXIS_WORKSPACE, { recursive: true });
    const gw = createUnifiedGateway({ env });
    gateways.push(gw);
    return gw;
  }
  const events = (auditDb, name) => {
    const db = new Database(auditDb, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  const hostFile = (env, lease, rel) => {
    const path = join(env.AXIS_STATE_ROOT, lease, rel);
    return existsSync(path) ? readFileSync(path, "utf8") : null;
  };
  const listed = async (helper) =>
    (await controlRequest(helper.socket, { operation: "list" }).catch(() => ({ handles: [] }))).handles.map((h) => h.sandbox_id);
  const out = (r) => `${r?.result?.stdout ?? ""}`;
  const why = (r) => JSON.stringify({ ran: r?.ran, block: r?.event?.block_reason, out: out(r).slice(0, 200), err: `${r?.result?.stderr ?? ""}`.slice(0, 300) });

  try {
    const main = await startHelper("helper", 300_000);
    console.log(`  backend ${backend.kind}${haveVm ? "" : " (fallback: no usable /dev/kvm or MICROVM_ARTIFACTS; not isolated)"}`);

    console.log("\n== 1a. idle: the gateway syncs the lease back before the helper would reap the sandbox");
    const idleEnv = gatewayEnv(main, "idle", { AXIS_SESSION: "durability-idle", SANDBOX_IDLE_CLOSE_MS: "4000" });
    const idleGw = gateway(idleEnv);
    await idleGw.classifyRequest(newTurn("run the build and check it"));
    const wrote = await idleGw.runTool("mkdir -p out && echo idle-proof > out/idle.txt && echo wrote");
    const idleLease = wrote.event.lease_id;
    const firstSandbox = wrote.event.sandbox?.id;
    check(wrote.ran === true && /wrote/.test(out(wrote)), "a run writes a file in the session sandbox", why(wrote));
    check(hostFile(idleEnv, idleLease, "out/idle.txt") === null, "until a sync-back the file is only in the sandbox");
    const synced = await waitFor(() => hostFile(idleEnv, idleLease, "out/idle.txt"), 30_000);
    check(synced === "idle-proof\n", "SANDBOX_IDLE_CLOSE_MS after the last call the file is on the host");
    const idleRelease = events(idleEnv.AUDIT_DB, "axis.sandbox_release").find((r) => r.lease_id === idleLease);
    check(
      idleRelease?.reason === "idle" && idleRelease.synced === true && idleRelease.sync_back?.files >= 1,
      "the ledger records the lease's release as synced (reason idle)",
      JSON.stringify(idleRelease),
    );
    check(!(await listed(main)).includes(firstSandbox), "the idle sandbox was destroyed", firstSandbox);
    const reread = await idleGw.runTool("cat out/idle.txt");
    check(
      out(reread).trim() === "idle-proof" && reread.event.sandbox?.id && reread.event.sandbox.id !== firstSandbox,
      "the next call boots a new sandbox on the synced copy",
      why(reread),
    );
    await idleGw.close();

    console.log("\n== 1b. idle, gateway close off: the helper's reap exports the workspace before deleting it");
    const reaper = await startHelper("reaper", 1_500);
    const reapEnv = gatewayEnv(reaper, "reap", { AXIS_SESSION: "durability-reap", SANDBOX_IDLE_CLOSE_MS: "0" });
    const reapGw = gateway(reapEnv);
    await reapGw.classifyRequest(newTurn("run the build"));
    const left = await reapGw.runTool("echo backstop > reaped.txt && echo wrote");
    const reapLease = left.event.lease_id;
    const reapSandbox = left.event.sandbox?.id;
    check(left.ran === true && /wrote/.test(out(left)), "a run writes a file that nothing syncs back", why(left));
    // The helper's reaper runs every 30 s.
    const gone = await waitFor(async () => !(await listed(reaper)).includes(reapSandbox), 90_000, 1_000);
    check(gone, "the helper reaped the idle sandbox", reapSandbox);
    const exportDir = join(reaper.exportRoot, "durability-reap");
    const exported = existsSync(exportDir)
      ? readdirSync(exportDir).map((d) => join(exportDir, d, reapLease, "reaped.txt")).find((p) => existsSync(p))
      : null;
    check(exported && readFileSync(exported, "utf8") === "backstop\n", "its workspace was exported first, to a fresh directory under export_root", exportDir);
    check(hostFile(reapEnv, reapLease, "reaped.txt") === null, "never into the lease directory, where a stale copy could replace newer work");
    check(/workspace exported before reaping/.test(reaper.log()), "the helper logged the export");
    const lost = await reapGw.runTool("cat reaped.txt");
    const lostRelease = events(reapEnv.AUDIT_DB, "axis.sandbox_release").find((r) => r.lease_id === reapLease);
    check(
      lost.ran === true && lostRelease?.synced === false && lostRelease.sync_error === "sandbox_lost",
      "the gateway's next call records that release as not synced",
      JSON.stringify(lostRelease),
    );
    await reapGw.close();

    console.log("\n== 2. turns: each new turn's lease starts with the work's files");
    const turnsEnv = gatewayEnv(main, "turns", { AXIS_SESSION: "durability-turns-1" });
    const turnsGw = gateway(turnsEnv);
    await turnsGw.classifyRequest(newTurn("run the build"));
    const t1 = await turnsGw.runTool("echo turn-one > notes.txt && mkdir -p src && echo 'print(1)' > src/app.py && echo wrote");
    await turnsGw.classifyRequest(newTurn("run the tests"));
    const t2 = await turnsGw.runTool("cat notes.txt src/app.py");
    check(t1.ran && t2.ran && t1.event.lease_id !== t2.event.lease_id, "turn 1 and turn 2 run as different leases", why(t2));
    check(/turn-one/.test(out(t2)) && /print\(1\)/.test(out(t2)), "turn 2 sees turn 1's files", why(t2));
    const seed2 = events(turnsEnv.AUDIT_DB, "axis.workspace_seed").find((s) => s.lease_id === t2.event.lease_id);
    check(
      seed2?.source_lease_id === t1.event.lease_id && seed2.source_synced === true && seed2.files === 2 && /^sha256:/.test(seed2.digest),
      "the ledger records the seed: source lease, synced first, digest, no content",
      JSON.stringify(seed2),
    );
    const turnEnd = events(turnsEnv.AUDIT_DB, "axis.sandbox_release").find((r) => r.lease_id === t1.event.lease_id);
    check(turnEnd?.reason === "turn_end" && turnEnd.synced === true, "turn 1's lease was synced back and released at turn 2", JSON.stringify(turnEnd));
    await turnsGw.classifyRequest(newTurn("investigate and read the logs to inspect the bug"));
    const ro = await turnsGw.runTool("cat notes.txt; if echo nope > ro.txt 2>/dev/null; then echo RO_WROTE; else echo RO_DENIED; fi");
    check(/turn-one/.test(out(ro)), "a ReadOnly turn reads the work's files", why(ro));
    if (haveVm) {
      check(/RO_DENIED/.test(out(ro)) && ro.event.envelope === "ReadOnly", "and AXIS refuses its write", why(ro));
    } else {
      console.log("  SKIP  the ReadOnly write refusal needs real AXIS (local_dev runs a stand-in)");
    }
    const root = turnsGw.identity.lineage.campaign_id;
    await turnsGw.close();

    console.log("\n== 2b. a restart of the helper and the gateway, then AXIS_LEASE_ID");
    await stop(main.child);
    const rebooted = await startHelper("rebooted", 300_000);
    const resumedEnv = gatewayEnv(rebooted, "turns", { AXIS_SESSION: "durability-turns-2", AXIS_LEASE_ID: root });
    const resumedGw = gateway(resumedEnv);
    await resumedGw.classifyRequest(newTurn("run the tests again"));
    const t4 = await resumedGw.runTool("cat notes.txt");
    check(
      t4.ran && t4.event.campaign_id === root && /turn-one/.test(out(t4)),
      "the resumed work's next turn sees the file",
      why(t4),
    );
    await resumedGw.close();

    console.log("\n== 2c. AXIS_NEW_WORK (per invocation, as the broker takes it)");
    const newEnv = gatewayEnv(rebooted, "turns", { AXIS_SESSION: "durability-turns-3" });
    const newGw = gateway(newEnv);
    const started = commitLineageStart(newGw.sink, { identity: newGw.identity, env: { ...newEnv, AXIS_NEW_WORK: "1" } });
    check(started?.ok === true && started.minted === true, "AXIS_NEW_WORK mints a clean root", JSON.stringify(started?.code));
    await newGw.classifyRequest(newTurn("run the tests"));
    const t5 = await newGw.runTool("ls -A; cat notes.txt 2>/dev/null || echo NO_NOTES");
    check(
      t5.ran && t5.event.campaign_id !== root && /NO_NOTES/.test(out(t5)) && !/turn-one|src/.test(out(t5)),
      "a new work sees none of the other work's files",
      why(t5),
    );
    await newGw.close();
  } finally {
    for (const gw of gateways) await gw.close().catch(() => {});
    for (const h of helpers) await stop(h.child);
    if (fails === 0 && process.env.KEEP !== "1") {
      rmSync(run, { recursive: true, force: true });
    } else {
      kept = true;
    }
  }
  console.log(`\n${fails === 0 ? "DURABILITY PROBE: PASS" : `DURABILITY PROBE: ${fails} FAILED`}${kept ? ` (kept ${run})` : ""}`);
  process.exitCode = fails === 0 ? 0 : 1;
}

main().catch((e) => {
  console.error(`DURABILITY PROBE: ERROR ${e.stack || e}`);
  process.exitCode = 2;
});
