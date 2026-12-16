#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe: a work whose latest files were lost with its session sandbox,
// with the real sandbox-helper and the unified gateway. No model: the keyword
// classifier picks each turn's envelope.
//
//   1. lost: turn 1 writes a file in the sandbox, and the helper reaps the
//      idle sandbox before anything synced it back (it exports the workspace
//      to export_root first). Turn 2's lease is not seeded from turn 1's
//      (axis.workspace_seed refused=source_lost), every call on it is refused
//      with workspace_not_seeded before AXIS runs it, and turn 1's
//      in-sandbox mark stays.
//   2. recovered: the operator copies the export into turn 1's lease
//      directory and removes the mark, as isolation_sandbox/README.md says;
//      turn 3 starts from that copy and sees the file.
//
//   HELPER_BIN=<release/sandbox-helper> MICROVM_ARTIFACTS=<dir with firecracker,
//     vmlinux, rootfs.ext4> node scripts/sync_loss_halo_probe.mjs
//
// Without usable /dev/kvm or the artifacts, RUNNER_BIN=<release/sandbox-runner>
// runs the same checks on the local_dev backend with a stand-in AXIS, which
// isolates nothing. REQUIRE_MICROVM=1 refuses that fallback. The run
// directory is kept on failure or with KEEP=1.

import { spawn } from "node:child_process";
import { accessSync, chmodSync, constants, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { inSandboxDir, markedInSandbox } from "../gateway/tool_plane/session_sandbox.js";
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
  const run = mkdtempSync("/tmp/gas-sync-loss-probe-");
  const work = join(run, "work");
  mkdirSync(work);
  let helper = null;
  let gw = null;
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

  const socket = join(run, "helper.sock");
  const exportRoot = join(run, "export");
  const session = "sync-loss";
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: "/tmp",
    SANDBOX_SOCKET: socket,
    SANDBOX_PROFILE: haveVm ? "high_assurance" : "standard",
    // Nothing syncs the lease back but a turn's end: the helper's reap wins.
    SANDBOX_IDLE_CLOSE_MS: "0",
    // A lease per turn, so turn 2 is seeded from turn 1's; with staging, only a release moves the head.
    GAS_TURN_LEASE: "turn",
    GAS_TURN_STAGING: "off",
    AUDIT_DB: join(run, "gw", "audit.db"),
    AXIS_STATE_ROOT: join(work, "gw"),
    AXIS_WORKSPACE: join(run, "gw"),
    AXIS_SESSION: session,
    AXIS_USER: "probe",
    GAS_POLICY_ENGINES: "none",
    GAS_SELECTOR: "keyword",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
  };
  const events = (name) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  const listed = async () =>
    (await controlRequest(socket, { operation: "list" }).catch(() => ({ handles: [] }))).handles.map((h) => h.sandbox_id);
  const out = (r) => `${r?.result?.stdout ?? ""}`;
  const why = (r) => JSON.stringify({ ran: r?.ran, block: r?.event?.block_reason, out: out(r).slice(0, 200), text: `${r?.mcpText ?? ""}`.slice(0, 400) });

  try {
    writeFileSync(
      join(run, "helper.json"),
      JSON.stringify({
        control_socket: socket,
        state_dir: join(run, "helper-state"),
        export_root: exportRoot,
        workspace_roots: [work],
        require_enforcement: true,
        idle_timeout_ms: 1_500,
        ...(haveVm ? {} : { profile: "standard" }),
        backend,
      }),
    );
    let log = "";
    const child = spawn(helperBin, ["--config", join(run, "helper.json")], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "info" },
      stdio: ["ignore", "ignore", "pipe"],
    });
    child.stderr.on("data", (c) => {
      log += c;
      writeFileSync(join(run, "helper.log"), log);
    });
    helper = child;
    const up = await waitFor(() => existsSync(socket) || child.exitCode !== null, 120_000, 100);
    if (!up || child.exitCode !== null) throw new Error(`sandbox-helper did not start:\n${log.slice(-2000)}`);
    console.log(`  backend ${backend.kind}${haveVm ? "" : " (fallback: no usable /dev/kvm or MICROVM_ARTIFACTS; not isolated)"}`);

    mkdirSync(env.AXIS_STATE_ROOT, { recursive: true });
    mkdirSync(env.AXIS_WORKSPACE, { recursive: true });
    gw = createUnifiedGateway({ env });

    console.log("\n== 1. lost: the helper reaps turn 1's sandbox before anything synced it back");
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = await gw.runTool("echo only-in-the-vm > lost.txt && echo wrote");
    const lease1 = t1.event?.lease_id;
    const sandbox1 = t1.event?.sandbox?.id;
    check(t1.ran === true && /wrote/.test(out(t1)), "turn 1 writes a file in the session sandbox", why(t1));
    check(markedInSandbox(env.AXIS_STATE_ROOT, lease1), "turn 1's lease is marked in-sandbox while its files are only there", lease1);
    // The helper's reaper runs every 30 s, and drops the sandbox from its list
    // before the export is written: wait for the export's log line too.
    const exportLogged = () =>
      log.split("\n").some((l) => l.includes(sandbox1) && l.includes("workspace exported before reaping"));
    const gone = await waitFor(async () => exportLogged() && !(await listed()).includes(sandbox1), 90_000, 1_000);
    check(gone, "the helper exported and reaped the idle sandbox", sandbox1);
    const exportDir = join(exportRoot, session);
    const exported = existsSync(exportDir)
      ? readdirSync(exportDir).map((d) => join(exportDir, d, lease1)).find((p) => existsSync(join(p, "lost.txt")))
      : null;
    check(Boolean(exported), "the helper exported the workspace to export_root first", exportDir);
    check(!existsSync(join(env.AXIS_STATE_ROOT, lease1, "lost.txt")), "the file never reached the lease's host directory");

    await gw.classifyRequest(newTurn("run the tests"));
    const t2 = await gw.runTool("cat lost.txt; echo ran");
    const lease2 = t2.event?.lease_id;
    check(lease2 && lease2 !== lease1, "turn 2 runs as a lease of its own", why(t2));
    const seed2 = events("axis.workspace_seed").find((s) => s.lease_id === lease2);
    check(
      seed2?.source_lease_id === lease1 && seed2.refused === "source_lost" && !seed2.files,
      "turn 2's lease is not seeded from turn 1's: axis.workspace_seed refused=source_lost",
      JSON.stringify(seed2),
    );
    check(
      t2.ran === false && t2.event?.block_reason === "workspace_not_seeded" && !/ran/.test(out(t2)),
      "turn 2's call is refused with workspace_not_seeded, and nothing ran",
      why(t2),
    );
    check(/its files never came back/.test(t2.mcpText ?? ""), "the refusal says why and what an operator can do", why(t2));
    const t2b = await gw.runTool("echo again");
    check(t2b.ran === false && t2b.event?.block_reason === "workspace_not_seeded", "so is every later call on that lease", why(t2b));
    check(markedInSandbox(env.AXIS_STATE_ROOT, lease1), "turn 1's in-sandbox mark stays", inSandboxDir(env.AXIS_STATE_ROOT));

    console.log("\n== 2. recovered: the export copied into turn 1's lease directory, the mark removed");
    if (exported) cpSync(exported, join(env.AXIS_STATE_ROOT, lease1), { recursive: true });
    rmSync(join(inSandboxDir(env.AXIS_STATE_ROOT), lease1), { force: true });
    await gw.classifyRequest(newTurn("run the tests again"));
    const t3 = await gw.runTool("cat lost.txt");
    const lease3 = t3.event?.lease_id;
    const seed3 = events("axis.workspace_seed").find((s) => s.lease_id === lease3);
    check(
      seed3?.source_lease_id === lease1 && !seed3.refused && seed3.files >= 1,
      "turn 3's lease is seeded from turn 1's recovered copy",
      JSON.stringify(seed3),
    );
    check(t3.ran === true && out(t3).trim() === "only-in-the-vm", "turn 3 sees the file", why(t3));
  } catch (e) {
    fails += 1;
    console.log(`  FAIL  ${e.stack || e}`);
  } finally {
    await gw?.close().catch(() => {});
    await stop(helper);
    if (fails === 0 && process.env.KEEP !== "1") {
      rmSync(run, { recursive: true, force: true });
    } else {
      kept = true;
    }
  }
  console.log(`\n${fails === 0 ? "SYNC LOSS PROBE: PASS" : `SYNC LOSS PROBE: ${fails} FAILED`}${kept ? ` (kept ${run})` : ""}`);
  process.exitCode = fails === 0 ? 0 : 1;
}

main().catch((e) => {
  console.error(`SYNC LOSS PROBE: ERROR ${e.stack || e}`);
  process.exitCode = 2;
});
