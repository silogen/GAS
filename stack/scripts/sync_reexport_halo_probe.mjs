#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe: a turn's sync-back whose exports arrive damaged, with a real
// sandbox-helper built with `--features fault-injection` and the unified
// gateway. The helper changes one byte of each of its first `damage_exports`
// exports, as a damaged vsock stream does (Firecracker before 1.14 with 6.17+
// guests), so the re-export runs as it does there. No model: the keyword
// classifier picks each turn's envelope, and GAS_TURN_LEASE=turn mints and
// seeds a lease per turn.
//
//   1. re-exported: one export arrives damaged. Turn 1's sync-back asks for
//      it again and holds (axis.sandbox_release sync_back.retries, both
//      digests), and turn 2 starts from turn 1's files.
//   2. gave up: as many exports arrive damaged as the helper tries. Turn 1's
//      sync-back fails (sync_back null, sync_error with both digests), turn
//      2's lease is not seeded (axis.workspace_seed refused=source_not_synced),
//      every call on it is refused with workspace_not_seeded before AXIS runs
//      it, and the host copy is untouched. Turn 3 syncs turn 1's lease back
//      again, now undamaged, and starts from its files.
//
//   HELPER_BIN=<release/sandbox-helper built with --features fault-injection>
//   MICROVM_ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4>
//     node scripts/sync_reexport_halo_probe.mjs
//
// Without usable /dev/kvm or the artifacts, RUNNER_BIN=<release/sandbox-runner>
// runs the same checks on the local_dev backend with a stand-in AXIS, which
// isolates nothing. REQUIRE_MICROVM=1 refuses that fallback. ATTEMPTS is the
// helper's SYNC_BACK_ATTEMPTS (3). Run directories are kept on failure or
// with KEEP=1.

import { spawn } from "node:child_process";
import { accessSync, chmodSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { markedInSandbox } from "../gateway/tool_plane/session_sandbox.js";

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
const ATTEMPTS = Number(process.env.ATTEMPTS || 3);
const DAMAGED = /arrived as sha256 [0-9a-f]{64}, the runner sent [0-9a-f]{64}/;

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

/** One helper, damaging its first `damage` exports, and one gateway on it. */
async function withHelper(name, damage, setup, fn) {
  // Unix socket paths must stay under 108 bytes: a short base, not $TMPDIR.
  const run = mkdtempSync(`/tmp/gas-reexport-${name}-`);
  const work = join(run, "work");
  mkdirSync(work);
  const socket = join(run, "helper.sock");
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: "/tmp",
    SANDBOX_SOCKET: socket,
    SANDBOX_PROFILE: setup.haveVm ? "high_assurance" : "standard",
    // Nothing syncs the lease back but a turn's end, which staging would do after every call.
    SANDBOX_IDLE_CLOSE_MS: "0",
    GAS_TURN_LEASE: "turn",
    GAS_TURN_STAGING: "off",
    AUDIT_DB: join(run, "gw", "audit.db"),
    AXIS_STATE_ROOT: join(work, "gw"),
    AXIS_WORKSPACE: join(run, "gw"),
    AXIS_SESSION: `reexport-${name}`,
    AXIS_USER: "probe",
    GAS_POLICY_ENGINES: "none",
    GAS_SELECTOR: "keyword",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GPU_TELEMETRY: "off",
  };
  const backend = setup.haveVm
    ? {
        kind: "firecracker",
        firecracker_bin: join(setup.artifacts, "firecracker"),
        kernel: join(setup.artifacts, "vmlinux"),
        rootfs: join(setup.artifacts, "rootfs.ext4"),
        snapshot_template: process.env.SNAPSHOT_TEMPLATE !== "false",
        jail: { bwrap: process.env.BWRAP || "/usr/bin/bwrap" },
      }
    : { kind: "local_dev", runner_bin: setup.runnerBin, ...standInAxis(run), i_understand_this_is_not_isolated: true };
  let helper = null;
  let gw = null;
  let log = "";
  const before = fails;
  try {
    writeFileSync(
      join(run, "helper.json"),
      JSON.stringify({
        control_socket: socket,
        state_dir: join(run, "helper-state"),
        export_root: join(run, "export"),
        workspace_roots: [work],
        require_enforcement: true,
        // No idle reap: its export would take one of the damaged ones.
        idle_timeout_ms: 600_000,
        damage_exports: damage,
        ...(setup.haveVm ? {} : { profile: "standard" }),
        backend,
      }),
    );
    helper = spawn(setup.helperBin, ["--config", join(run, "helper.json")], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "info" },
      stdio: ["ignore", "ignore", "pipe"],
    });
    helper.stderr.on("data", (c) => {
      log += c;
      writeFileSync(join(run, "helper.log"), log);
    });
    const up = await waitFor(() => existsSync(socket) || helper.exitCode !== null, 120_000, 100);
    if (!up || helper.exitCode !== null) throw new Error(`sandbox-helper did not start:\n${log.slice(-2000)}`);
    const plain = log.replace(/\x1b\[[0-9;]*m/g, "");
    check(
      plain.includes("fault injection: the first exports will arrive damaged") && plain.includes(`exports=${damage}`),
      `the helper says it will damage the first ${damage} export(s)`,
      plain.split("\n").filter((l) => l.includes("fault injection")).join(" | ") || plain.slice(-300),
    );
    mkdirSync(env.AXIS_STATE_ROOT, { recursive: true });
    mkdirSync(env.AXIS_WORKSPACE, { recursive: true });
    gw = createUnifiedGateway({ env });
    const events = (event) => {
      const db = new Database(env.AUDIT_DB, { readonly: true });
      try {
        return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
      } finally {
        db.close();
      }
    };
    await fn({ gw, env, events, damaged: () => (log.match(/fault injection: damaged an export/g) || []).length });
  } catch (e) {
    fails += 1;
    console.log(`  FAIL  ${e.stack || e}`);
  } finally {
    await gw?.close().catch(() => {});
    await stop(helper);
    if (fails === before && process.env.KEEP !== "1") rmSync(run, { recursive: true, force: true });
    else console.log(`  kept ${run}`);
  }
}

const out = (r) => `${r?.result?.stdout ?? ""}`;
const why = (r) => JSON.stringify({ ran: r?.ran, block: r?.event?.block_reason, out: out(r).slice(0, 200), text: `${r?.mcpText ?? ""}`.slice(0, 400) });

async function main() {
  const helperBin = String(process.env.HELPER_BIN || "").trim();
  if (!helperBin || !existsSync(helperBin)) throw new Error("set HELPER_BIN to a sandbox-helper built with --features fault-injection");
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  const artifacts = String(process.env.MICROVM_ARTIFACTS || "").trim();
  const haveVm = kvmUsable() && artifacts && ["firecracker", "vmlinux", "rootfs.ext4"].every((f) => existsSync(join(artifacts, f)));
  const runnerBin = String(process.env.RUNNER_BIN || "").trim();
  if (!haveVm && process.env.REQUIRE_MICROVM === "1") {
    throw new Error(`REQUIRE_MICROVM=1: /dev/kvm ${kvmUsable() ? "usable" : "not usable"}, MICROVM_ARTIFACTS=${artifacts || "unset"}`);
  }
  if (!haveVm && (!runnerBin || !existsSync(runnerBin))) {
    throw new Error("no usable /dev/kvm + MICROVM_ARTIFACTS, and no RUNNER_BIN for the local_dev fallback");
  }
  const setup = { helperBin, artifacts, haveVm, runnerBin };
  console.log(`  backend ${haveVm ? "firecracker" : "local_dev (fallback: no usable /dev/kvm or MICROVM_ARTIFACTS; not isolated)"}`);

  console.log("\n== 1. re-exported: one export arrives damaged, and turn 1's sync-back asks for it again");
  await withHelper("one", 1, setup, async ({ gw, env, events, damaged }) => {
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = await gw.runTool("echo synced-after-a-re-export > kept.txt && echo wrote");
    const lease1 = t1.event?.lease_id;
    check(t1.ran === true && /wrote/.test(out(t1)), "turn 1 writes a file in the session sandbox", why(t1));
    await gw.classifyRequest(newTurn("run the tests"));
    const t2 = await gw.runTool("cat kept.txt");
    const lease2 = t2.event?.lease_id;
    check(lease2 && lease2 !== lease1, "turn 2 runs as a lease of its own", why(t2));
    check(damaged() === 1, "the helper damaged one export", `${damaged()} damaged`);
    const release = events("axis.sandbox_release").find((e) => e.lease_id === lease1 && e.synced);
    const retries = release?.sync_back?.retries ?? [];
    check(
      retries.length === 1 && retries[0].runner_sha256 && retries[0].received_sha256 !== retries[0].runner_sha256 && DAMAGED.test(retries[0].error ?? ""),
      "turn 1's sync-back held after one re-export, and the ledger has both digests",
      JSON.stringify(release),
    );
    check(readFileSync(join(env.AXIS_STATE_ROOT, lease1, "kept.txt"), "utf8").trim() === "synced-after-a-re-export", "the file reached turn 1's host directory");
    const seed2 = events("axis.workspace_seed").find((s) => s.lease_id === lease2);
    check(seed2?.source_lease_id === lease1 && !seed2.refused && seed2.files >= 1, "turn 2's lease is seeded from turn 1's", JSON.stringify(seed2));
    check(t2.ran === true && out(t2).trim() === "synced-after-a-re-export", "turn 2 sees the file", why(t2));
  });

  console.log(`\n== 2. gave up: ${ATTEMPTS} exports arrive damaged, as many as the helper tries`);
  await withHelper("all", ATTEMPTS, setup, async ({ gw, env, events, damaged }) => {
    await gw.classifyRequest(newTurn("run the build"));
    const t1 = await gw.runTool("echo synced-after-it-gave-up > kept.txt && echo wrote");
    const lease1 = t1.event?.lease_id;
    check(t1.ran === true && /wrote/.test(out(t1)), "turn 1 writes a file in the session sandbox", why(t1));
    await gw.classifyRequest(newTurn("run the tests"));
    const t2 = await gw.runTool("cat kept.txt; echo ran");
    const lease2 = t2.event?.lease_id;
    check(lease2 && lease2 !== lease1, "turn 2 runs as a lease of its own", why(t2));
    check(damaged() === ATTEMPTS, `the helper damaged ${ATTEMPTS} exports`, `${damaged()} damaged`);
    const failed = events("axis.sandbox_release").find((e) => e.lease_id === lease1);
    check(
      failed && failed.synced === false && failed.sync_back === null && DAMAGED.test(failed.sync_error ?? ""),
      "turn 1's sync-back gave up: sync_back null, sync_error with both digests",
      JSON.stringify(failed),
    );
    check(!existsSync(join(env.AXIS_STATE_ROOT, lease1, "kept.txt")), "the file never reached turn 1's host directory");
    check(markedInSandbox(env.AXIS_STATE_ROOT, lease1), "turn 1's lease stays marked in-sandbox", lease1);
    const seed2 = events("axis.workspace_seed").find((s) => s.lease_id === lease2);
    check(
      seed2?.source_lease_id === lease1 && seed2.refused === "source_not_synced" && DAMAGED.test(seed2.sync_error ?? "") && !seed2.files,
      "turn 2's lease is not seeded: axis.workspace_seed refused=source_not_synced, with the helper's error",
      JSON.stringify(seed2),
    );
    check(
      t2.ran === false && t2.event?.block_reason === "workspace_not_seeded" && !/ran/.test(out(t2)),
      "turn 2's call is refused with workspace_not_seeded, and nothing ran",
      why(t2),
    );
    check(/did not come back from the sandbox/.test(t2.mcpText ?? ""), "the refusal says the files did not come back", why(t2));
    const t2b = await gw.runTool("echo again");
    check(t2b.ran === false && t2b.event?.block_reason === "workspace_not_seeded", "so is every later call on that lease", why(t2b));

    await gw.classifyRequest(newTurn("run the tests again"));
    const t3 = await gw.runTool("cat kept.txt");
    const lease3 = t3.event?.lease_id;
    const recovered = events("axis.sandbox_release").find((e) => e.lease_id === lease1 && e.synced);
    check(recovered && (recovered.sync_back?.retries ?? []).length === 0, "turn 3 synced turn 1's lease back, undamaged", JSON.stringify(recovered));
    const seed3 = events("axis.workspace_seed").find((s) => s.lease_id === lease3);
    check(seed3?.source_lease_id === lease1 && !seed3.refused && seed3.files >= 1, "turn 3's lease is seeded from turn 1's", JSON.stringify(seed3));
    check(t3.ran === true && out(t3).trim() === "synced-after-it-gave-up", "turn 3 sees the file", why(t3));
  });

  console.log(`\n${fails === 0 ? "SYNC RE-EXPORT PROBE: PASS" : `SYNC RE-EXPORT PROBE: ${fails} FAILED`}`);
  process.exitCode = fails === 0 ? 0 : 1;
}

main().catch((e) => {
  console.error(`SYNC RE-EXPORT PROBE: ERROR ${e.stack || e}`);
  process.exitCode = 2;
});
