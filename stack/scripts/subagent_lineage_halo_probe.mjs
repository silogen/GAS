#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for a subagent's lineage with the broker as its own process:
// brokerd, a parent unified gateway with GAS_BROKER_SOCKET, a subagent spawned
// under the parent's turn with spawn_subagent_session.sh, and the subagent's own
// unified gateway on the lease it was handed. Each call runs under host AXIS
// with its lease's policy, without lease limits (GAS_LEASE_LIMITS=off: they
// need a delegated cgroup, and lease_policy_halo_probe.mjs checks them). Checks:
//   - the broker mints the subagent's lease under the parent's turn, no wider;
//   - the subagent's own turn is minted under that lease, not the work-root,
//     and no wider, and AXIS enforces it: a write in its workspace is refused
//     under ReadOnly and goes through under ExecuteLocal;
//   - revoking the parent's turn reaches the subagent's turn, and the
//     subagent's next call is refused before AXIS;
//   - no gateway opens a ledger, and the spawn records no campaign mismatch.
//
//   source platforms/halo/env.sh          (AXIS with workspace_read_only)
//   node scripts/subagent_lineage_halo_probe.mjs      (KEEP=1 keeps the run dir)

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { retireLeaseCone } from "../gateway/tool_plane/broker.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";

const BROKERD = fileURLToPath(new URL("../broker/brokerd.mjs", import.meta.url));
const SPAWN = fileURLToPath(new URL("./spawn_subagent_session.sh", import.meta.url));
const INVESTIGATE = "investigate and read the logs to inspect the bug";
const TEST = "run the tests and check the build";
const WRITE = "echo written > probe_written.txt && cat probe_written.txt";

let fails = 0;
const check = (ok, what, detail) => {
  if (ok) {
    console.log(`  PASS  ${what}`);
  } else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};

function startBrokerd(env, ready, logPath) {
  const child = spawn(process.execPath, [BROKERD], { env, stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  child.stderr.on("data", (c) => {
    log += c;
    writeFileSync(logPath, log);
  });
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 15_000;
    const tick = setInterval(() => {
      if (ready.every((p) => existsSync(p))) {
        clearInterval(tick);
        resolve(child);
      } else if (Date.now() > deadline) {
        clearInterval(tick);
        child.kill("SIGTERM");
        reject(new Error(`brokerd did not start:\n${log.slice(-2000)}`));
      }
    }, 100);
    child.once("exit", (code) => {
      clearInterval(tick);
      reject(new Error(`brokerd exited ${code}:\n${log.slice(-2000)}`));
    });
  });
}

function stop(child) {
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise((done) => {
    child.once("exit", () => done());
    child.kill("SIGTERM");
  });
}

/** spawn_subagent_session.sh; the sub-session prints the env it was handed. */
function spawnSubagent(env) {
  const handed =
    "const e = process.env; process.stdout.write(JSON.stringify({ lease: e.AXIS_LEASE_ID ?? null, envelope: e.AXIS_ENVELOPE ?? null, campaign: e.AXIS_CAMPAIGN_ID ?? null }))";
  return new Promise((resolve) => {
    const child = spawn("bash", [SPAWN, "--", process.execPath, "-e", handed], { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (c) => (stdout += c));
    child.stderr.on("data", (c) => (stderr += c));
    child.on("close", (code) => {
      let handedEnv = null;
      try {
        handedEnv = JSON.parse(stdout);
      } catch {
        // reported by the caller's checks
      }
      resolve({ code, stderr: stderr.trim(), handed: handedEnv });
    });
  });
}

async function main() {
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  const run = mkdtempSync("/tmp/gas-subagent-probe-");
  const broker = {
    ledger: join(run, "ledger.db"),
    gateway: join(run, "b-gw.sock"),
    helper: join(run, "b-helper.sock"),
    proxy: join(run, "b-proxy.sock"),
  };
  let brokerd = null;
  const gateways = [];
  let kept = process.env.KEEP === "1";
  try {
    brokerd = await startBrokerd(
      {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        GAS_LAYOUT: "user",
        BROKER_AUDIT_DB: broker.ledger,
        BROKER_GATEWAY_SOCKET: broker.gateway,
        BROKER_HELPER_SOCKET: broker.helper,
        BROKER_PROXY_SOCKET: broker.proxy,
        AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
      },
      [broker.gateway, broker.helper, broker.proxy],
      join(run, "broker.log"),
    );
    const common = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: "/tmp",
      GAS_BROKER_SOCKET: broker.gateway,
      AXIS_USER: "probe",
      AXIS_WORKSPACE: run,
      GAS_POLICY_ENGINES: "none",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      GAS_LEASE_LIMITS: "off",
      ...(process.env.AXIS_BIN ? { AXIS_BIN: process.env.AXIS_BIN } : {}),
      ...(process.env.AXIS_POLICY_DIR ? { AXIS_POLICY_DIR: process.env.AXIS_POLICY_DIR } : {}),
    };
    const gatewayEnv = (name, extra = {}) => {
      mkdirSync(join(run, name), { recursive: true });
      return { ...common, AUDIT_DB: join(run, name, "audit.db"), AXIS_STATE_ROOT: join(run, name, "state"), ...extra };
    };
    const open = (env) => {
      const gw = createUnifiedGateway({ env });
      gateways.push(gw);
      return gw;
    };
    console.log(`  axis ${common.AXIS_BIN || "axis (PATH)"}`);

    const parent = open(gatewayEnv("parent", { AXIS_SESSION: "probe-parent" }));
    check(parent.sink.ok(), "the parent gateway's ledger is the broker process");
    const db = () => new Database(broker.ledger, { readonly: true });
    const lease = (id) => {
      const d = db();
      try {
        return d.prepare("SELECT lease_id, parent_lease_id, envelope, state FROM leases WHERE lease_id = ?").get(id) ?? null;
      } finally {
        d.close();
      }
    };

    /** One subagent: a turn in the parent, a spawn under it, and the subagent's own turn and calls. */
    const subagent = async (name, parentTask, asked) => {
      await parent.classifyRequest({ messages: [{ role: "user", content: parentTask }] });
      const parentCall = await parent.runTool(`echo ${name}-parent`);
      const turn = parent.identity.turnLeaseId;
      check(parentCall.ran === true && Boolean(turn), `${name}: the parent's turn runs`, `ran=${parentCall.ran} block=${parentCall.event?.block_reason}`);
      const spawned = await spawnSubagent({
        ...gatewayEnv(`${name}-spawn`),
        AXIS_PARENT_LEASE_ID: turn,
        AXIS_ENVELOPE: asked,
      });
      check(spawned.code === 0 && Boolean(spawned.handed?.lease), `${name}: spawn_subagent_session.sh mints the subagent's lease through the broker`, spawned.stderr);
      const handed = spawned.handed ?? {};
      const sub = open(gatewayEnv(name, { AXIS_SESSION: `probe-${name}`, AXIS_LEASE_ID: handed.lease, AXIS_ENVELOPE: handed.envelope }));
      await sub.classifyRequest({ messages: [{ role: "user", content: TEST }] });
      const write = await sub.runTool(WRITE);
      const own = lease(write.event?.lease_id);
      return { turn, spawned, handed, sub, write, own };
    };

    console.log("\n== 1. A subagent asking for ExecuteLocal under a ReadOnly turn");
    const ro = await subagent("readonly", INVESTIGATE, "ExecuteLocal");
    check(lease(ro.turn)?.envelope === "ReadOnly", "the parent's turn is ReadOnly", JSON.stringify(lease(ro.turn)));
    check(
      ro.handed.envelope === "ReadOnly" && lease(ro.handed.lease)?.parent_lease_id === ro.turn,
      "the subagent's lease is ReadOnly, under the parent's turn",
      JSON.stringify(lease(ro.handed.lease)),
    );
    check(/no wider than its parent/.test(ro.spawned.stderr), "the spawn says why it got less than it asked for", ro.spawned.stderr);
    check(ro.handed.campaign === null, "the spawn claims no campaign", JSON.stringify(ro.handed));
    check(
      ro.own?.parent_lease_id === ro.handed.lease && ro.own?.envelope === "ReadOnly",
      "its own turn, classified ExecuteLocal, is minted under its lease as ReadOnly",
      JSON.stringify(ro.own),
    );
    const denied = /Permission denied|Read-only file system/i.test(ro.write.result?.stderr ?? "");
    check(
      ro.write.ran === true && ro.write.result?.code !== 0 && denied && !/written/.test(ro.write.result?.stdout ?? ""),
      "AXIS refuses its write in the workspace",
      `ran=${ro.write.ran} code=${ro.write.result?.code} out=${JSON.stringify(ro.write.result?.stdout ?? "")} ` +
        `err=${JSON.stringify((ro.write.result?.stderr ?? "").slice(0, 200))}` +
        (ro.write.result?.code === 0 ? " (this AXIS lets ReadOnly write its workspace: it needs workspace_read_only)" : ""),
    );
    const revoked = retireLeaseCone(parent.sink, ro.turn);
    check(
      revoked.includes(ro.handed.lease) && revoked.includes(ro.write.event?.lease_id),
      "revoking the parent's turn revokes the subagent's lease and its own turn",
      JSON.stringify(revoked),
    );
    const late = await ro.sub.runTool("echo after-revoke");
    check(
      late.ran === false && late.event?.block_reason === "lease_revoked",
      "the subagent's next call is refused at admission",
      `ran=${late.ran} block=${late.event?.block_reason}`,
    );

    console.log("\n== 2. A subagent asking for ExecuteLocal under an ExecuteLocal turn");
    const ex = await subagent("execlocal", TEST, "ExecuteLocal");
    check(lease(ex.turn)?.envelope === "ExecuteLocal", "the parent's turn is ExecuteLocal", JSON.stringify(lease(ex.turn)));
    check(ex.handed.envelope === "ExecuteLocal", "the subagent's lease is ExecuteLocal", JSON.stringify(lease(ex.handed.lease)));
    check(
      ex.own?.parent_lease_id === ex.handed.lease && ex.own?.envelope === "ExecuteLocal",
      "its own turn is minted under its lease as ExecuteLocal",
      JSON.stringify(ex.own),
    );
    check(
      ex.write.ran === true && ex.write.result?.code === 0 && /written/.test(ex.write.result?.stdout ?? ""),
      "AXIS lets its write in the workspace through",
      `ran=${ex.write.ran} code=${ex.write.result?.code} err=${JSON.stringify((ex.write.result?.stderr ?? "").slice(0, 200))}`,
    );

    console.log("\n== 3. The ledger");
    const gatewayLedgers = ["parent", "readonly", "execlocal", "readonly-spawn", "execlocal-spawn"].filter((n) =>
      existsSync(join(run, n, "audit.db")),
    );
    check(gatewayLedgers.length === 0, "no gateway or spawn opened a ledger of its own", gatewayLedgers.join(","));
    const d = db();
    const mismatches = d.prepare("SELECT COUNT(*) AS n FROM events WHERE event = 'axis.lineage.campaign_mismatch'").get().n;
    const tree = d.prepare("SELECT lease_id, parent_lease_id, envelope, state FROM leases ORDER BY rowid").all();
    d.close();
    check(mismatches === 0, "no campaign mismatch is recorded", `${mismatches} event(s)`);
    const names = new Map([
      [ro.turn, "parent turn 1"],
      [ro.handed.lease, "readonly subagent"],
      [ro.write.event?.lease_id, "its own turn"],
      [ex.turn, "parent turn 2"],
      [ex.handed.lease, "execlocal subagent"],
      [ex.write.event?.lease_id, "its own turn"],
    ]);
    console.log("\n  lease tree (broker ledger):");
    const print = (row, depth) => {
      const label = `${"  ".repeat(depth)}${row.parent_lease_id ? names.get(row.lease_id) ?? "catalog child" : "work-root"}`;
      console.log(`    ${label.padEnd(26)} ${row.lease_id}  ${String(row.envelope ?? "-").padEnd(12)} ${row.state}`);
      for (const child of tree.filter((r) => r.parent_lease_id === row.lease_id)) print(child, depth + 1);
    };
    for (const root of tree.filter((r) => !r.parent_lease_id)) print(root, 0);
  } catch (e) {
    fails += 1;
    kept = true;
    console.log(`  FAIL  ${e.message}`);
  } finally {
    for (const gw of gateways.reverse()) await gw.close().catch(() => {});
    await stop(brokerd);
    if (fails === 0 && !kept) rmSync(run, { recursive: true, force: true });
    else console.log(`\n  logs and ledger kept in ${run}`);
  }
}

await main().catch((e) => {
  fails += 1;
  console.log(`  FAIL  ${e.message}`);
});
console.log(fails === 0 ? "\nsubagent lineage probe: all checks passed" : `\nsubagent lineage probe: ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
