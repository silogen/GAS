#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Follow-up to jev_broker_poster.mjs: the same broker decision and ledger,
// but every admitted step runs in its lease's own Firecracker microVM through
// the same LeaseSandboxPool as axis_mcp_connector/src/server.js with
// SANDBOX_SOCKET (without its assurance check and release events).
// revoke(Testing) refuses L103's next step, which destroys L103's microVM;
// L101 and L102 keep theirs, and their state.
//
// Needs a running session-sandbox helper: use run_jev_microvm_poster.sh.
//   SANDBOX_SOCKET     helper control socket
//   SANDBOX_STATE_DIR  helper state_dir (read for Firecracker pids)
//   DEMO_PAUSE_MS      pause between sections, for recording (default 0)

import { existsSync, readFileSync } from "node:fs";
import { mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import { release } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import { SessionIdentity } from "../axis_mcp_connector/src/identity.js";
import { JsonlFallbackSink } from "../axis_mcp_connector/src/fallback_sink.js";
import { LeaseSandboxPool, RELEASE_ON } from "../axis_mcp_connector/src/lease_sandbox.js";
import { handleRun } from "../axis_mcp_connector/src/run_handler.js";
import { SqliteEventSink } from "../axis_mcp_connector/src/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { decideBroker, foldedLabels, heldLabels, mintedLabels } from "../shared/catalog_admit.js";
import { controlRequest } from "../isolation_sandbox/client/isolation_sandbox.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../axis_mcp_connector/package.json"));
const DEMO = join(HERE, "..", "demos", "jev_broker_poster");
const CATALOG_PATH = join(HERE, "..", "catalog", "deskside.catalog.json");
const LABEL = { L101: "parent", L102: "Investigation", L103: "Testing" };
const CHILD_LEASE = { Investigation: "L102", Testing: "L103" };

const socketPath = process.env.SANDBOX_SOCKET;
const stateDir = process.env.SANDBOX_STATE_DIR;
const pauseMs = Number(process.env.DEMO_PAUSE_MS || 0);
const pause = () => new Promise((r) => setTimeout(r, pauseMs));
const pad = (s, n) => String(s).padEnd(n);

function section(title) {
  console.log(`\n${title}`);
}

function firecrackerPid(sandboxId) {
  try {
    return Number(readFileSync(join(stateDir, sandboxId, "pid"), "utf8").trim());
  } catch {
    return null;
  }
}

const alive = (pid) => pid !== null && existsSync(`/proc/${pid}`);

async function liveMicrovms() {
  const body = await controlRequest(socketPath, { operation: "list" });
  return body.handles
    .map((h) => ({ lease: h.lease?.lease_id, sandbox: h.sandbox_id, pid: firecrackerPid(h.sandbox_id) }))
    .sort((a, b) => a.lease.localeCompare(b.lease));
}

function printMicrovms(vms) {
  console.log(`  ${pad("lease", 7)}${pad("label", 16)}${pad("microVM", 22)}firecracker pid`);
  for (const vm of vms) {
    console.log(`  ${pad(vm.lease, 7)}${pad(LABEL[vm.lease], 16)}${pad(vm.sandbox, 22)}${vm.pid} (running)`);
  }
}

async function main() {
  if (!socketPath || !stateDir) throw new Error("set SANDBOX_SOCKET and SANDBOX_STATE_DIR");
  const dir = resolve(process.argv[2] || "artifacts/jev-microvm");
  const dbPath = join(dir, "audit.db");
  const stateRoot = join(dir, "state");
  await mkdir(stateRoot, { recursive: true });
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, join(dir, "fallback.jsonl")]) {
    await unlink(f).catch(() => {});
  }

  const catalog = JSON.parse(await readFile(CATALOG_PATH, "utf8"));
  const consult = JSON.parse(await readFile(join(DEMO, "consult.replay.json"), "utf8"));
  const jev = JSON.parse(await readFile(join(DEMO, "jev.replay.json"), "utf8"));
  const broker = decideBroker({ catalog, jev, consult });
  if (mintedLabels(broker).join(",") !== "Investigation,Testing") {
    throw new Error(`expected mint Investigation+Testing, got ${mintedLabels(broker).join(",")}`);
  }

  const sink = new SqliteEventSink({ dbPath });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const released = [];
  const pool = new LeaseSandboxPool({
    socketPath,
    sessionId: "jev-microvm-poster",
    log: (line) => {
      if (line.startsWith("released")) released.push(line);
    },
  });

  let seq = 0;
  const identityFor = (leaseId) =>
    new SessionIdentity({
      AXIS_SESSION: "jev-microvm-poster",
      AXIS_USER: "alice",
      AXIS_TENANT: "t",
      AXIS_DEVICE_ID: "d",
      AXIS_LEASE_ID: leaseId,
      AXIS_CAMPAIGN_ID: "L101",
      AXIS_NODE_ID: `node-${leaseId}`,
      AUDIT_DB: dbPath,
      ...(leaseId === "L101" ? {} : { AXIS_PARENT_LEASE_ID: "L101" }),
    });
  // One tool call, as server.js's `run` tool does it with SANDBOX_SOCKET.
  const execCalls = [];
  const step = async (leaseId, command) => {
    const identity = identityFor(leaseId);
    const out = await handleRun({
      command,
      identity,
      seq: seq++,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      stateRoot,
      exec: (cmd, ctx = {}) => {
        execCalls.push(leaseId);
        return pool.exec({ command: cmd, workspace: ctx.cwd, lease: identity.lineage });
      },
    });
    if (RELEASE_ON.has(out.event.block_reason)) {
      await pool.release(identity.lineage.lease_id, { reason: out.event.block_reason });
    }
    return out;
  };

  try {
    console.log("jev-microvm poster: one Firecracker microVM per lease");
    console.log("  replay: yes (same broker input as jev-broker poster)");
    console.log(
      `  broker: mint ${mintedLabels(broker).map((l) => `${l}→${CHILD_LEASE[l]}`).join(", ")}; ` +
        `hold ${heldLabels(broker).join(",")}; fold ${foldedLabels(broker).join(",")}`,
    );
    for (const [id, parent] of [["L101", undefined], ["L102", "L101"], ["L103", "L101"]]) {
      sink.applyLeaseCommand({
        command_id: `mint:${id}`,
        op: LEASE_OP.mint,
        lease_id: id,
        ...(parent ? { parent_lease_id: parent } : {}),
      });
    }
    await pause();

    section("[1] first step of each lease boots that lease's microVM");
    console.log(`  host kernel: ${release()}`);
    console.log(`  ${pad("lease", 7)}${pad("label", 16)}${pad("admission", 11)}${pad("microVM", 22)}output`);
    const firstVm = {};
    for (const id of ["L101", "L102", "L103"]) {
      const out = await step(id, `echo "$(uname -n) kernel $(uname -r)"; echo "${LABEL[id]} notes" > notes.txt`);
      if (!out.ran || out.result.code !== 0) {
        throw new Error(`${id} first step failed: ${out.result?.stderr || out.event.block_reason}`);
      }
      firstVm[id] = out.result.sandboxId;
      console.log(
        `  ${pad(id, 7)}${pad(LABEL[id], 16)}${pad(out.event.admission.decision, 11)}` +
          `${pad(out.result.sandboxId, 22)}${out.result.stdout.trim()}`,
      );
    }
    await pause();

    section("[2] live microVMs (helper list)");
    const before = await liveMicrovms();
    printMicrovms(before);
    const l103 = before.find((vm) => vm.lease === "L103");
    if (before.length !== 3 || !l103 || !alive(l103.pid)) throw new Error("expected three live microVMs");
    await pause();

    section("[3] revoke(Testing)");
    const revoked = sink.applyLeaseCommand({ command_id: "revoke:L103", op: LEASE_OP.revoke, lease_id: "L103" });
    if (!revoked.ok) throw new Error("revoke(L103) failed");
    console.log(`  ledger: L103 ${revoked.lease.state}`);
    const execsBefore = execCalls.length;
    const refused = await step("L103", "echo TESTING_SHOULD_STOP");
    if (refused.ran || execCalls.length !== execsBefore) throw new Error("revoked Testing must not exec");
    console.log(
      `  L103 next step: admission=${refused.event.admission.decision} ` +
        `block_reason=${refused.event.block_reason}; nothing reached its microVM`,
    );
    for (const line of released) console.log(`  connector: ${line}`);
    const exited = !alive(l103.pid);
    console.log(`  firecracker pid ${l103.pid}: ${exited ? "exited" : "STILL RUNNING"}`);
    if (!exited) throw new Error("L103 microVM must be destroyed");
    await pause();

    section("[4] live microVMs after revoke");
    const after = await liveMicrovms();
    printMicrovms(after);
    if (after.map((vm) => vm.lease).join(",") !== "L101,L102") throw new Error("L101 and L102 must stay");
    for (const vm of after) {
      const was = before.find((b) => b.lease === vm.lease);
      if (vm.sandbox !== was.sandbox || vm.pid !== was.pid) throw new Error(`${vm.lease} microVM changed`);
    }
    await pause();

    section("[5] Investigation and parent continue in the same microVMs");
    for (const id of ["L102", "L101"]) {
      const out = await step(id, "cat notes.txt");
      if (!out.ran || out.result.code !== 0 || out.result.sandboxId !== firstVm[id]) {
        throw new Error(`${id} must continue in ${firstVm[id]}`);
      }
      console.log(
        `  ${pad(id, 7)}${pad(LABEL[id], 16)}${pad(out.event.admission.decision, 11)}` +
          `${pad(out.result.sandboxId, 22)}notes.txt: ${out.result.stdout.trim()}`,
      );
    }

    const Database = require("better-sqlite3");
    const db = new Database(dbPath, { readonly: true });
    const count = (lease, where) =>
      db
        .prepare(
          `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
           AND json_extract(data,'$.lease_id')=? AND ${where}`,
        )
        .get(lease).n;
    const testingRefused = count("L103", "json_extract(data,'$.admission.decision')='refuse'");
    const investigationAllowed = count("L102", "json_extract(data,'$.decision')='allow'");
    db.close();
    if (testingRefused < 1 || investigationAllowed < 2) throw new Error("ledger rows missing");

    await writeFile(join(dir, "broker.decisions.json"), `${JSON.stringify(broker, null, 2)}\n`);
    console.log("\njev-microvm poster: PASS");
    console.log(`  Testing refuse rows: ${testingRefused}`);
    console.log(`  Investigation allow rows: ${investigationAllowed}`);
    console.log(`  artifacts: ${dir}`);
  } finally {
    await pool.closeAll();
    sink.close();
  }
}

main().catch((e) => {
  console.error("jev-microvm poster: FAIL", e.message || e);
  process.exit(1);
});
