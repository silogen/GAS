#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Follow-up to jev_broker_poster.mjs: the same broker decision and ledger,
// but every admitted step runs in the session's one Firecracker microVM
// through the gateway's SessionSandboxExecutor, each lease in its own
// directory under its own envelope policy. revoke(Testing) refuses L103's
// next step: L103's directory is synced back to the host and the VM keeps
// running for L101 and L102. Session end syncs them back and destroys it.
//
// Needs a running session-sandbox helper: use run_session_microvm_demo.sh.
//   SANDBOX_SOCKET     helper control socket
//   SANDBOX_STATE_DIR  helper state_dir (read for Firecracker pids)
//   DEMO_PAUSE_MS      pause between sections, for recording (default 0)

import { existsSync, readFileSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { release } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { RELEASE_ON, SessionSandboxExecutor } from "../gateway/tool_plane/session_sandbox.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { SqliteEventSink, buildSandboxRelease } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { decideBroker, foldedLabels, heldLabels, mintedLabels } from "../shared/catalog_admit.js";
import { policyPathForEnvelope } from "../shared/envelope_policy.js";
import { controlRequest } from "../isolation_sandbox/client/isolation_sandbox.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../package.json"));
const DEMO = join(HERE, "..", "demos", "jev_broker_poster");
const CATALOG_PATH = join(HERE, "..", "catalog", "deskside.catalog.json");
const POLICY_ENV = { AXIS_POLICY_DIR: process.env.AXIS_POLICY_DIR || join(HERE, "..", "platforms", "halo") };
const LEASES = {
  L101: { label: "parent", envelope: "ReadOnly" },
  L102: { label: "Investigation", envelope: "ReadOnly" },
  L103: { label: "Testing", envelope: "ExecuteLocal" },
};
const CHILD_LEASE = { Investigation: "L102", Testing: "L103" };

const socketPath = process.env.SANDBOX_SOCKET;
const stateDir = process.env.SANDBOX_STATE_DIR;
const pauseMs = Number(process.env.DEMO_PAUSE_MS || 0);
const pause = () => new Promise((r) => setTimeout(r, pauseMs));
const pad = (s, n) => String(s).padEnd(n);
const section = (title) => console.log(`\n${title}`);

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
  return body.handles.map((h) => ({ sandbox: h.sandbox_id, session: h.session_id, pid: firecrackerPid(h.sandbox_id) }));
}

async function main() {
  if (!socketPath || !stateDir) throw new Error("set SANDBOX_SOCKET and SANDBOX_STATE_DIR");
  const dir = resolve(process.argv[2] || "artifacts/session-microvm-revoke");
  const dbPath = join(dir, "audit.db");
  const stateRoot = join(dir, "state");
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, join(dir, "fallback.jsonl")]) await rm(f, { force: true });
  await rm(stateRoot, { recursive: true, force: true });
  await mkdir(stateRoot, { recursive: true });

  const catalog = JSON.parse(await readFile(CATALOG_PATH, "utf8"));
  const consult = JSON.parse(await readFile(join(DEMO, "consult.replay.json"), "utf8"));
  const jev = JSON.parse(await readFile(join(DEMO, "jev.replay.json"), "utf8"));
  const broker = decideBroker({ catalog, jev, consult });
  if (mintedLabels(broker).join(",") !== "Investigation,Testing") {
    throw new Error(`expected mint Investigation+Testing, got ${mintedLabels(broker).join(",")}`);
  }

  const sink = new SqliteEventSink({ dbPath });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const identityFor = (leaseId) =>
    new SessionIdentity({
      AXIS_SESSION: "session-microvm-revoke",
      AXIS_USER: "alice",
      AXIS_TENANT: "t",
      AXIS_DEVICE_ID: "d",
      AXIS_LEASE_ID: leaseId,
      AXIS_CAMPAIGN_ID: "L101",
      AXIS_NODE_ID: `node-${leaseId}`,
      AUDIT_DB: dbPath,
      ...(leaseId === "L101" ? {} : { AXIS_PARENT_LEASE_ID: "L101" }),
    });
  const released = [];
  const executor = new SessionSandboxExecutor({
    socketPath,
    sessionId: "session-microvm-revoke",
    stateRoot,
    requireAssurance: "high",
    onRelease: (r) => {
      released.push(r);
      sink.emit(buildSandboxRelease(identityFor(r.leaseId), r));
    },
  });

  let seq = 0;
  const execCalls = [];
  // One tool call, as the gateway's `run` tool does it with SANDBOX_SOCKET.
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
        return executor.exec({
          command: cmd,
          workspace: ctx.cwd,
          lease: identity.lineage,
          policyPath: policyPathForEnvelope(LEASES[leaseId].envelope, POLICY_ENV),
          env: {},
        });
      },
    });
    if (RELEASE_ON.has(out.event.block_reason)) {
      await executor.release(identity.lineage.lease_id, { reason: out.event.block_reason });
    }
    return out;
  };
  const row = (id, out, text) =>
    console.log(
      `  ${pad(id, 7)}${pad(LEASES[id].label, 15)}${pad(LEASES[id].envelope, 14)}` +
        `${pad(out.result?.sandboxId ?? "-", 22)}${text}`,
    );

  try {
    console.log("session-microvm revoke demo: one Firecracker microVM per session, a policy per lease");
    console.log("  replay: yes (same broker input as jev-broker poster)");
    console.log(
      `  broker: mint ${mintedLabels(broker).map((l) => `${l}→${CHILD_LEASE[l]}`).join(", ")}; ` +
        `hold ${heldLabels(broker).join(",")}; fold ${foldedLabels(broker).join(",")}`,
    );
    for (const [id, parent] of [["L101"], ["L102", "L101"], ["L103", "L101"]]) {
      sink.applyLeaseCommand({ command_id: `mint:${id}`, op: LEASE_OP.mint, lease_id: id, ...(parent ? { parent_lease_id: parent } : {}) });
    }
    await pause();

    section("[1] each lease's first step: same microVM, own directory, own policy");
    console.log(`  host kernel: ${release()}`);
    console.log(`  ${pad("lease", 7)}${pad("label", 15)}${pad("policy", 14)}${pad("microVM", 22)}output`);
    const ids = new Set();
    for (const id of Object.keys(LEASES)) {
      const out = await step(
        id,
        `echo "kernel $(uname -r) in $(pwd)"; (echo "${LEASES[id].label} notes" > notes.txt && echo "notes.txt written") || echo "write blocked"`,
      );
      if (!out.ran) throw new Error(`${id} first step refused: ${out.event.block_reason}`);
      ids.add(out.result.sandboxId);
      row(id, out, out.result.stdout.trim().split("\n").join("; "));
      const wrote = out.result.stdout.includes("notes.txt written");
      if (wrote !== (LEASES[id].envelope === "ExecuteLocal")) throw new Error(`${id}: write must follow its ${LEASES[id].envelope} policy`);
    }
    if (ids.size !== 1) throw new Error(`expected one microVM for the session, got ${[...ids].join(",")}`);
    const [sandboxId] = ids;
    await pause();

    section("[2] live microVMs (helper list)");
    const before = await liveMicrovms();
    for (const vm of before) console.log(`  ${pad(vm.sandbox, 22)}session=${vm.session} firecracker pid ${vm.pid}`);
    if (before.length !== 1 || before[0].sandbox !== sandboxId || !alive(before[0].pid)) throw new Error("expected one live microVM");
    const vmPid = before[0].pid;
    console.log(`  host state/L103/notes.txt before revoke: ${existsSync(join(stateRoot, "L103", "notes.txt")) ? "present" : "absent (only in the VM)"}`);
    await pause();

    section("[3] revoke(Testing)");
    const revoked = sink.applyLeaseCommand({ command_id: "revoke:L103", op: LEASE_OP.revoke, lease_id: "L103" });
    if (!revoked.ok) throw new Error("revoke(L103) failed");
    console.log(`  ledger: L103 ${revoked.lease.state}`);
    const execsBefore = execCalls.length;
    const refused = await step("L103", "echo TESTING_SHOULD_STOP");
    if (refused.ran || execCalls.length !== execsBefore) throw new Error("revoked Testing must not exec");
    console.log(
      `  L103 next step: admission=${refused.event.admission.decision} block_reason=${refused.event.block_reason}; nothing reached the VM`,
    );
    const r103 = released.find((r) => r.leaseId === "L103");
    if (!r103 || r103.reason !== "lease_revoked") throw new Error("L103 must be released");
    console.log(`  gateway: L103 synced back (${r103.synced?.files} files) and released; the VM stays up`);
    const notes103 = join(stateRoot, "L103", "notes.txt");
    if (!existsSync(notes103)) throw new Error("L103's notes.txt must be on the host after release");
    console.log(`  host state/L103/notes.txt: present ("${readFileSync(notes103, "utf8").trim()}")`);
    if (!alive(vmPid)) throw new Error("the session microVM must keep running");
    console.log(`  firecracker pid ${vmPid}: still running`);
    await pause();

    section("[4] Investigation and parent continue in the same microVM");
    for (const id of ["L102", "L101"]) {
      const out = await step(id, "ls");
      if (!out.ran || out.result.code !== 0 || out.result.sandboxId !== sandboxId) throw new Error(`${id} must continue in ${sandboxId}`);
      row(id, out, `ls: ${out.result.stdout.trim().split("\n").join(" ")}`);
    }
    await pause();

    section("[5] session end: the rest synced back, the microVM destroyed");
    await executor.close();
    const exited = !alive(vmPid);
    console.log(`  released: ${released.map((r) => `${r.leaseId} (${r.reason})`).join(", ")}`);
    console.log(`  firecracker pid ${vmPid}: ${exited ? "exited" : "STILL RUNNING"}`);
    if (!exited) throw new Error("the microVM must be destroyed at session end");
    if ((await liveMicrovms()).length !== 0) throw new Error("no microVM may be left");

    const Database = require("better-sqlite3");
    const db = new Database(dbPath, { readonly: true });
    const toolcalls = db
      .prepare("SELECT json_extract(data,'$.lease_id') l, json_extract(data,'$.sandbox.id') s, json_extract(data,'$.admission.decision') a FROM events WHERE event='axis.toolcall' ORDER BY id")
      .all();
    const releases = db
      .prepare("SELECT json_extract(data,'$.lease_id') l, json_extract(data,'$.reason') r FROM events WHERE event='axis.sandbox_release' ORDER BY id")
      .all();
    db.close();
    const ran = toolcalls.filter((t) => t.s);
    if (ran.length !== 5 || ran.some((t) => t.s !== sandboxId)) throw new Error("every admitted call must name the one sandbox");
    if (!toolcalls.some((t) => t.l === "L103" && t.a === "refuse")) throw new Error("L103 refusal row missing");
    const releaseRows = releases.map((r) => `${r.l}:${r.r}`).sort().join(",");
    if (releaseRows !== "L101:session_end,L102:session_end,L103:lease_revoked") throw new Error(`release rows: ${releaseRows}`);

    await writeFile(join(dir, "broker.decisions.json"), `${JSON.stringify(broker, null, 2)}\n`);
    console.log("\nsession-microvm revoke demo: PASS");
    console.log(`  toolcall rows naming ${sandboxId}: ${ran.length}`);
    console.log(`  sandbox_release rows: ${releaseRows}`);
    console.log(`  artifacts: ${dir}`);
  } finally {
    await executor.close();
    sink.close();
  }
}

main().catch((e) => {
  console.error("session-microvm revoke demo: FAIL", e.message || e);
  process.exit(1);
});
