#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// HP evidence for explicit resume. Not a feature.
//
// Arms:
//   death  — spawn a worker, kill it, reconnect. Pass = process died, unset
//            AXIS_LEASE_ID is resume_unresolved naming the root, AXIS_LEASE_ID
//            reuses lease_id with a new handle, AXIS_NEW_WORK mints a clean root.
//   thaw   — spawn a worker and leave it alive. If the pid is still up, exit 2
//            INCONCLUSIVE (sleep survival is not reconnect). Do not report pass.
//   revoke — death, then present the killed root after revoke → lease_revoked.
//   expire — death with a short TTL, then present after the window → lease_expired.
//
// Lid-close on a laptop is this same script with a human suspend in place of kill.

import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";

import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ensureLeaseWorkspace, stateRootFromAuditDb } from "../shared/state_namespace.js";

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  timedOut: false,
  durationMs: 1,
});

/** Stands in for `cat marker.txt` in the call's lease workspace. */
const readMarker = async (_command, ctx = {}) => {
  const path = ctx.cwd ? join(ctx.cwd, "marker.txt") : null;
  const text = path && existsSync(path) ? readFileSync(path, "utf8") : "";
  return { code: text ? 0 : 1, stdout: text, stderr: "", stderrRaw: "", timedOut: false, durationMs: 1 };
};

function identity(session, extra = {}) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "harness",
    ...extra,
  });
}

function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(path, ms = 10_000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (existsSync(path)) return JSON.parse(await readFile(path, "utf8"));
    await sleep(50);
  }
  throw new Error(`timeout waiting for ${path}`);
}

async function workerMain() {
  const dir = process.env.HARNESS_DIR;
  const dbPath = join(dir, "audit.db");
  const ttlSec = Number(process.env.AXIS_LEASE_TTL_SEC || 604800);
  const sink = new SqliteEventSink({ dbPath, ttlSec });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });
  const env = { AUDIT_DB: dbPath, AXIS_WORKSPACE: dir, AUDIT_REQUIRED: "1" };
  const out = await handleRun({
    command: "echo marker",
    identity: identity("worker", env),
    seq: 0,
    sink,
    fallback,
    env,
    exec: okExec,
  });
  if (!out.ran) throw new Error(`worker did not run: ${out.event?.admission?.reason}`);
  const lease_id = out.receipt.lease_id;
  const stateRoot = stateRootFromAuditDb(dbPath);
  const ws = ensureLeaseWorkspace(stateRoot, lease_id);
  await writeFile(join(ws, "marker.txt"), "saved-work\n");
  await writeFile(
    join(dir, "status.json"),
    `${JSON.stringify({ pid: process.pid, lease_id, dbPath, dir }, null, 2)}\n`,
  );
  sink.close();
  setInterval(() => {}, 60_000);
}

async function runReconnect(dir, dbPath, extraEnv, session) {
  const sink = new SqliteEventSink({ dbPath, ttlSec: Number(process.env.AXIS_LEASE_TTL_SEC || 604800) });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback2.jsonl") });
  const env = {
    AUDIT_DB: dbPath,
    AXIS_WORKSPACE: dir,
    AUDIT_REQUIRED: "1",
    ...extraEnv,
  };
  const out = await handleRun({
    command: "cat marker.txt",
    identity: identity(session, env),
    seq: 0,
    sink,
    fallback,
    env,
    stateRoot: stateRootFromAuditDb(dbPath),
    exec: readMarker,
  });
  sink.close();
  return out;
}

function killQuiet(procOrPid) {
  try {
    if (procOrPid && typeof procOrPid.kill === "function") procOrPid.kill("SIGKILL");
    else if (procOrPid) process.kill(procOrPid, "SIGKILL");
  } catch {
    /* already gone */
  }
}

async function waitGone(pid, ms = 5_000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (!alive(pid)) return true;
    await sleep(50);
  }
  return !alive(pid);
}

async function rmQuiet(dir) {
  try {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  } catch {
    /* Windows WAL/shm can linger; evidence already printed */
  }
}

function fail(msg) {
  console.log(`FAIL ${msg}`);
  process.exit(1);
}

function pass(msg) {
  console.log(`OK ${msg}`);
}

async function spawnWorker({ thaw = false, ttlSec } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "resume-harness-"));
  const child = spawn(process.execPath, [fileURLToPath(import.meta.url)], {
    env: {
      ...process.env,
      HARNESS_WORKER: "1",
      HARNESS_DIR: dir,
      HARNESS_THAW: thaw ? "1" : "0",
      ...(ttlSec ? { AXIS_LEASE_TTL_SEC: String(ttlSec) } : {}),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout?.resume();
  child.stderr.on("data", (b) => process.stderr.write(b));
  const status = await waitFor(join(dir, "status.json"));
  return { dir, child, status };
}

async function armDeath() {
  const { dir, child, status } = await spawnWorker();
  const { pid, lease_id, dbPath } = status;
  killQuiet(child);
  if (!(await waitGone(pid))) fail(`pid ${pid} still alive after SIGKILL`);
  pass(`worker ${pid} died`);

  const unset = await runReconnect(dir, dbPath, {}, "reconnect-unset");
  if (unset.ran) fail("unset AXIS_LEASE_ID ran after death (silent attach/mint)");
  if (unset.event.admission.reason !== "resume_unresolved") {
    fail(`expected resume_unresolved, got ${unset.event.admission.reason}`);
  }
  pass("unset reconnect is resume_unresolved");

  const resume = await runReconnect(dir, dbPath, { AXIS_LEASE_ID: lease_id }, "reconnect-resume");
  if (!resume.ran) fail(`explicit resume refused: ${resume.event?.admission?.reason}`);
  if (resume.receipt.lease_id !== lease_id) fail("resume changed lease_id");
  pass("explicit resume keeps lease_id with a new handle");
  if (resume.result.stdout !== "saved-work\n") fail("explicit resume does not see the worker's marker.txt");
  pass("explicit resume reads the worker's marker.txt back");

  const fresh = await runReconnect(dir, dbPath, { AXIS_NEW_WORK: "1" }, "reconnect-new");
  if (!fresh.ran) fail(`AXIS_NEW_WORK refused: ${fresh.event?.admission?.reason}`);
  if (fresh.receipt.lease_id === lease_id) fail("AXIS_NEW_WORK reused the declined root");
  if (fresh.result.stdout !== "") fail("AXIS_NEW_WORK sees the declined work's marker.txt");
  pass("AXIS_NEW_WORK sees none of the declined work's files");
  const sink = new SqliteEventSink({ dbPath });
  const row = sink.leases().get(fresh.receipt.lease_id);
  sink.close();
  if (row.parent_lease_id != null || row.campaign_id !== row.lease_id) {
    fail("AXIS_NEW_WORK did not mint a clean root");
  }
  pass("AXIS_NEW_WORK minted a clean root");
  killQuiet(child);
  await rmQuiet(dir);
  console.log("RESUME HARNESS: PASS (death)");
}

async function armThaw() {
  const { dir, child, status } = await spawnWorker({ thaw: true });
  if (alive(status.pid)) {
    console.log("INCONCLUSIVE: worker pid still alive (thaw, not reconnect)");
    killQuiet(child);
    await rmQuiet(dir);
    process.exit(2);
  }
  fail("thaw arm: worker died unexpectedly; cannot call this INCONCLUSIVE");
}

async function armRevoke() {
  const { dir, child, status } = await spawnWorker();
  killQuiet(child);
  if (!(await waitGone(status.pid))) fail(`pid ${status.pid} still alive after SIGKILL`);
  const sink = new SqliteEventSink({ dbPath: status.dbPath });
  sink.applyLeaseCommand({
    command_id: `revoke:${status.lease_id}`,
    op: LEASE_OP.revoke,
    lease_id: status.lease_id,
  });
  sink.close();
  const out = await runReconnect(
    dir,
    status.dbPath,
    { AXIS_LEASE_ID: status.lease_id },
    "reconnect-revoked",
  );
  if (out.event.admission.reason !== "lease_revoked") {
    fail(`expected lease_revoked, got ${out.event.admission.reason}`);
  }
  pass("revoke while away is lease_revoked");
  killQuiet(child);
  await rmQuiet(dir);
  console.log("RESUME HARNESS: PASS (revoke)");
}

async function armExpire() {
  const { dir, child, status } = await spawnWorker({ ttlSec: 1 });
  killQuiet(child);
  if (!(await waitGone(status.pid))) fail(`pid ${status.pid} still alive after SIGKILL`);
  await sleep(1200);
  const out = await runReconnect(
    dir,
    status.dbPath,
    { AXIS_LEASE_ID: status.lease_id, AXIS_LEASE_TTL_SEC: "1" },
    "reconnect-expired",
  );
  if (out.event.admission.reason !== "lease_expired") {
    fail(`expected lease_expired, got ${out.event.admission.reason}`);
  }
  if (out.event.admission.reason === "lease_revoked") fail("expiry collapsed into revoke");
  pass("expire while away is lease_expired");
  killQuiet(child);
  await rmQuiet(dir);
  console.log("RESUME HARNESS: PASS (expire)");
}

const arm = process.argv[2] || "death";
if (process.env.HARNESS_WORKER === "1") {
  await workerMain();
} else if (arm === "death") {
  await armDeath();
} else if (arm === "thaw") {
  await armThaw();
} else if (arm === "revoke") {
  await armRevoke();
} else if (arm === "expire") {
  await armExpire();
} else {
  fail(`unknown arm ${arm} (death|thaw|revoke|expire)`);
}
