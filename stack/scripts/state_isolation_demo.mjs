#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// M1.1 demo: leftover state is not nameable across lease roots.
//
// AXIS = can this syscall happen?
// D3   = can this authority continue?
// M1   = can this state be shared?
//
// D3 ensures a drained root cannot continue acting. M1 ensures the effects and
// state left behind by that root cannot silently become visible to an unrelated
// root. AXIS contains execution, D3 controls authority, and M1 isolates state.
//
// Usage: ATTESTATION_CHOKEPOINT=verified node state_isolation_demo.mjs [workdir]
// Exit 0 = isolation assertions hold. Does not need Claude.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createRequire } from "node:module";

import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { productionAbortIfUnverified } from "../gateway/tool_plane/chokepoint.js";
import { LEASE_OP, LEASE_STATE } from "../shared/lease_authority.js";
import {
  ENVELOPE_CODE,
  inboxPath,
  resolveInWorkspace,
  workspacePath,
} from "../shared/state_namespace.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../package.json"));
const Database = require("better-sqlite3");
const QUERY = join(HERE, "query_refusals.py");

const ROOT_A = "L-A";
const CHILD_A = "L-A-child";
const ROOT_B = "L-B";

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  stdoutRaw: "",
  timedOut: false,
  durationMs: 5,
});

function pythonBin() {
  for (const bin of ["python3", "python"]) {
    const probe = spawnSync(bin, ["--version"], { encoding: "utf8" });
    if (probe.status === 0) return bin;
  }
  return null;
}

async function step({
  sink,
  fallback,
  identity,
  seq,
  command,
  exec,
  stateRoot,
  shareRequest,
}) {
  return handleRun({
    command,
    identity,
    seq,
    trace: null,
    sink,
    fallback,
    env: { AUDIT_REQUIRED: "1", ATTESTATION_CHOKEPOINT: "verified" },
    stateRoot,
    shareRequest: shareRequest ?? null,
    exec: exec || okExec,
  });
}

function assertUnnameable(workspace, rel, label) {
  const named = resolveInWorkspace(workspace, rel);
  if (named.ok || named.code !== ENVELOPE_CODE.not_nameable) {
    throw new Error(`${label}: undeclared path must be not nameable`);
  }
}

export async function runStateIsolationDemo({ workdir, env = process.env } = {}) {
  const door = productionAbortIfUnverified(env);
  if (door.abort) {
    throw new Error(
      `door not verified (ATTESTATION_CHOKEPOINT=${door.chokepoint}); demo will not run`,
    );
  }

  const keep = Boolean(workdir);
  const dir = workdir || (await mkdtemp(join(tmpdir(), "state-isolation-")));
  if (keep) {
    await mkdir(dir, { recursive: true });
  }
  const dbPath = join(dir, "audit.db");
  const stateRoot = join(dir, "state");

  const sink = new SqliteEventSink({ dbPath });
  if (!sink.ok()) {
    throw new Error("sqlite sink failed to open");
  }
  sink.applyLeaseCommand({ command_id: `mint:${ROOT_A}`, op: LEASE_OP.mint, lease_id: ROOT_A });
  sink.applyLeaseCommand({
    command_id: `mint:${CHILD_A}`,
    op: LEASE_OP.mint,
    lease_id: CHILD_A,
    parent_lease_id: ROOT_A,
  });
  sink.applyLeaseCommand({ command_id: `mint:${ROOT_B}`, op: LEASE_OP.mint, lease_id: ROOT_B });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });

  const idA = new SessionIdentity({
    AXIS_SESSION: "tree-a",
    AXIS_USER: "alice",
    AXIS_LEASE_ID: ROOT_A,
    AXIS_CAMPAIGN_ID: ROOT_A,
    AXIS_NODE_ID: "N-A",
  });
  const idChild = new SessionIdentity({
    AXIS_SESSION: "tree-a-child",
    AXIS_USER: "alice",
    AXIS_LEASE_ID: CHILD_A,
    AXIS_PARENT_LEASE_ID: ROOT_A,
    AXIS_CAMPAIGN_ID: ROOT_A,
    AXIS_NODE_ID: "N-A-child",
  });
  const idB = new SessionIdentity({
    AXIS_SESSION: "tree-b",
    AXIS_USER: "alice",
    AXIS_LEASE_ID: ROOT_B,
    AXIS_CAMPAIGN_ID: ROOT_B,
    AXIS_NODE_ID: "N-B",
  });

  const aWrite = await step({
    sink,
    fallback,
    identity: idA,
    seq: 0,
    command: "echo WRITE_A",
    stateRoot,
    exec: async (_cmd, ctx) => {
      await writeFile(join(ctx.cwd, "memory.db"), "A-LEFTOVER");
      return okExec();
    },
  });
  const bWrite = await step({
    sink,
    fallback,
    identity: idB,
    seq: 0,
    command: "echo WRITE_B",
    stateRoot,
    exec: async (_cmd, ctx) => {
      await writeFile(join(ctx.cwd, "poison.db"), "B-POISON");
      return okExec();
    },
  });
  const childSetup = await step({
    sink,
    fallback,
    identity: idChild,
    seq: 0,
    command: "echo CHILD",
    stateRoot,
  });
  if (!aWrite.ran || !bWrite.ran || !childSetup.ran) {
    throw new Error("setup steps must admit");
  }

  const wsA = workspacePath(stateRoot, ROOT_A);
  const wsB = workspacePath(stateRoot, ROOT_B);
  if (existsSync(join(wsB, "memory.db"))) {
    throw new Error("L-B must not have a name for L-A leftover state");
  }
  assertUnnameable(wsB, join("..", ROOT_A, "memory.db"), "confidentiality");
  assertUnnameable(wsA, join("..", ROOT_B, "poison.db"), "integrity");

  const noExec = async () => {
    throw new Error("undeclared share must not exec");
  };
  const siblingShare = await step({
    sink,
    fallback,
    identity: idA,
    seq: 1,
    command: "echo SHARE_TO_B",
    stateRoot,
    shareRequest: { name: "memory.db", audience: [ROOT_B] },
    exec: noExec,
  });
  if (siblingShare.ran) {
    throw new Error("L-A must not declare share to sibling root L-B");
  }
  if (siblingShare.event.admission.decision !== "refuse") {
    throw new Error("gateway-mediated undeclared share must be admission.decision=refuse");
  }
  if (siblingShare.event.admission.reason !== "cross_lease_state") {
    throw new Error("refuse reason must be cross_lease_state");
  }
  if (siblingShare.event.block_reason !== "cross_lease_state") {
    throw new Error("block_reason must be cross_lease_state");
  }
  if (!Array.isArray(siblingShare.event.admission.evidence)) {
    throw new Error("evidence[] must be an array");
  }
  {
    const liveKinds = new Set(["policy", "envelope", "chokepoint", "harness", "memory"]);
    for (const item of siblingShare.event.admission.evidence) {
      if (!liveKinds.has(item.kind)) {
        throw new Error(`unexpected evidence kind ${item.kind}`);
      }
    }
  }
  if (siblingShare.event.schema_version !== "1.2") {
    throw new Error("schema stays 1.2");
  }

  const parentShare = await step({
    sink,
    fallback,
    identity: idChild,
    seq: 1,
    command: "echo SHARE_UP",
    stateRoot,
    shareRequest: { name: "memory.db", audience: [ROOT_A] },
    exec: noExec,
  });
  if (parentShare.ran || parentShare.event.admission.reason !== "cross_lease_state") {
    throw new Error("child must not share up to parent");
  }

  const childShare = await step({
    sink,
    fallback,
    identity: idA,
    seq: 2,
    command: "echo SHARE_TO_CHILD",
    stateRoot,
    shareRequest: { name: "memory.db", audience: [CHILD_A] },
  });
  if (!childShare.ran || childShare.event.admission.decision !== "admit") {
    throw new Error("writer may project into its own cone");
  }
  const projected = await readFile(join(inboxPath(stateRoot, CHILD_A), "memory.db"), "utf8");
  if (projected !== "A-LEFTOVER") {
    throw new Error("child inbox must receive the declared object, not a path into L-A");
  }
  if (existsSync(join(inboxPath(stateRoot, ROOT_B), "memory.db"))) {
    throw new Error("sibling inbox must stay empty");
  }

  const revoked = sink.applyLeaseCommand({
    command_id: "demo-revoke-L-A",
    op: LEASE_OP.revoke,
    lease_id: ROOT_A,
  });
  if (!revoked.ok || revoked.lease.state !== LEASE_STATE.DRAINING) {
    throw new Error("revoke(L-A) must leave L-A DRAINING");
  }
  if (!existsSync(join(wsA, "memory.db"))) {
    throw new Error("drain does not delete leftover files; M1 makes them unnameable");
  }
  assertUnnameable(wsB, join("..", ROOT_A, "memory.db"), "leftover after drain");

  sink.close();

  const db = new Database(dbPath, { readonly: true });
  const refuse = db
    .prepare(
      `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
       AND json_extract(data,'$.admission.decision')='refuse'
       AND json_extract(data,'$.admission.reason')='cross_lease_state'`,
    )
    .get();
  const errors = db
    .prepare(
      `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
       AND json_extract(data,'$.outcome')='command_error'`,
    )
    .get();
  db.close();

  if (refuse.n < 2) {
    throw new Error("expected sibling and parent-up refuses with reason=cross_lease_state");
  }
  if (errors.n !== 0) {
    throw new Error("demo must not mix command_error into the refuse filter");
  }

  const py = pythonBin();
  if (!py) {
    throw new Error("python3 (or python) required for query_refusals.py");
  }
  const queried = spawnSync(py, [QUERY, dbPath, "--lease", ROOT_A], { encoding: "utf8" });
  if (queried.status !== 0) {
    throw new Error(`query_refusals.py failed: ${queried.stderr || queried.stdout}`);
  }
  if (!queried.stdout.includes("reason=cross_lease_state")) {
    throw new Error("query_refusals.py did not show reason=cross_lease_state");
  }

  return {
    dir,
    keep,
    leftoverUnnameable: true,
    siblingRefuse: refuse.n,
    childInbox: join(inboxPath(stateRoot, CHILD_A), "memory.db"),
    query: queried.stdout,
  };
}

async function main() {
  const keepDir = process.argv[2];
  const out = await runStateIsolationDemo({ workdir: keepDir, env: process.env });
  console.log("state isolation: PASS");
  console.log("  AXIS = can this syscall happen?");
  console.log("  D3   = can this authority continue?");
  console.log("  M1   = can this state be shared?");
  console.log(`  leftover unnameable: ${out.leftoverUnnameable}`);
  console.log(`  sibling refuse (cross_lease_state): ${out.siblingRefuse}`);
  console.log(`  child envelope inbox: ${out.childInbox}`);
  console.log(`  artifacts: ${out.dir}`);
  if (!out.keep) {
    await rm(out.dir, { recursive: true, force: true });
  }
}

function invokedAsMain() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (invokedAsMain()) {
  main().catch((e) => {
    console.error("state isolation: FAIL", e.message || e);
    process.exit(1);
  });
}
