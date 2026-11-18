#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// D4 poster: two lease trees on the D3 SQLite graph. Replayed Cisco verdict
// keys revoke(L-A). L-A-child refuses the next renew. Sibling L-B still admits.
// Drain is a next-check — call N already inside AXIS is not killed.
// Beat 3 (watcher/scancel) is NOT shown. Not a new authority store.
//
// Usage: ATTESTATION_CHOKEPOINT=verified node two_tree_poster.mjs [workdir]
// Exit 0 = poster assertions hold. Does not need Claude.

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm } from "node:fs/promises";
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

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../package.json"));
const Database = require("better-sqlite3");
const FIXTURE = join(HERE, "..", "demos", "two_tree_poster", "cisco-verdict.replay.json");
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

function digestFile(buf) {
  return `sha256:${createHash("sha256").update(buf).digest("hex")}`;
}

function pythonBin() {
  for (const bin of ["python3", "python"]) {
    const probe = spawnSync(bin, ["--version"], { encoding: "utf8" });
    if (probe.status === 0) return bin;
  }
  return null;
}

async function step({ sink, fallback, identity, seq, command, exec, policyDigest }) {
  return handleRun({
    command,
    identity,
    seq,
    trace: null,
    sink,
    fallback,
    env: { AUDIT_REQUIRED: "1", ATTESTATION_CHOKEPOINT: "verified" },
    policyDigest: policyDigest ?? null,
    exec: exec || okExec,
  });
}

export async function runTwoTreePoster({ workdir, env = process.env } = {}) {
  const door = productionAbortIfUnverified(env);
  if (door.abort) {
    throw new Error(
      `door not verified (ATTESTATION_CHOKEPOINT=${door.chokepoint}); poster will not run`,
    );
  }

  const keep = Boolean(workdir);
  const dir = workdir || (await mkdtemp(join(tmpdir(), "two-tree-poster-")));
  if (keep) {
    await mkdir(dir, { recursive: true });
  }
  const dbPath = join(dir, "audit.db");
  const raw = await readFile(FIXTURE);
  const fixture = JSON.parse(raw.toString("utf8"));
  if (fixture.replay !== true) {
    throw new Error("fixture must be marked replay=true");
  }
  const policyDigest = digestFile(raw);

  const sink = new SqliteEventSink({ dbPath });
  if (!sink.ok()) {
    throw new Error("sqlite sink failed to open");
  }
  const auth = sink.leases();
  auth.apply({ command_id: `mint:${ROOT_A}`, op: LEASE_OP.mint, lease_id: ROOT_A });
  auth.apply({
    command_id: `mint:${CHILD_A}`,
    op: LEASE_OP.mint,
    lease_id: CHILD_A,
    parent_lease_id: ROOT_A,
  });
  auth.apply({ command_id: `mint:${ROOT_B}`, op: LEASE_OP.mint, lease_id: ROOT_B });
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

  const a0 = await step({
    sink, fallback, identity: idA, seq: 0, command: "echo TREE_A_STEP_0",
  });
  const a1 = await step({
    sink, fallback, identity: idChild, seq: 0, command: "echo TREE_A_CHILD",
  });
  const b0 = await step({
    sink, fallback, identity: idB, seq: 0, command: "echo TREE_B_STEP_0",
  });
  if (!a0.ran || !a1.ran || !b0.ran) {
    throw new Error("setup steps must admit");
  }

  const revoked = sink.applyLeaseCommand({
    command_id: "poster-revoke-L-A",
    op: LEASE_OP.revoke,
    lease_id: ROOT_A,
  });
  if (!revoked.ok || revoked.lease.state !== LEASE_STATE.DRAINING) {
    throw new Error("revoke(L-A) must leave L-A DRAINING");
  }

  const noExec = async () => {
    throw new Error("drain must not exec");
  };
  const aDrain = await step({
    sink, fallback, identity: idA, seq: 1, command: "echo TREE_A_SHOULD_STOP",
    exec: noExec, policyDigest,
  });
  const childDrain = await step({
    sink, fallback, identity: idChild, seq: 1, command: "echo CHILD_SHOULD_STOP",
    exec: noExec, policyDigest,
  });
  const bLive = await step({
    sink, fallback, identity: idB, seq: 1, command: "echo TREE_B_LIVES",
  });

  if (aDrain.ran || childDrain.ran) {
    throw new Error("affected tree must not take a new step after revoke");
  }
  for (const row of [aDrain, childDrain]) {
    if (row.event.admission.decision !== "refuse") {
      throw new Error("drain must be admission.decision=refuse");
    }
    if (row.event.admission.reason !== "lease_revoked") {
      throw new Error("drain must be reason=lease_revoked");
    }
    if (row.event.admission.policy_digest !== policyDigest) {
      throw new Error("refuse must stamp the replay file digest");
    }
    if (!Array.isArray(row.event.admission.evidence)) {
      throw new Error("evidence[] must be an array");
    }
    const liveKinds = new Set(["policy", "envelope", "chokepoint", "harness", "memory"]);
    for (const item of row.event.admission.evidence) {
      if (!liveKinds.has(item.kind)) {
        throw new Error(`unexpected evidence kind ${item.kind}`);
      }
    }
  }
  if (bLive.ran !== true || bLive.event.admission.decision !== "admit") {
    throw new Error("sibling must live");
  }
  if (bLive.event.admission.policy_digest != null) {
    throw new Error("sibling admit must not carry the replay digest");
  }

  const snapA = auth.get(ROOT_A);
  const snapChild = auth.get(CHILD_A);
  const snapB = auth.get(ROOT_B);
  if (snapA.state !== LEASE_STATE.DRAINING || snapA.lease_epoch !== 1) {
    throw new Error("L-A snapshot must be DRAINING epoch 1");
  }
  if (snapChild.state !== LEASE_STATE.ACTIVE || snapChild.parent_lease_id !== ROOT_A) {
    throw new Error("L-A-child stays ACTIVE under L-A (refuse is next renew, not a state rewrite)");
  }
  if (snapB.state !== LEASE_STATE.ACTIVE || snapB.parent_lease_id != null) {
    throw new Error("L-B snapshot must stay ACTIVE root");
  }

  sink.close();

  const db = new Database(dbPath, { readonly: true });
  const refuse = db
    .prepare(
      `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
       AND json_extract(data,'$.admission.decision')='refuse'
       AND json_extract(data,'$.admission.reason')='lease_revoked'`,
    )
    .get();
  const errors = db
    .prepare(
      `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
       AND json_extract(data,'$.outcome')='command_error'`,
    )
    .get();
  const sibling = db
    .prepare(
      `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
       AND json_extract(data,'$.lease_id')=?
       AND json_extract(data,'$.decision')='allow'`,
    )
    .get(ROOT_B);
  db.close();

  if (refuse.n < 2) {
    throw new Error("WHERE admission.decision='refuse' AND reason='lease_revoked' returned too few rows");
  }
  if (errors.n !== 0) {
    throw new Error("poster must not mix command_error into the refuse filter");
  }
  if (sibling.n < 2) {
    throw new Error("sibling tree did not keep running");
  }

  const py = pythonBin();
  if (!py) {
    throw new Error("python3 (or python) required for query_refusals.py");
  }
  const queried = spawnSync(py, [QUERY, dbPath, "--lease", ROOT_A], { encoding: "utf8" });
  if (queried.status !== 0) {
    throw new Error(`query_refusals.py failed: ${queried.stderr || queried.stdout}`);
  }
  if (!queried.stdout.includes("reason=lease_revoked")) {
    throw new Error("query_refusals.py did not show reason=lease_revoked");
  }

  return {
    dir,
    keep,
    policyDigest,
    refuseRows: refuse.n,
    siblingAllowRows: sibling.n,
    query: queried.stdout,
    lineage: fixture.lineage,
  };
}

async function main() {
  const keepDir = process.argv[2];
  const out = await runTwoTreePoster({ workdir: keepDir, env: process.env });
  console.log("two-tree poster: PASS");
  console.log("  replay: yes (not a live DefenseClaw feed; does not prove detection)");
  console.log("  drain: next-check (call N not interrupted)");
  console.log("  Beat 3 watcher/scancel: not shown (next increment)");
  console.log(`  refuse rows (lease_revoked): ${out.refuseRows}`);
  console.log(`  sibling L-B allow rows: ${out.siblingAllowRows}`);
  console.log(`  lineage: ${out.lineage}`);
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
    console.error("two-tree poster: FAIL", e.message || e);
    process.exit(1);
  });
}
