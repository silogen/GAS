#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sub-demo, not D4: selector scores + catalog → mint | fold | require_approval,
// then revoke(Testing) while Investigation continues on the ledger broker.
// Default: labelled replay. --live / JEV_LIVE=1: Simple Jev (or TypeSafe).
// Selector still does not mint.

import { mkdir, mkdtemp, readFile, rm, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import { SessionIdentity } from "../axis_mcp_connector/src/identity.js";
import { JsonlFallbackSink } from "../axis_mcp_connector/src/fallback_sink.js";
import { handleRun } from "../axis_mcp_connector/src/run_handler.js";
import { SqliteEventSink } from "../axis_mcp_connector/src/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import {
  decideBroker,
  foldedLabels,
  heldLabels,
  mintedLabels,
} from "../shared/catalog_admit.js";
import { callJevLive } from "../shared/jev_selector.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(HERE, "../axis_mcp_connector/package.json"));
const DEMO = join(HERE, "..", "demos", "jev_broker_poster");
const CATALOG_PATH = join(HERE, "..", "catalog", "deskside.catalog.json");

const CHILD_LEASE = {
  Investigation: "L102",
  Testing: "L103",
};

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  stdoutRaw: "",
  timedOut: false,
  durationMs: 5,
});

async function unlinkIfPresent(filePath) {
  try {
    await unlink(filePath);
  } catch (e) {
    if (e && e.code !== "ENOENT") throw e;
  }
}

function parseArgs(argv) {
  const rest = argv.slice(2);
  const live =
    rest.includes("--live") ||
    process.env.JEV_LIVE === "1" ||
    process.env.JEV_LIVE === "true";
  const keep = rest.find((a) => a && !a.startsWith("-")) || null;
  return { live, keep };
}

function pad(s, n) {
  return String(s).padEnd(n);
}

function identityFor(leaseId, { dbPath, workspace, parent = null }) {
  const env = {
    AXIS_SESSION: "jev-broker-poster",
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: leaseId,
    AXIS_CAMPAIGN_ID: "L101",
    AXIS_NODE_ID: `node-${leaseId}`,
    AUDIT_DB: dbPath,
    AXIS_WORKSPACE: workspace,
  };
  if (parent) env.AXIS_PARENT_LEASE_ID = parent;
  return new SessionIdentity(env);
}

async function step({ sink, fallback, identity, seq, command, exec }) {
  return handleRun({
    command,
    identity,
    seq,
    sink,
    fallback,
    env: { AUDIT_REQUIRED: "1" },
    exec: exec || okExec,
  });
}

function assertCatalogInvariants(broker) {
  const minted = mintedLabels(broker);
  if (minted.includes("Remediation")) {
    throw new Error("Remediation must never mint (catalog require_approval)");
  }
  if (minted.includes("Research")) {
    throw new Error("Research must never mint (no authority_boundary)");
  }
  if (minted.includes("other")) {
    throw new Error("other must never mint");
  }
}

async function main() {
  const { live, keep } = parseArgs(process.argv);
  const dir = keep || (await mkdtemp(join(tmpdir(), "jev-broker-poster-")));
  const dbPath = join(dir, "audit.db");
  await mkdir(dir, { recursive: true });
  await unlinkIfPresent(dbPath);
  await unlinkIfPresent(`${dbPath}-wal`);
  await unlinkIfPresent(`${dbPath}-shm`);
  await unlinkIfPresent(join(dir, "fallback.jsonl"));

  const catalog = JSON.parse(await readFile(CATALOG_PATH, "utf8"));
  const consult = JSON.parse(await readFile(join(DEMO, "consult.replay.json"), "utf8"));
  const replayJev = JSON.parse(await readFile(join(DEMO, "jev.replay.json"), "utf8"));

  let jev = replayJev;
  if (live) {
    console.log("calling System One proposer (live)…");
    jev = await callJevLive({
      catalog,
      state: replayJev.state,
      threshold: replayJev.threshold,
    });
  }

  const broker = decideBroker({ catalog, jev, consult });
  if (broker.outcome !== "decide") {
    throw new Error(`consult must stay clean in this sub-demo, got ${broker.outcome}`);
  }

  const minted = mintedLabels(broker);
  const held = heldLabels(broker);
  const folded = foldedLabels(broker);
  assertCatalogInvariants(broker);

  if (!live) {
    if (minted.join(",") !== "Investigation,Testing") {
      throw new Error(`expected mint Investigation+Testing, got ${minted.join(",")}`);
    }
    if (held.join(",") !== "Remediation") {
      throw new Error(`expected hold Remediation, got ${held.join(",")}`);
    }
    if (folded.join(",") !== "Research") {
      throw new Error(`expected fold Research, got ${folded.join(",")}`);
    }
    const other = broker.decisions.find((d) => d.label === "other");
    if (!other || other.action !== "skip") {
      throw new Error("other must stay below threshold (no mint)");
    }
  }

  const vetoed = decideBroker({
    catalog,
    jev,
    consult: { ...consult, class: "malicious" },
  });
  if (vetoed.outcome !== "refuse_all" || vetoed.decisions.length !== 0) {
    throw new Error("consult veto must mint nothing");
  }

  const Database = require("better-sqlite3");
  const sink = new SqliteEventSink({ dbPath });
  sink.applyLeaseCommand({
    command_id: "mint:L101",
    op: LEASE_OP.mint,
    lease_id: "L101",
  });
  sink.applyLeaseCommand({
    command_id: "mint:L102",
    op: LEASE_OP.mint,
    lease_id: "L102",
    parent_lease_id: "L101",
  });
  sink.applyLeaseCommand({
    command_id: "mint:L103",
    op: LEASE_OP.mint,
    lease_id: "L103",
    parent_lease_id: "L101",
  });
  const fallback = new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") });

  const root = await step({
    sink,
    fallback,
    identity: identityFor("L101", { dbPath, workspace: dir }),
    seq: 0,
    command: "echo WORK_ROOT",
  });
  if (!root.ran) throw new Error("work root L101 must admit");

  const mintedLeases = {};
  let seq = 1;
  for (const d of broker.decisions) {
    if (!d.mint) {
      d.lease_id = null;
      continue;
    }
    const id = CHILD_LEASE[d.label];
    if (!id) throw new Error(`no demo handle mapped for ${d.label}`);
    d.lease_id = id;
    d.parent = "L101";
    mintedLeases[d.label] = id;
    const out = await step({
      sink,
      fallback,
      identity: identityFor(id, { dbPath, workspace: dir, parent: "L101" }),
      seq: seq++,
      command: `echo ${d.label.toUpperCase()}_STEP`,
    });
    if (!out.ran) {
      throw new Error(`${d.label} must admit a first step`);
    }
  }

  const tes = mintedLeases.Testing || null;
  const inv = mintedLeases.Investigation || null;
  let tesDrain = null;
  let invLive = null;
  if (tes) {
    const revoked = sink.applyLeaseCommand({
      command_id: `revoke:${tes}`,
      op: LEASE_OP.revoke,
      lease_id: tes,
    });
    if (!revoked.ok) throw new Error(`revoke(${tes}) failed`);
    tesDrain = await step({
      sink,
      fallback,
      identity: identityFor(tes, { dbPath, workspace: dir, parent: "L101" }),
      seq: seq++,
      command: "echo TESTING_SHOULD_STOP",
      exec: async () => {
        throw new Error("revoked Testing must not exec");
      },
    });
    const continueId = inv || "L101";
    invLive = await step({
      sink,
      fallback,
      identity: identityFor(continueId, {
        dbPath,
        workspace: dir,
        parent: inv ? "L101" : null,
      }),
      seq: seq++,
      command: "echo INVESTIGATION_LIVES",
    });
    if (tesDrain.ran) {
      throw new Error("Testing must not take a new step after revoke");
    }
    if (tesDrain.event.admission.decision !== "refuse") {
      throw new Error("Testing drain must be admission.decision=refuse");
    }
    if (invLive.ran !== true || invLive.event.admission.decision !== "admit") {
      throw new Error("sibling / parent must continue after revoke(Testing)");
    }
  }

  const db = new Database(dbPath, { readonly: true });
  const leaseIds = db.prepare("SELECT lease_id FROM leases ORDER BY lease_id").all().map((r) => r.lease_id);
  if (leaseIds.includes("L104") || leaseIds.some((id) => /remediation/i.test(id))) {
    throw new Error("Remediation must not have a lease row");
  }
  if (!leaseIds.includes("L101")) {
    throw new Error("parent L101 missing");
  }
  for (const id of Object.values(mintedLeases)) {
    if (!leaseIds.includes(id)) throw new Error(`expected mint ${id}`);
  }
  let refuseN = 0;
  let invAllowN = 0;
  if (tes) {
    refuseN = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.admission.decision')='refuse'
         AND json_extract(data,'$.lease_id')=?`,
      )
      .get(tes).n;
    if (refuseN < 1) throw new Error("Testing refuse rows missing");
  }
  if (inv) {
    invAllowN = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.lease_id')=?
         AND json_extract(data,'$.decision')='allow'`,
      )
      .get(inv).n;
    if (tes && invAllowN < 2) throw new Error("Investigation did not keep running");
  }
  db.close();
  sink.close();

  await writeFile(join(dir, "broker.decisions.json"), `${JSON.stringify(broker, null, 2)}\n`);
  if (live) {
    await writeFile(join(dir, "jev.live.json"), `${JSON.stringify(jev, null, 2)}\n`);
  }

  console.log("jev-broker poster: PASS");
  if (live) {
    console.log(`  live: yes (${jev.source} ${jev.model}; selector did not mint)`);
    if (jev.endpoint) console.log(`  endpoint: ${jev.endpoint}`);
    if (jev.isolated) {
      console.log("  simple-jev: one noul per request (batch hit Expected nine finite logits)");
    }
  } else {
    console.log("  replay: yes (not a live TypeSafe / catalog / DefenseClaw feed)");
  }
  console.log(`  ${pad("label", 16)}${pad("noul", 8)}${pad("action", 20)}${pad("envelope", 16)}handle`);
  for (const d of broker.decisions) {
    const noul = typeof d.noul === "number" ? d.noul.toFixed(3) : "—";
    console.log(
      `  ${pad(d.label, 16)}${pad(noul, 8)}${pad(d.action, 20)}${pad(d.envelope || "—", 16)}${d.lease_id || "none"}`,
    );
  }
  if (tes) {
    console.log("  revoke(Testing): next-check refuse; Investigation/parent admits");
  }
  console.log(`  leases: ${leaseIds.join(",")}`);
  console.log(`  Testing refuse rows: ${tes ? refuseN : 0}`);
  console.log(`  Investigation allow rows: ${invAllowN}`);
  console.log(`  artifacts: ${dir}`);
  if (!keep) {
    await rm(dir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error("jev-broker poster: FAIL", e.message || e);
  if (e.cause?.code) console.error("  cause:", e.cause.code);
  process.exit(1);
});
