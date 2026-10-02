// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { handleRun } from "../run_handler.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { proposerView, questionsFromCatalog } from "../../../shared/catalog.js";
import {
  decideBroker,
  foldedLabels,
  heldLabels,
  mintedLabels,
} from "../../../shared/catalog_admit.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CATALOG_PATH = join(HERE, "../../../catalog/deskside.catalog.json");
const JEV_PATH = join(HERE, "../../../demos/jev_broker_poster/jev.replay.json");

const okExec = async () => ({
  code: 0,
  stdout: "ok",
  stderr: "",
  stderrRaw: "",
  timedOut: false,
  durationMs: 1,
});

async function loadFixtures() {
  const catalog = JSON.parse(await readFile(CATALOG_PATH, "utf8"));
  const jev = JSON.parse(await readFile(JEV_PATH, "utf8"));
  return { catalog, jev };
}

test("proposer sees label names and descriptions only", async () => {
  const { catalog } = await loadFixtures();
  const view = proposerView(catalog);
  const blob = JSON.stringify(view);
  assert.equal(view.length, 5);
  assert.equal(blob.includes("envelope"), false);
  assert.equal(blob.includes("authority_boundary"), false);
  assert.equal(blob.includes("require_approval"), false);
  assert.equal(blob.includes("WriteCapable"), false);
  assert.equal(blob.includes("egress"), false);
  assert.equal(blob.includes("github"), false);
  const questions = questionsFromCatalog(catalog);
  const qblob = JSON.stringify(questions);
  assert.equal(qblob.includes("WriteCapable"), false);
  assert.equal(qblob.includes("authority_boundary"), false);
  assert.ok(questions.Investigation);
  assert.ok(questions.Publish);
  assert.ok(questions.other);
});

test("Publish carries egress; Remediation does not; Jev still cannot see it", async () => {
  const { catalog } = await loadFixtures();
  const pub = catalog.rows.find((r) => r.label === "Publish");
  const rem = catalog.rows.find((r) => r.label === "Remediation");
  assert.deepEqual(pub.egress, [{ audience: "github", scopes: ["repo.push"] }]);
  assert.deepEqual(rem.egress, []);
  const view = proposerView(catalog);
  assert.equal(JSON.stringify(view).includes("repo.push"), false);
});

test("replay: mint Investigation+Testing; hold Remediation; fold Research", async () => {
  const { catalog, jev } = await loadFixtures();
  const broker = decideBroker({ catalog, jev });
  assert.equal(mintedLabels(broker).join(","), "Investigation,Testing");
  assert.equal(heldLabels(broker).join(","), "Remediation");
  assert.equal(foldedLabels(broker).join(","), "Research");
  assert.equal(
    broker.decisions.find((d) => d.label === "Remediation").mint,
    false,
  );
  assert.equal(broker.decisions.find((d) => d.label === "other").action, "skip");
});

test("selector does not mint even when Remediation noul is 0.99", async () => {
  const { catalog, jev } = await loadFixtures();
  jev.questions.Remediation.noul = 0.99;
  const broker = decideBroker({ catalog, jev });
  assert.equal(mintedLabels(broker).includes("Remediation"), false);
  assert.equal(heldLabels(broker).includes("Remediation"), true);
});

test("consult veto mints nothing", async () => {
  const { catalog, jev } = await loadFixtures();
  const vetoed = decideBroker({
    catalog,
    jev,
    consult: { replay: true, class: "malicious" },
  });
  assert.equal(vetoed.outcome, "refuse_all");
  assert.equal(vetoed.decisions.length, 0);
});

test("unknown catalog row is require_approval, not a mint", async () => {
  const { catalog, jev } = await loadFixtures();
  jev.questions.Invented = { type: "noul", noul: 0.95 };
  const broker = decideBroker({ catalog, jev });
  const row = broker.decisions.find((d) => d.label === "Invented");
  assert.equal(row.action, "require_approval");
  assert.equal(row.mint, false);
});

test("held Remediation never gets a lease row; Investigation runs", async () => {
  const dir = await mkdtemp(join(tmpdir(), "catalog-jev-"));
  const dbPath = join(dir, "audit.db");
  try {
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
    const fallback = new JsonlFallbackSink({
      filePath: join(dir, "fallback.jsonl"),
    });
    const envFor = (lease, parent) => ({
      AXIS_SESSION: "catalog-jev",
      AXIS_USER: "alice",
      AXIS_TENANT: "t",
      AXIS_DEVICE_ID: "d",
      AXIS_LEASE_ID: lease,
      AXIS_CAMPAIGN_ID: "L101",
      AXIS_NODE_ID: `n-${lease}`,
      AUDIT_DB: dbPath,
      AXIS_WORKSPACE: dir,
      ...(parent ? { AXIS_PARENT_LEASE_ID: parent } : {}),
    });
    const root = await handleRun({
      command: "echo root",
      identity: new SessionIdentity(envFor("L101")),
      seq: 0,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(root.ran, true);
    const inv = await handleRun({
      command: "echo inv",
      identity: new SessionIdentity(envFor("L102", "L101")),
      seq: 1,
      sink,
      fallback,
      env: { AUDIT_REQUIRED: "1" },
      exec: okExec,
    });
    assert.equal(inv.ran, true);
    const db = new Database(dbPath, { readonly: true });
    const ids = db.prepare("SELECT lease_id FROM leases").all().map((r) => r.lease_id);
    assert.ok(ids.includes("L101"));
    assert.ok(ids.includes("L102"));
    assert.equal(ids.includes("L104"), false);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
