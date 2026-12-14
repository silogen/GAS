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
import { assertCatalog, loadCatalogFile, proposerView, questionsFromCatalog } from "../../../shared/catalog.js";
import {
  capMintToEnvelope,
  childGrantsFromCatalog,
  classifyTurnEnvelope,
  decideBroker,
  foldedLabels,
  heldLabels,
  mintedLabels,
  turnGrantFromCatalog,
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

test("assertCatalog requires dense role_id ordinals", () => {
  assert.throws(
    () =>
      assertCatalog({
        rows: [
          {
            label: "Investigation",
            description: "x",
            envelope: "ReadOnly",
            authority_boundary: true,
            project: "local",
            approval: "allow",
            egress: [],
          },
        ],
      }),
    /role_id/,
  );
});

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
  assert.equal(blob.includes("role_id"), false);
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

const GITHUB = [{ audience: "github", scopes: ["repo.push"] }];

test("broker turn grant: capped at the category's row, that row's egress only, ReadOnly without a row", () => {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const grant = (proposal) => turnGrantFromCatalog(catalog, proposal);
  assert.equal(grant({ envelope: "WriteCapable", category: "Testing" }).envelope, "ExecuteLocal");
  assert.deepEqual(grant({ envelope: "ExecuteLocal", category: null, egress: GITHUB }), {
    envelope: "ReadOnly",
    approval: null,
    egress: [],
  });
  assert.equal(grant({ envelope: "ExecuteLocal", category: "Admin" }).envelope, "ReadOnly");
  assert.equal(grant({ envelope: "toString", category: "Testing" }).envelope, "ReadOnly");
  assert.deepEqual(grant({ envelope: "WriteCapable", category: "Publish", egress: GITHUB, approval: "allow" }), {
    envelope: "WriteCapable",
    approval: "require_approval",
    egress: GITHUB,
  });
  assert.deepEqual(grant({ envelope: "WriteCapable", category: "Publish", egress: [] }).egress, []);
  assert.deepEqual(grant({ envelope: "ExecuteLocal", category: "Testing", egress: GITHUB }).egress, []);
  assert.deepEqual(grant({ envelope: "ReadOnly", category: "Publish", egress: GITHUB }), {
    envelope: "ReadOnly",
    approval: "require_approval",
    egress: [],
  });
  assert.equal(turnGrantFromCatalog(null, { envelope: "ExecuteLocal", category: "Testing" }).envelope, "ReadOnly");
});

test("broker subagent grant: without a category, what it asks for, left to its parent's cap; with one, that row's cap too", () => {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const grant = (proposal) => turnGrantFromCatalog(catalog, { subagent: true, ...proposal });
  assert.deepEqual(grant({ envelope: "WriteCapable", category: null, egress: GITHUB, approval: "allow" }), {
    envelope: "WriteCapable",
    approval: "allow",
    egress: [],
  });
  assert.equal(grant({ envelope: "WriteCapable", category: "Testing" }).envelope, "ExecuteLocal");
  assert.equal(grant({ envelope: "ExecuteLocal", category: "Admin" }).envelope, "ReadOnly", "a label the catalog lacks");
  assert.equal(grant({ envelope: "toString", category: null }).envelope, "ReadOnly");
  assert.equal(turnGrantFromCatalog(catalog, { envelope: "WriteCapable", category: null }).envelope, "ReadOnly", "a turn without a category");
});

test("broker child grants: the row's envelope, egress and capabilities, or no lease", () => {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const [testing, unknown, research, held, claimed, skipped] = childGrantsFromCatalog(catalog, [
    { label: "Testing", mint: true, envelope: "WriteCapable", egress: GITHUB, axis: ["gpu", "rocm"], role_id: 9 },
    { label: "Admin", mint: true, envelope: "ReadOnly" },
    { label: "Research", mint: true, envelope: "ReadOnly" },
    { label: "Remediation", mint: true, envelope: "WriteCapable" },
    { label: "Remediation", mint: true, envelope: "WriteCapable", reason: "approved" },
    { label: "Investigation", mint: false, action: "skip", reason: "below_threshold" },
  ]);
  assert.deepEqual(
    [testing.mint, testing.envelope, testing.egress, testing.axis, testing.role_id],
    [true, "ExecuteLocal", [], ["rocm"], 1],
  );
  assert.deepEqual([unknown.mint, unknown.reason], [false, "unknown_catalog_row"]);
  assert.deepEqual([research.mint, research.reason], [false, "no_authority_boundary"]);
  assert.deepEqual([held.mint, held.reason], [false, "catalog_require_approval"]);
  assert.deepEqual([claimed.mint, claimed.reason], [false, "catalog_require_approval"], "an approval the gateway claims is not the broker's evidence");
  const [approved] = childGrantsFromCatalog(catalog, [{ label: "Remediation", mint: true, approval_id: "a1" }], {
    approved: (d) => d.approval_id === "a1",
  });
  assert.deepEqual([approved.mint, approved.envelope], [true, "WriteCapable"], "one the broker holds an approval for mints");
  assert.deepEqual(skipped, { label: "Investigation", mint: false, action: "skip", reason: "below_threshold" });
  assert.deepEqual(childGrantsFromCatalog(catalog, [{ label: "Testing", mint: true, axis: [] }])[0].axis, []);
  assert.equal(childGrantsFromCatalog(null, [{ label: "Testing", mint: true }])[0].mint, false);
});

test("broker grants leave a proposal made from the same catalog as it is", async () => {
  const { jev } = await loadFixtures();
  const catalog = loadCatalogFile(CATALOG_PATH);
  const decided = decideBroker({ catalog, jev });
  assert.deepEqual(childGrantsFromCatalog(catalog, decided.decisions), decided.decisions);
  const turn = classifyTurnEnvelope(decided);
  assert.deepEqual(turnGrantFromCatalog(catalog, turn), {
    envelope: turn.envelope,
    approval: turn.approval,
    egress: turn.egress,
  });
});

test("turn envelope caps Testing when the turn is ReadOnly", async () => {
  const { catalog, jev } = await loadFixtures();
  const broker = decideBroker({ catalog, jev });
  const capped = capMintToEnvelope(broker.decisions, "ReadOnly");
  assert.equal(capped.find((d) => d.label === "Investigation").mint, true);
  assert.equal(capped.find((d) => d.label === "Testing").mint, false);
  assert.equal(capped.find((d) => d.label === "Testing").reason, "exceeds_turn_envelope");
});

test("selector does not mint even when Remediation noul is 0.99", async () => {
  const { catalog, jev } = await loadFixtures();
  jev.questions.Remediation.noul = 0.99;
  const broker = decideBroker({ catalog, jev });
  assert.equal(mintedLabels(broker).includes("Remediation"), false);
  assert.equal(heldLabels(broker).includes("Remediation"), true);
});

function scored(noul, extra = {}) {
  const questions = Object.fromEntries(Object.entries(noul).map(([k, v]) => [k, { noul: v }]));
  return { live: true, threshold: 0.7, questions, ...extra };
}

test("rule=top picks the best label under 0.7 when it beats other (h-inv-1)", async () => {
  const { catalog } = await loadFixtures();
  const jev = scored(
    { Investigation: 0.55, Testing: 0.23, Remediation: 0.07, Research: 0.11, Publish: 0.08, other: 0.44 },
    { rule: "top" },
  );
  const broker = decideBroker({ catalog, jev });
  assert.equal(broker.rule, "top");
  assert.deepEqual(mintedLabels(broker), ["Investigation"]);
  assert.equal(broker.decisions.find((d) => d.label === "Testing").reason, "not_top");
  assert.equal(broker.decisions.find((d) => d.label === "other").selected, false);
});

test("rule=top selects nothing below the floor or when other wins", async () => {
  const { catalog } = await loadFixtures();
  const low = scored({ Investigation: 0.03, Remediation: 0.27, other: 0.2 }, { rule: "top" });
  assert.equal(decideBroker({ catalog, jev: low }).decisions.some((d) => d.selected), false);
  const other = scored({ Remediation: 0.45, Testing: 0.23, other: 0.49 }, { rule: "top" });
  assert.equal(decideBroker({ catalog, jev: other }).decisions.some((d) => d.selected), false);
  const floor = scored({ Remediation: 0.27, other: 0.1 }, { rule: "top", floor: 0.25 });
  assert.deepEqual(heldLabels(decideBroker({ catalog, jev: floor })), ["Remediation"]);
});

test("rule=top keeps the catalog decision: Publish on top is held, not minted", async () => {
  const { catalog } = await loadFixtures();
  const jev = scored({ Investigation: 0.53, Testing: 0.52, Publish: 0.56, other: 0.28 }, { rule: "top" });
  const broker = decideBroker({ catalog, jev });
  assert.deepEqual(mintedLabels(broker), []);
  assert.deepEqual(heldLabels(broker), ["Publish"]);
});

test("rule=top tie goes to the narrower envelope", async () => {
  const { catalog } = await loadFixtures();
  const jev = scored({ Remediation: 0.78, Publish: 0.78, Testing: 0.78, other: 0.3 }, { rule: "top" });
  assert.deepEqual(mintedLabels(decideBroker({ catalog, jev })), ["Testing"]);
});

test("other above threshold is none_of_these: skipped, not held", async () => {
  const { catalog } = await loadFixtures();
  const jev = scored({ Investigation: 0.02, Testing: 0.02, other: 0.77 });
  const broker = decideBroker({ catalog, jev });
  const other = broker.decisions.find((d) => d.label === "other");
  assert.equal(other.selected, false);
  assert.equal(other.reason, "none_of_these");
  assert.deepEqual(heldLabels(broker), []);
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
