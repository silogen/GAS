// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { launcherChild, launcherWorkChild, runCatalogAdmit, sessionAdmitSkippedForClassify } from "../catalog_session.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { defaultCatalogPath, loadCatalogFile } from "../../../shared/catalog.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const JEV_REPLAY = join(HERE, "../../../demos/jev_broker_poster/jev.replay.json");

function identity(dir, extra = {}) {
  return new SessionIdentity({
    AXIS_SESSION: "jev-wired",
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: "L101",
    AXIS_CAMPAIGN_ID: "L101",
    AXIS_NODE_ID: "N101",
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    ...extra,
  });
}

test("AXIS_TASK unset skips Jev", async () => {
  const dir = await mkdtemp(join(tmpdir(), "jev-skip-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    const id = identity(dir);
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const out = await runCatalogAdmit({ sink, identity: id, env: {} });
    assert.equal(out.skipped, true);
    assert.equal(out.reason, "no_AXIS_TASK");
    const db = new Database(dbPath, { readonly: true });
    const n = db.prepare("SELECT COUNT(*) AS n FROM leases").get().n;
    assert.equal(n, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("AXIS_TASK without replay or live returns error, mints nothing extra", async () => {
  const dir = await mkdtemp(join(tmpdir(), "jev-miss-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    const id = identity(dir);
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const out = await runCatalogAdmit({
      sink,
      identity: id,
      env: { AXIS_TASK: "Investigate a production regression" },
    });
    assert.equal(out.skipped, false);
    assert.match(out.error, /AXIS_TASK requires/);
    const db = new Database(dbPath, { readonly: true });
    const ids = db.prepare("SELECT lease_id FROM leases").all().map((r) => r.lease_id);
    assert.deepEqual(ids, ["L101"]);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("replay on session start: mint Investigation+Testing; hold Remediation", async () => {
  const dir = await mkdtemp(join(tmpdir(), "jev-admit-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    const id = identity(dir);
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const out = await runCatalogAdmit({
      sink,
      identity: id,
      env: {
        AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
        AXIS_JEV_REPLAY: JEV_REPLAY,
        AXIS_CATALOG_LEASE_MAP: JSON.stringify({
          Investigation: "L102",
          Testing: "L103",
        }),
      },
    });
    assert.equal(out.skipped, false);
    assert.equal(out.error, undefined);
    const minted = out.authorities.filter((a) => a.mint).map((a) => a.label);
    const held = out.authorities.filter((a) => a.action === "require_approval").map((a) => a.label);
    const folded = out.authorities.filter((a) => a.action === "fold").map((a) => a.label);
    assert.deepEqual(minted, ["Investigation", "Testing"]);
    assert.ok(held.includes("Remediation"));
    assert.deepEqual(folded, ["Research"]);
    assert.equal(out.authorities.find((a) => a.label === "Remediation").lease_id, null);
    assert.equal(out.authorities.find((a) => a.label === "Investigation").lease_id, "L102");
    assert.deepEqual(launcherWorkChild(out), { lease_id: "L103" }, "Testing is the one child that may change files");
    assert.equal(launcherChild(out, "L102"), true);
    assert.equal(launcherChild(out, "L101"), false);
    const db = new Database(dbPath, { readonly: true });
    const ids = db.prepare("SELECT lease_id FROM leases ORDER BY lease_id").all().map((r) => r.lease_id);
    assert.deepEqual(ids, ["L101", "L102", "L103"]);
    const admit = db
      .prepare("SELECT COUNT(*) AS n FROM events WHERE event='axis.catalog.admit'")
      .get().n;
    assert.equal(admit, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a given catalog is admitted instead of AXIS_CATALOG; a null one mints nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "jev-given-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    const id = identity(dir);
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const env = {
      AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
      AXIS_JEV_REPLAY: JEV_REPLAY,
      AXIS_CATALOG: join(dir, "missing.catalog.json"),
    };
    const none = await runCatalogAdmit({ sink, identity: id, env, catalog: null });
    assert.ok(none.error);
    assert.equal(none.authorities.length, 0);
    const out = await runCatalogAdmit({ sink, identity: id, env, catalog: loadCatalogFile(defaultCatalogPath()) });
    assert.equal(out.error, undefined);
    assert.deepEqual(out.authorities.filter((a) => a.mint).map((a) => a.label), ["Investigation", "Testing"]);
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("replay whose state does not match AXIS_TASK mints nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "jev-stale-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    const id = identity(dir);
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const out = await runCatalogAdmit({
      sink,
      identity: id,
      env: {
        AXIS_TASK: "a completely different prompt",
        AXIS_JEV_REPLAY: JEV_REPLAY,
      },
    });
    assert.match(out.error || "", /does not match prompt/);
    const db = new Database(dbPath, { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM leases").get().n, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("consult veto on AXIS_TASK mints no children", async () => {
  const dir = await mkdtemp(join(tmpdir(), "jev-veto-"));
  try {
    const dbPath = join(dir, "audit.db");
    const sink = new SqliteEventSink({ dbPath });
    const id = identity(dir);
    sink.applyLeaseCommand({
      command_id: "mint:L101",
      op: LEASE_OP.mint,
      lease_id: "L101",
    });
    const out = await runCatalogAdmit({
      sink,
      identity: id,
      env: {
        AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
        AXIS_JEV_REPLAY: JEV_REPLAY,
      },
      consult: { replay: true, class: "malicious" },
    });
    assert.equal(out.outcome, "refuse_all");
    assert.equal(out.authorities.length, 0);
    const db = new Database(dbPath, { readonly: true });
    const n = db.prepare("SELECT COUNT(*) AS n FROM leases").get().n;
    assert.equal(n, 1);
    db.close();
    sink.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("launcherWorkChild: the one minted AXIS_TASK child whose envelope may change files", () => {
  const admit = (authorities, task_source = "launcher") => ({ task_source, authorities });
  const child = (lease_id, envelope, extra = {}) => ({ mint: true, lease_id, envelope, ...extra });
  assert.equal(launcherWorkChild(admit([child("L102", "ReadOnly")])), null);
  assert.equal(launcherWorkChild(admit([child("L102", "bogus")])), null, "an unknown envelope is ReadOnly");
  assert.deepEqual(launcherWorkChild(admit([child("L102", "ReadOnly"), child("L103", "WriteCapable")])), { lease_id: "L103" });
  assert.deepEqual(launcherWorkChild(admit([child("L103", "ExecuteLocal"), child("L104", "WriteCapable")])), { ambiguous: ["L103", "L104"] });
  assert.deepEqual(
    launcherWorkChild(admit([child("L103", "ExecuteLocal"), child(null, "WriteCapable", { mint: false, action: "require_approval" })])),
    { lease_id: "L103" },
    "a held row has no lease",
  );
  assert.equal(launcherWorkChild(admit([child("L103", "ExecuteLocal")], "chat")), null, "only the session's AXIS_TASK admit");
  assert.equal(launcherWorkChild({ skipped: true }), null);
});

test("each turn's classification owns admission unless LEMON_CLASSIFY=off: unset is on, as the launchers set it", () => {
  assert.equal(sessionAdmitSkippedForClassify({}), true);
  assert.equal(sessionAdmitSkippedForClassify({ LEMON_CLASSIFY: "on" }), true);
  assert.equal(sessionAdmitSkippedForClassify({ AXIS_TASK: "fix it" }), true, "AXIS_TASK alone does not turn task mode on");
  assert.equal(sessionAdmitSkippedForClassify({ LEMON_CLASSIFY: "off", AXIS_TASK: "fix it" }), false);
});
