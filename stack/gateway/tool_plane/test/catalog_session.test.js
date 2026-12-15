// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import Database from "better-sqlite3";

import { SessionIdentity } from "../identity.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { commitLineageStart } from "../broker.js";
import { commitTurnCatalogAdmit } from "../catalog_session.js";
import { mintTurnChild } from "../turn_lease.js";
import { defaultCatalogPath, loadCatalogFile } from "../../../shared/catalog.js";
import { assertNoRemovedSettings, removedSettingsReasons } from "../../../shared/gas_profile.js";

const CATALOG = loadCatalogFile(defaultCatalogPath());
const TESTING = { label: "Testing", mint: true, envelope: "ExecuteLocal", egress: [], axis: [] };
const INVESTIGATION = { label: "Investigation", mint: true, envelope: "ReadOnly", egress: [], axis: [] };
const REMEDIATION = { label: "Remediation", mint: false, action: "require_approval", envelope: "WriteCapable", egress: [], axis: [] };

async function withSession(fn) {
  const dir = await mkdtemp(join(tmpdir(), "catalog-session-"));
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  const identity = new SessionIdentity({ AXIS_SESSION: "s", AXIS_USER: "alice" });
  assert.equal(commitLineageStart(sink, { identity, env: {} }).ok, true);
  try {
    await fn({ sink, identity, dbPath });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function turnOf(sink, identity, envelope) {
  return mintTurnChild({
    sink, identity, turn: 1, env: {}, catalog: CATALOG,
    envelopeSource: () => ({ envelope, category: null, approval: "allow", egress: [] }),
  }).lease;
}

test("a turn's catalog children are minted under the turn lease", async () => {
  await withSession(({ sink, identity, dbPath }) => {
    const turn = turnOf(sink, identity, "ExecuteLocal");
    const out = commitTurnCatalogAdmit({
      sink, identity, decisions: [INVESTIGATION, TESTING, REMEDIATION], parent_lease_id: turn.lease_id, maxEnvelope: "ExecuteLocal", env: {},
    });
    assert.equal(out.task_source, "chat");
    const [investigation, testing, remediation] = out.authorities;
    assert.equal(sink.leases().get(investigation.lease_id).parent_lease_id, turn.lease_id);
    assert.equal(sink.leases().get(testing.lease_id).parent_lease_id, turn.lease_id);
    assert.equal(remediation.lease_id, null, "a row that needs approval is not minted here");
    const db = new Database(dbPath, { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM events WHERE event='axis.catalog.admit'").get().n, 1);
    db.close();
  });
});

test("a row wider than its turn is not minted under it", async () => {
  await withSession(({ sink, identity }) => {
    const turn = turnOf(sink, identity, "ReadOnly");
    const [testing, investigation] = commitTurnCatalogAdmit({
      sink, identity, decisions: [TESTING, INVESTIGATION], parent_lease_id: turn.lease_id, maxEnvelope: "ReadOnly", env: {},
    }).authorities;
    assert.equal(testing.lease_id, null);
    assert.ok(investigation.lease_id);
  });
});

test("LEMON_CLASSIFY, AXIS_TASK and AXIS_SELECTOR were removed: a start that sets one is refused", () => {
  assert.deepEqual(removedSettingsReasons({}), []);
  assert.deepEqual(removedSettingsReasons({ LEMON_CLASSIFY: " ", AXIS_TASK: "" }), [], "an empty value sets nothing");
  for (const [key, value] of [["LEMON_CLASSIFY", "on"], ["LEMON_CLASSIFY", "off"], ["AXIS_TASK", "fix it"], ["AXIS_SELECTOR", "laya"]]) {
    const [reason, ...rest] = removedSettingsReasons({ [key]: value });
    assert.match(reason, new RegExp(`^${key} was removed: .*; unset it$`));
    assert.deepEqual(rest, []);
    assert.throws(() => assertNoRemovedSettings({ [key]: value }), new RegExp(`refused to start: ${key} was removed`));
  }
  assert.equal(removedSettingsReasons({ LEMON_CLASSIFY: "on", AXIS_TASK: "x", AXIS_SELECTOR: "llm" }).length, 3);
  assert.doesNotThrow(() => assertNoRemovedSettings({ GAS_SELECTOR: "llm" }));
});

test("LEMON_CLASSIFY_MODE was renamed GAS_SELECTOR: a start that sets the old name is refused, naming the new", () => {
  assert.deepEqual(removedSettingsReasons({ LEMON_CLASSIFY_MODE: "  " }), [], "an empty value sets nothing");
  assert.deepEqual(removedSettingsReasons({ LEMON_CLASSIFY_MODE: "keyword", GAS_SELECTOR: "laya" }), [
    "LEMON_CLASSIFY_MODE was renamed GAS_SELECTOR: GAS_SELECTOR is already set; unset LEMON_CLASSIFY_MODE",
  ]);
  for (const value of ["llm", "keyword", "laya"]) {
    assert.deepEqual(removedSettingsReasons({ LEMON_CLASSIFY_MODE: value }), [
      `LEMON_CLASSIFY_MODE was renamed GAS_SELECTOR: set GAS_SELECTOR=${value} instead; unset it`,
    ]);
    assert.throws(() => assertNoRemovedSettings({ LEMON_CLASSIFY_MODE: value }), /refused to start: LEMON_CLASSIFY_MODE was renamed GAS_SELECTOR/);
    assert.throws(
      () => assertNoRemovedSettings({ LEMON_CLASSIFY_MODE: value, GAS_SELECTOR: value }),
      /LEMON_CLASSIFY_MODE was renamed/,
      "the old name is refused even beside the new one",
    );
  }
});
