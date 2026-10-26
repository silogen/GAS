// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Live-A shape without Claude: catalog children, ordinal on run, bind-for-call,
// revoke Testing, sibling continues, process holder restored, bodies not in mcpText.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { catalogSessionView } from "../shared/run_authority.js";
import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const JEV_REPLAY = join(HERE, "../demos/jev_broker_poster/jev.replay.json");
const CATALOG = join(HERE, "../catalog/deskside.catalog.json");

const okExec = async () => ({
  code: 0,
  stdout: "SECRET_FROM_TESTING",
  stderr: "",
  stderrRaw: "",
  stdoutRaw: "",
  timedOut: false,
  durationMs: 1,
});

test("unified: catalog ordinal binds for the call; revoke Testing; Investigation continues", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "sibling-revoke",
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    GAS_POLICY_AUTHORITY: "none",
  };
  const gw = createUnifiedGateway({ env, exec: okExec });
  try {
    await gw.ensureSession();
    const minted = (gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
    assert.deepEqual(
      minted.map((a) => `${a.role_id}:${a.label}:${a.lease_id}`).sort(),
      ["0:Investigation:L102", "1:Testing:L103"],
    );
    const holder = gw.identity.lineage.lease_id;
    assert.notEqual(holder, "L102");
    assert.notEqual(holder, "L103");

    const testing = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(testing.ran, true);
    assert.equal(testing.event.lease_id, "L103");
    assert.equal(testing.mcpText.includes("SECRET_FROM_TESTING"), false, "a bound call returns hashes, not output");
    assert.equal(gw.identity.lineage.lease_id, holder);
    const unbound = await gw.runTool("echo notes");
    assert.ok(unbound.mcpText.includes("SECRET_FROM_TESTING"), "an unbound call returns its output");

    const revoked = gw.sink.applyLeaseCommand({
      command_id: "revoke:L103",
      op: LEASE_OP.revoke,
      lease_id: "L103",
    });
    assert.equal(revoked.ok, true);

    const after = await gw.runTool("echo SHOULD_STOP", undefined, null, 1);
    assert.equal(after.ran, false);
    assert.equal(after.event.block_reason, "lease_revoked");
    assert.equal(after.event.lease_id, "L103");
    assert.equal(after.durable.sqliteOk, true);
    assert.equal(gw.identity.lineage.lease_id, holder);

    const inv = await gw.runTool("ls", undefined, null, 0);
    assert.equal(inv.ran, true);
    assert.equal(inv.event.lease_id, "L102");
    assert.equal(gw.identity.lineage.lease_id, holder);

    const mislabeled = await gw.runTool("ls", undefined, null, "Testing");
    assert.equal(mislabeled.ran, true);
    assert.equal(mislabeled.event.lease_id, "L102");

    const catalog = loadCatalogFile(defaultCatalogPath());
    const view = catalogSessionView(
      gw.identity.catalogAdmit,
      (id) => gw.sink.leases().get(id),
      catalog,
    );
    const testingRow = view.authorities.find((a) => a.role_id === 1);
    assert.equal(testingRow.state, "DRAINING");

    const db = new Database(env.AUDIT_DB, { readonly: true });
    const mismatch = db.prepare(`SELECT COUNT(*) AS n FROM events WHERE event='axis.lineage.authority_mismatch'`).get().n;
    assert.ok(mismatch >= 1);
    const refused = db
      .prepare(
        `SELECT COUNT(*) AS n FROM events WHERE event='axis.toolcall'
         AND json_extract(data,'$.lease_id')='L103'
         AND json_extract(data,'$.admission.reason')='lease_revoked'`,
      )
      .get().n;
    assert.equal(refused, 1);
    db.close();
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unified: a turn that rebinds the session mid-call neither changes the call's lease nor is undone by it", async () => {
  const dir = await mkdtemp(join(tmpdir(), "unified-auth-race-"));
  const env = {
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "rebind-race",
    AXIS_USER: "alice",
    AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
    AXIS_JEV_REPLAY: JEV_REPLAY,
    AXIS_CATALOG: CATALOG,
    AXIS_CATALOG_LEASE_MAP: JSON.stringify({ Investigation: "L102", Testing: "L103" }),
    LEMON_CLASSIFY: "off",
    GAS_POLICY_AUTHORITY: "none",
  };
  let gw;
  const nextTurn = { lease_id: "L-NEXT-TURN", parent_lease_id: null, lease_epoch: 1, envelope: "ReadOnly" };
  const rebindingExec = async () => {
    gw.identity.bindLease(nextTurn);
    return okExec();
  };
  gw = createUnifiedGateway({ env, exec: rebindingExec });
  try {
    await gw.ensureSession();
    const out = await gw.runTool("echo notes", undefined, null, 1);
    assert.equal(out.event.lease_id, "L103", "the call keeps the lease it started with");
    assert.equal(gw.identity.lineage.lease_id, "L-NEXT-TURN", "the call's catalog bind does not undo the new turn");
    assert.equal(gw.identity.lineage.envelope, "ReadOnly");
  } finally {
    gw.close();
    await rm(dir, { recursive: true, force: true });
  }
});
