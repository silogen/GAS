// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { loadCatalogFile, assertCatalog } from "./catalog.js";
import { decideBroker, mintedLabels } from "./catalog_admit.js";
import { LEASE_STATE } from "./lease_authority.js";
import {
  AUTHORITY_MISMATCH_REASON,
  parseRoleId,
  resolveRunAuthority,
  catalogSessionView,
  namedRow,
  claimedRow,
  routeOfResolved,
} from "./run_authority.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CATALOG_PATH = join(HERE, "../catalog/deskside.catalog.json");
const JEV_PATH = join(HERE, "../demos/jev_broker_poster/jev.replay.json");

function leases(inv, tes) {
  const rows = new Map();
  if (inv) rows.set("L102", { lease_id: "L102", state: inv, envelope: "ReadOnly", parent_lease_id: "L101", campaign_id: "L101", lease_epoch: 1 });
  if (tes) rows.set("L103", { lease_id: "L103", state: tes, envelope: "ExecuteLocal", parent_lease_id: "L101", campaign_id: "L101", lease_epoch: 1 });
  return (id) => rows.get(id) ?? null;
}

async function fixtures() {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const jev = JSON.parse(await readFile(JEV_PATH, "utf8"));
  const broker = decideBroker({ catalog, jev });
  const authorities = broker.decisions.map((d) => {
    if (d.label === "Investigation") return { ...d, lease_id: "L102" };
    if (d.label === "Testing") return { ...d, lease_id: "L103" };
    return { ...d, lease_id: null };
  });
  return { catalog, catalogAdmit: { skipped: false, authorities } };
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
            project: "local",
            approval: "allow",
          },
        ],
      }),
    /role_id/,
  );
});

test("parseRoleId accepts integers and integer strings; rejects labels", () => {
  assert.deepEqual(parseRoleId(1), { ok: true, claimed: 1, reason: null });
  assert.deepEqual(parseRoleId("1"), { ok: true, claimed: 1, reason: null });
  assert.equal(parseRoleId("Testing").ok, false);
  assert.equal(parseRoleId("Testing").reason, AUTHORITY_MISMATCH_REASON.not_integer);
  assert.equal(parseRoleId(undefined).reason, AUTHORITY_MISMATCH_REASON.omitted);
});

test("honored Testing ordinal binds L103 even when revoked", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const out = resolveRunAuthority({
    claimedRaw: 1,
    catalog,
    catalogAdmit,
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.DRAINING),
  });
  assert.equal(out.bind, true);
  assert.equal(out.mismatch, null);
  assert.equal(out.derived_lease_id, "L103");
  assert.equal(out.lease.state, LEASE_STATE.DRAINING);
});

test("a row's exact label names it, as its role_id does", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const out = resolveRunAuthority({
    claimedRaw: "Testing",
    catalog,
    catalogAdmit,
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE),
  });
  assert.equal(out.bind, true);
  assert.equal(out.mismatch, null);
  assert.equal(out.derived_lease_id, "L103");
  assert.equal(out.reason, "catalog_allow");
});

test("a string that is not a row's exact label fail-closes to narrowest ACTIVE minted, not root", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  for (const claimedRaw of ["testing", " Testing", "L103"]) {
    const out = resolveRunAuthority({
      claimedRaw,
      catalog,
      catalogAdmit,
      leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE),
    });
    assert.equal(out.bind, true);
    assert.equal(out.derived_lease_id, "L102");
    assert.equal(out.mismatch.reason, AUTHORITY_MISMATCH_REASON.not_integer);
    assert.equal(out.derived_role_id, 0);
  }
});

test("routeOfResolved: named, the turn's own when none is named, or the fallback with why", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const leaseGet = leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE);
  const turn = { lease_id: "TURN-1", envelope: "ExecuteLocal", parent_lease_id: "L101", campaign_id: "L101", lease_epoch: 1 };
  const route = (claimedRaw, extra = {}) =>
    routeOfResolved(resolveRunAuthority({ claimedRaw, catalog, catalogAdmit, leaseGet, fallbackLease: turn, ...extra }));
  assert.deepEqual(route("Testing"), { by: "named", reason: "catalog_allow" });
  assert.deepEqual(route(1), { by: "named", reason: "catalog_allow" });
  assert.deepEqual(route(undefined), { by: "turn" });
  assert.deepEqual(route(99), { by: "fallback", reason: AUTHORITY_MISMATCH_REASON.out_of_range });
  assert.deepEqual(route("nope"), { by: "fallback", reason: AUTHORITY_MISMATCH_REASON.not_integer });
  assert.deepEqual(route(1, { catalogAdmit: null }), { by: "turn" });
});

test("namedRow: a row by its exact label or its role_id, else none", async () => {
  const { catalog } = await fixtures();
  assert.equal(namedRow(catalog, "Testing").label, "Testing");
  assert.equal(namedRow(catalog, 1).label, "Testing");
  assert.equal(namedRow(catalog, "1").label, "Testing");
  for (const raw of ["testing", 99, "L103", undefined, null, ""]) assert.equal(namedRow(catalog, raw), null, String(raw));
});

// Investigation (role_id 0) relabelled "1", and another row "7": digits that
// read as a role_id and are also a label.
async function numericLabels() {
  const f = await fixtures();
  const last = f.catalog.rows.length - 1;
  const relabel = (r) => (r.label === "Investigation" ? { ...r, label: "1" } : r.role_id === last ? { ...r, label: "7" } : r);
  const { session: _session, ...unsessioned } = f.catalog;
  return {
    catalog: { ...unsessioned, rows: f.catalog.rows.map(relabel) },
    catalogAdmit: { ...f.catalogAdmit, authorities: f.catalogAdmit.authorities.map(relabel) },
  };
}

test("claimedRow: digits are a role_id, and digits that are also another row's label name neither", async () => {
  const { catalog } = await numericLabels();
  assert.equal(claimedRow(catalog, 1).row.label, "Testing", "a number is a role_id, whatever the labels");
  assert.deepEqual(claimedRow(catalog, "1"), { row: null, claimed: 1, reason: AUTHORITY_MISMATCH_REASON.ambiguous_row });
  assert.deepEqual(claimedRow(catalog, "7"), { row: null, claimed: 7, reason: AUTHORITY_MISMATCH_REASON.ambiguous_row }, "no row 7, but a row labelled 7");
  assert.equal(claimedRow(catalog, "0").row.label, "1", "role_id 0, which no other row is labelled");
  assert.equal(claimedRow(catalog, "Testing").row.label, "Testing");
  assert.equal(namedRow(catalog, "1"), null);
  const { catalog: plain } = await fixtures();
  assert.equal(claimedRow(plain, "1").row.label, "Testing", "no label reads as digits: the role_id as before");
  assert.equal(claimedRow(plain, "99").reason, AUTHORITY_MISMATCH_REASON.out_of_range);
});

test("resolveRunAuthority: an ambiguous claim fail-closes as ambiguous_row, and the number binds its role_id", async () => {
  const { catalog, catalogAdmit } = await numericLabels();
  const leaseGet = leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE);
  const ambiguous = resolveRunAuthority({ claimedRaw: "1", catalog, catalogAdmit, leaseGet });
  assert.equal(ambiguous.mismatch.reason, AUTHORITY_MISMATCH_REASON.ambiguous_row);
  assert.equal(ambiguous.derived_lease_id, "L102", "the narrowest ACTIVE minted, not the row either reading names");
  const byNumber = resolveRunAuthority({ claimedRaw: 1, catalog, catalogAdmit, leaseGet });
  assert.deepEqual([byNumber.mismatch, byNumber.derived_lease_id], [null, "L103"]);
});

test("Remediation ordinal is held: fail-closed, not minted", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const out = resolveRunAuthority({
    claimedRaw: 2,
    catalog,
    catalogAdmit,
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE),
  });
  assert.equal(out.derived_lease_id, "L102");
  assert.equal(out.mismatch.reason, AUTHORITY_MISMATCH_REASON.catalog_require_approval);
});

test("out of range fail-closes to Investigation", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const out = resolveRunAuthority({
    claimedRaw: 99,
    catalog,
    catalogAdmit,
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE),
  });
  assert.equal(out.derived_lease_id, "L102");
  assert.equal(out.mismatch.reason, AUTHORITY_MISMATCH_REASON.out_of_range);
});

test("omitted claim with fallbackLease binds the turn envelope, not Investigation", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const out = resolveRunAuthority({
    claimedRaw: undefined,
    catalog,
    catalogAdmit,
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE),
    fallbackLease: {
      lease_id: "TURN-1",
      envelope: "ExecuteLocal",
      parent_lease_id: "L101",
      campaign_id: "L101",
      lease_epoch: 1,
    },
  });
  assert.equal(out.bind, true);
  assert.equal(out.derived_lease_id, "TURN-1");
  assert.equal(out.mismatch.reason, AUTHORITY_MISMATCH_REASON.omitted);
});

test("an ordinal from the catalog the model was shown binds by label, not by a renumbered role_id", async () => {
  const shown = loadCatalogFile(CATALOG_PATH);
  const raw = JSON.parse(await readFile(CATALOG_PATH, "utf8"));
  const { session: _session, ...unsessioned } = raw;
  const renumbered = assertCatalog({
    ...unsessioned,
    rows: raw.rows.filter((r) => r.label !== "Investigation").map((r, i) => ({ ...r, role_id: i })),
  });
  const jev = JSON.parse(await readFile(JEV_PATH, "utf8"));
  const authorities = decideBroker({ catalog: renumbered, jev }).decisions.map((d) => ({
    ...d,
    lease_id: d.label === "Testing" ? "L103" : null,
  }));
  assert.equal(authorities.find((a) => a.label === "Testing").role_id, 0);
  const args = {
    catalog: shown,
    catalogAdmit: { skipped: false, authorities },
    leaseGet: leases(null, LEASE_STATE.ACTIVE),
    fallbackLease: { lease_id: "TURN-1", envelope: "ReadOnly", parent_lease_id: "L101", campaign_id: "L101", lease_epoch: 1 },
  };

  const investigation = resolveRunAuthority({ ...args, claimedRaw: 0 });
  assert.equal(investigation.derived_lease_id, "TURN-1", "0 was Investigation; it must not land on Testing");
  assert.equal(investigation.mismatch.reason, AUTHORITY_MISMATCH_REASON.not_minted);

  const testing = resolveRunAuthority({ ...args, claimedRaw: 1 });
  assert.equal(testing.derived_lease_id, "L103");
  assert.equal(testing.mismatch, null);
  assert.equal(testing.claimed_role_id, 1, "the ordinal the model was shown");
  assert.equal(testing.derived_role_id, 0, "the broker's role that supplied L103");

  const turn = resolveRunAuthority({
    ...args,
    claimedRaw: 1,
    fallbackLease: { ...args.fallbackLease, label: "Testing" },
  });
  assert.equal(turn.reason, "turn_row");
  assert.equal(turn.derived_lease_id, "TURN-1", "the turn's own row acts on the turn lease");
  assert.equal(turn.claimed_role_id, 1, "the ordinal the model was shown");
  assert.equal(turn.derived_role_id, 0, "the broker's role, not the ordinal the model was shown");
});

test("a claim for the turn's own row acts on the turn lease; another minted row keeps its child; a held row keeps its mismatch", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const leaseGet = leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE);
  const turn = { lease_id: "TURN-1", envelope: "ExecuteLocal", parent_lease_id: "L101", campaign_id: "L101", lease_epoch: 1, label: "Testing" };
  const own = resolveRunAuthority({ claimedRaw: 1, catalog, catalogAdmit, leaseGet, fallbackLease: turn });
  assert.deepEqual([own.bind, own.derived_lease_id, own.lease.lease_id, own.mismatch, own.reason], [true, "TURN-1", "TURN-1", null, "turn_row"]);
  assert.equal(own.derived_role_id, catalogAdmit.authorities.find((a) => a.label === "Testing").role_id);
  const sibling = resolveRunAuthority({ claimedRaw: 0, catalog, catalogAdmit, leaseGet, fallbackLease: turn });
  assert.deepEqual([sibling.derived_lease_id, sibling.reason], ["L102", "catalog_allow"]);
  const held = resolveRunAuthority({ claimedRaw: 2, catalog, catalogAdmit, leaseGet, fallbackLease: { ...turn, label: "Remediation" } });
  assert.deepEqual([held.derived_lease_id, held.mismatch.reason], ["TURN-1", AUTHORITY_MISMATCH_REASON.catalog_require_approval]);
  const unlabelled = resolveRunAuthority({ claimedRaw: 1, catalog, catalogAdmit, leaseGet, fallbackLease: { ...turn, label: undefined } });
  assert.deepEqual([unlabelled.derived_lease_id, unlabelled.reason], ["L103", "catalog_allow"]);
  const revoked = resolveRunAuthority({
    claimedRaw: 1,
    catalog,
    catalogAdmit,
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.DRAINING),
    fallbackLease: turn,
  });
  assert.deepEqual(
    [revoked.derived_lease_id, revoked.reason, revoked.lease.state],
    ["L103", "catalog_allow", LEASE_STATE.DRAINING],
    "a revoked child of the turn's row is not redirected onto the turn lease",
  );
});

test("no catalog session does not emit a mismatch and does not bind", async () => {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const out = resolveRunAuthority({
    claimedRaw: 1,
    catalog,
    catalogAdmit: { skipped: true, reason: "classify_owns_admit", authorities: [] },
    leaseGet: leases(LEASE_STATE.ACTIVE, LEASE_STATE.ACTIVE),
  });
  assert.equal(out.bind, false);
  assert.equal(out.mismatch, null);
  assert.equal(out.reason, "no_catalog_session");
});

test("catalogSessionView keeps revoked Testing visible", async () => {
  const { catalog, catalogAdmit } = await fixtures();
  const view = catalogSessionView(catalogAdmit, leases(LEASE_STATE.ACTIVE, LEASE_STATE.DRAINING), catalog);
  const testing = view.authorities.find((a) => a.label === "Testing");
  assert.equal(testing.state, LEASE_STATE.DRAINING);
  assert.equal(testing.role_id, 1);
});

test("minted decisions carry authored role_id", async () => {
  const catalog = loadCatalogFile(CATALOG_PATH);
  const jev = JSON.parse(await readFile(JEV_PATH, "utf8"));
  const broker = decideBroker({ catalog, jev });
  assert.equal(mintedLabels(broker).join(","), "Investigation,Testing,Research");
  assert.equal(broker.decisions.find((d) => d.label === "Investigation").role_id, 0);
  assert.equal(broker.decisions.find((d) => d.label === "Testing").role_id, 1);
  assert.equal(broker.decisions.find((d) => d.label === "Research").role_id, 3);
});
