// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A catalog row's approver (catalog.js): who may approve what the row holds
// and plans. Only at schema_version 2, only self or approvers, never self on
// a row that holds work leaving the host unless all of it is a push (whose
// approval is the requester's only once the row names the repository), and a
// version 2 row names no field GAS does not know.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  approverRuleFor,
  assertCatalog,
  egressLeavesHost,
  loadCatalogFile,
  narrowerApprover,
  pinGithubDest,
  publishRow,
  pushesOnlyToNamedRepo,
  rowApprover,
  rowEnvelopeFor,
  shippedCatalogPath,
  stagingCatalogRefusal,
} from "./catalog.js";

const row = (extra = {}) => ({
  role_id: 0,
  label: "Development",
  description: "d",
  envelope: "ExecuteLocal",
  project: "local",
  approval: "allow",
  egress: [],
  ...extra,
});
const publish = (extra = {}) =>
  row({
    role_id: 1,
    label: "Publish",
    envelope: "WriteCapable",
    approval: "require_approval",
    egress: [{ audience: "github", scopes: ["repo.push"] }],
    ...extra,
  });
const v2 = (...rows) => ({ schema_version: 2, rows });
const named = { audience: "github", scopes: ["repo.push"], repo: "octocat/hello", remote: "origin", ref: "main", repository_id: 1 };
const mailItem = { audience: "mail", slot: "m", from: "a@example.com", to: "b@example.com" };

test("approver: self, approvers or absent loads at schema_version 2", () => {
  for (const approver of ["self", "approvers", undefined]) {
    const c = assertCatalog(v2(row(approver ? { approver } : {})));
    assert.equal(rowApprover(c.rows[0]), approver ?? null);
  }
  assert.equal(rowApprover(assertCatalog(v2(row(), publish({ approver: "approvers" }))).rows[1]), "approvers");
});

test("any other approver is refused, and the error names the row", () => {
  for (const approver of ["Self", "requester", "", null, 1, ["self"], { self: true }]) {
    assert.throws(() => assertCatalog(v2(row({ approver }))), /catalog Development approver must be self\|approvers/, JSON.stringify(approver));
  }
});

test("a row that holds work leaving the host for approval cannot say self, unless all of it is a push", () => {
  const mail = publish({ label: "Mail", egress: [mailItem], approver: "self" });
  assert.throws(() => assertCatalog(v2(row(), mail)), /catalog Mail holds work that leaves the host/);
  const pushAndMail = publish({ egress: [named, mailItem], approver: "self" });
  assert.throws(() => assertCatalog(v2(row(), pushAndMail)), /catalog Publish holds work that leaves the host/);
  // A push that names no repository yet loads; the approver and the broker
  // keep it an approver's until it does (pushesOnlyToNamedRepo).
  const unnamed = assertCatalog(v2(row(), publish({ approver: "self" }))).rows[1];
  assert.equal(unnamed.approver, "self");
  assert.equal(pushesOnlyToNamedRepo(unnamed.egress), false);
  // A push to the repository, remote, branch and repository id the row names.
  for (const egress of [[named], [{ ...named, refs: "agent/*" }]]) {
    assert.equal(assertCatalog(v2(row(), publish({ egress, approver: "self" }))).rows[1].approver, "self", JSON.stringify(egress));
  }
  // The same row pinned the way the installer pins it.
  const pinned = pinGithubDest(v2(row(), publish()), { repo: "octocat/hello", ref: "main", repository_id: 1 });
  pinned.rows[1].approver = "self";
  assert.equal(assertCatalog(pinned).rows[1].approver, "self");
  // Held, but nothing leaves: the row may be its requester's.
  assert.equal(assertCatalog(v2(row({ approval: "require_approval", approver: "self" }))).rows[0].approver, "self");
  // Leaves, but not held for approval: what holds it is not this row.
  assert.equal(assertCatalog(v2(publish({ role_id: 0, approval: "allow", approver: "self" }))).rows[0].approver, "self");
});

test("approver needs schema_version 2; an unknown version, or an unknown field on a version 2 row, refuses the catalog", () => {
  assert.throws(() => assertCatalog({ rows: [row({ approver: "self" })] }), /catalog Development approver needs schema_version 2/);
  assert.throws(() => assertCatalog({ schema_version: 1, rows: [row({ approver: "approvers" })] }), /approver needs schema_version 2/);
  for (const v of [0, 4, "2", null]) assert.throws(() => assertCatalog({ schema_version: v, rows: [row()] }), /catalog schema_version must be 1, 2 or 3/, String(v));
  assert.throws(() => assertCatalog(v2(row({ approvr: "self" }))), /catalog Development: approvr is not a row field/);
  // Version 3 reads a row as version 2 does.
  assert.equal(assertCatalog({ schema_version: 3, rows: [row({ approver: "approvers" })] }).rows[0].approver, "approvers");
  assert.throws(() => assertCatalog({ schema_version: 3, rows: [row({ approvr: "self" })] }), /catalog Development: approvr is not a row field/);
  // Version 1 stays as it was: a field GAS does not read is ignored.
  assert.equal(assertCatalog({ rows: [row({ comment: "x" })] }).rows.length, 1);
});

test("the shipped catalogs: both at version 3, so staging runs under them; interactive's rows say self, production's only Remediation, approvers", () => {
  const interactive = loadCatalogFile(shippedCatalogPath("interactive"));
  assert.equal(interactive.schema_version, 3);
  assert.deepEqual(Object.fromEntries(interactive.rows.map((r) => [r.label, r.approver])), {
    Investigation: "self",
    Development: "self",
    Research: "self",
    Publish: "self",
  });
  const publishRowOf = (c) => c.rows.find((r) => r.label === "Publish");
  assert.equal(pushesOnlyToNamedRepo(publishRowOf(interactive).egress), false, "shipped: no repository, so its push is an approver's");
  const pinned = pinGithubDest(interactive, { repo: "octocat/hello", ref: "main", repository_id: 1 });
  assert.equal(pushesOnlyToNamedRepo(publishRowOf(pinned).egress), true, "pinned by the installer: the developer's, within --self-approve");
  const production = loadCatalogFile(shippedCatalogPath("production"));
  assert.equal(production.schema_version, 3);
  for (const c of [interactive, production]) assert.equal(stagingCatalogRefusal(c), null);
  assert.match(stagingCatalogRefusal({ ...production, schema_version: 2 }), /^GAS_TURN_STAGING=on needs a catalog at schema_version 3, not 2/, "a desk's own catalog at 2 is not");
  assert.deepEqual(Object.fromEntries(production.rows.map((r) => [r.label, rowApprover(r)])), {
    Investigation: null,
    Testing: null,
    Remediation: "approvers",
    Research: null,
    Publish: null,
  });
});

test("the narrowest rule wins: approvers, then none, then self; a label the catalog lacks is approvers'", () => {
  assert.equal(narrowerApprover("self", "approvers"), "approvers");
  assert.equal(narrowerApprover("self", null), null);
  assert.equal(narrowerApprover(null, "approvers"), "approvers");
  assert.equal(narrowerApprover("self", "self"), "self");
  const c = assertCatalog(v2(row({ approver: "self" }), publish({ approver: "approvers" }), row({ role_id: 2, label: "Research" })));
  assert.equal(approverRuleFor(c, ["Development"]), "self");
  assert.equal(approverRuleFor(c, ["Development", "Publish"]), "approvers");
  assert.equal(approverRuleFor(c, ["Development", "Research"]), null);
  assert.equal(approverRuleFor(c, ["Development", "Nowhere"]), "approvers");
  assert.equal(approverRuleFor(c, [null, undefined]), null);
  assert.equal(approverRuleFor(null, ["Development"]), "approvers");
});

test("rowEnvelopeFor: the widest envelope of the named rows; none named, or one unknown, is null", () => {
  const c = assertCatalog(v2(row(), publish(), row({ role_id: 2, label: "Research", envelope: "ReadOnly" })));
  assert.equal(rowEnvelopeFor(c, ["Development"]), "ExecuteLocal");
  assert.equal(rowEnvelopeFor(c, ["Research", "Development"]), "ExecuteLocal");
  assert.equal(rowEnvelopeFor(c, ["Development", "Publish", "Development"]), "WriteCapable");
  assert.equal(rowEnvelopeFor(c, ["Development", "Nowhere"]), null);
  assert.equal(rowEnvelopeFor(c, [null, undefined]), null);
  assert.equal(rowEnvelopeFor(null, ["Development"]), null);
  assert.equal(rowEnvelopeFor({ rows: [{ label: "Odd", envelope: "Root" }] }, ["Odd"]), null);
});

test("publishRow and egressLeavesHost: a push or a mail, not a fetch or a search", () => {
  assert.equal(publishRow(publish()), true);
  assert.equal(publishRow(publish({ approval: "allow" })), false);
  assert.equal(publishRow(row({ approval: "require_approval" })), false);
  assert.equal(egressLeavesHost([{ audience: "github" }]), true);
  assert.equal(egressLeavesHost(["mail"]), true);
  assert.equal(egressLeavesHost([{ audience: "web" }, { audience: "search" }, { audience: "registry" }]), false);
  assert.equal(egressLeavesHost(null), false);
});

test("pushesOnlyToNamedRepo: every item that leaves the host is a github push naming repo, remote, ref and repository_id", () => {
  assert.equal(pushesOnlyToNamedRepo([named]), true);
  assert.equal(pushesOnlyToNamedRepo([named, { audience: "web" }, { audience: "search" }]), true);
  for (const egress of [
    [],
    [{ audience: "web" }],
    ["github"],
    [{ audience: "github", scopes: ["repo.push"] }],
    [{ ...named, repo: "" }],
    [{ ...named, remote: undefined }],
    [{ ...named, ref: "" }],
    [{ ...named, repository_id: null }],
    [mailItem],
    [named, mailItem],
    [named, "mail"],
    null,
    "github",
  ]) {
    assert.equal(pushesOnlyToNamedRepo(egress), false, JSON.stringify(egress));
  }
});
