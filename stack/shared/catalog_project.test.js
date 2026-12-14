// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A catalog row's project (catalog.js): whether what its leases change in the
// project's files may become part of the project. And the order an unnamed
// call is routed by (compareGrants), with the pairs it cannot order.

import { test } from "node:test";
import assert from "node:assert/strict";

import { overlapCatalogs, rowDigest } from "./authority_epoch.js";
import { assertCatalog, compareGrants, githubCatalogDest, incomparableRows, loadCatalogFile, pinGithubDest, shippedCatalogPath } from "./catalog.js";

const row = (extra = {}) => ({
  role_id: 0,
  label: "Development",
  description: "d",
  envelope: "ExecuteLocal",
  approval: "allow",
  project: "publish",
  egress: [],
  ...extra,
});
const rows = (...list) => ({ schema_version: 2, rows: list.map((r, i) => ({ ...r, role_id: i })) });

test("every row says its project, local or publish, at any schema version", () => {
  assert.equal(assertCatalog(rows(row())).rows[0].project, "publish");
  assert.equal(assertCatalog(rows(row({ project: "local" }))).rows[0].project, "local");
  const { project: _project, ...without } = row();
  for (const catalog of [rows(without), { rows: [without] }, rows(row({ project: "yes" })), rows(row({ project: null }))]) {
    assert.throws(() => assertCatalog(catalog), /catalog Development project must be local\|publish/);
  }
});

test("authority_boundary is accepted, ignored and said once to be deprecated", (t) => {
  const warn = t.mock.method(console, "error", () => {});
  const plain = rowDigest(assertCatalog(rows(row())), "Development");
  for (const authority_boundary of [true, false]) {
    for (const schema_version of [1, 2]) {
      const catalog = assertCatalog({ ...rows(row({ authority_boundary })), schema_version });
      assert.equal(Object.hasOwn(catalog.rows[0], "authority_boundary"), false, "nothing downstream sees it");
      assert.equal(rowDigest(catalog, "Development"), plain, "it is not part of what a lease is granted under");
    }
  }
  assert.equal(warn.mock.callCount(), 1, "one deprecation per process");
  assert.match(warn.mock.calls[0].arguments[0], /DEPRECATED: authority_boundary \(first on row Development\) is ignored/);
  for (const name of ["production", "interactive"]) {
    assert.equal(loadCatalogFile(shippedCatalogPath(name)).rows.some((r) => "authority_boundary" in r), false, name);
  }
});

test("a ReadOnly row cannot publish", () => {
  assert.throws(() => assertCatalog(rows(row({ envelope: "ReadOnly" }))), /catalog Development is ReadOnly, so its project cannot be publish/);
  assert.doesNotThrow(() => assertCatalog(rows(row({ envelope: "ReadOnly", project: "local" }))));
});

test("the shipped catalogs publish only from the rows that change code", () => {
  const publishing = (name) => loadCatalogFile(shippedCatalogPath(name)).rows.filter((r) => r.project === "publish").map((r) => r.label);
  assert.deepEqual(publishing("production"), ["Remediation"]);
  assert.deepEqual(publishing("interactive"), ["Development"]);
});

test("an App desk's pinned catalog from before project: the copy with project added keeps its destination; a shipped one has none until pinned", () => {
  const DEST = { repo: "octocat/hello", repository_id: "42", ref: "main" };
  const pinned = pinGithubDest(loadCatalogFile(shippedCatalogPath("production")), DEST);
  const installed = { ...pinned, rows: pinned.rows.map(({ project: _p, ...r }) => r) };
  assert.throws(() => assertCatalog(structuredClone(installed)), /project must be local\|publish/, "the installed catalog is refused");
  const copy = { ...installed, rows: installed.rows.map((r) => ({ ...r, project: r.label === "Remediation" ? "publish" : "local" })) };
  const dest = githubCatalogDest(assertCatalog(structuredClone(copy)));
  assert.equal(dest.ok, true, dest.reason);
  assert.deepEqual([dest.repo, String(dest.repository_id)], [DEST.repo, DEST.repository_id], "the copy keeps the App's destination");
  for (const name of ["production", "interactive"]) {
    const shipped = loadCatalogFile(shippedCatalogPath(name));
    assert.equal(githubCatalogDest(shipped).ok, false, `${name} names no repository_id`);
    assert.equal(githubCatalogDest(pinGithubDest(shipped, DEST)).ok, true, `${name} with --publish-* pins it`);
  }
});

test("routing order: envelope, then project, then egress, then capabilities; the first that differs decides", () => {
  const web = { audience: "web", sites: ["https://docs.python.org/3/"], pages: "allow" };
  const ro = row({ envelope: "ReadOnly", project: "local" });
  const local = row({ project: "local" });
  assert.equal(compareGrants(ro, local), -1);
  assert.equal(compareGrants(local, ro), 1);
  assert.equal(compareGrants(local, row()), -1, "local before publish");
  assert.equal(compareGrants(local, row({ project: "local", axis: ["rocm"] })), -1, "fewer capabilities");
  assert.equal(compareGrants(row({ axis: ["rocm"] }), row({ axis: ["rocm"] })), 0);
  const roWeb = { ...ro, egress: assertCatalog(rows({ ...ro, egress: [web] })).rows[0].egress };
  assert.equal(compareGrants(roWeb, local), -1, "envelope decides before egress: a ReadOnly row with egress is below an ExecuteLocal row without");
  assert.equal(compareGrants(ro, roWeb), -1, "no egress is below some");
  assert.equal(compareGrants(row({ project: "local", axis: ["rocm"] }), row({ project: "local", axis: ["gpu"] })), null, "two capability sets, neither holding the other");
  assert.equal(compareGrants(row({ envelope: "Admin" }), local), null, "an envelope the order does not know");
});

test("the shipped catalogs are chains under the routing order; two effect rows with different targets are not", () => {
  for (const name of ["production", "interactive"]) assert.deepEqual(incomparableRows(loadCatalogFile(shippedCatalogPath(name))), [], name);
  const two = assertCatalog(rows(
    row({ label: "Seed", envelope: "WriteCapable", project: "local", egress: [{ audience: "github", scopes: ["repo.push"] }] }),
    row({ label: "Tag", envelope: "WriteCapable", project: "local", egress: [{ audience: "github", scopes: ["repo.release"] }] }),
    row({ label: "Read", envelope: "ReadOnly", project: "local" }),
  ));
  assert.deepEqual(incomparableRows(two), [["Seed", "Tag"]], "it still loads; the pair is reported");
});

test("publish is part of a row's digest, a local row digests as before, and the overlap keeps local", () => {
  const loaded = loadCatalogFile(shippedCatalogPath("production"));
  const set = (cat, label, project) => ({ ...cat, rows: cat.rows.map((r) => (r.label === label ? { ...r, project } : r)) });
  assert.notEqual(rowDigest(set(loaded, "Testing", "publish"), "Testing"), rowDigest(loaded, "Testing"));
  assert.equal(rowDigest(set(loaded, "Testing", "publish"), "Investigation"), rowDigest(loaded, "Investigation"), "another row's digest holds");
  const project = (cat) => cat.rows.find((r) => r.label === "Remediation").project;
  assert.equal(project(overlapCatalogs(loaded, set(loaded, "Remediation", "local"))), "local", "a narrowing on disk is in force at once");
  assert.equal(project(overlapCatalogs(set(loaded, "Remediation", "local"), loaded)), "local", "a widening waits for a writer to load it");
  assert.equal(project(overlapCatalogs(loaded, loaded)), "publish");
});
