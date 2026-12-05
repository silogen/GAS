// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The developer desk's catalog (catalog/interactive.catalog.json): local work
// needs no approver, a push does, and the installer can pin its publish row.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { classifyTurn } from "../gateway/inference_plane/turn_classify.js";
import { catalogNamesWeb } from "../gateway/web_fetch.js";
import {
  SHIPPED_CATALOGS,
  defaultCatalogPath,
  githubCatalogDest,
  loadCatalogFile,
  pinGithubDest,
  shippedCatalogPath,
} from "./catalog.js";
import { decideBroker, heldLabels, mintedLabels } from "./catalog_admit.js";
import { digestFile, pinnedDigest } from "./policy_digest.js";

const INTERACTIVE = shippedCatalogPath("interactive");
const DEST = { repo: "silogen/gas-demo", repository_id: "1234", ref: "dev/issue-1" };

function scored(noul) {
  return { live: true, threshold: 0.7, questions: Object.fromEntries(Object.entries(noul).map(([k, v]) => [k, { noul: v }])) };
}

test("the shipped names resolve; production is the gateway's own default", () => {
  assert.deepEqual(Object.keys(SHIPPED_CATALOGS).sort(), ["interactive", "production"]);
  assert.equal(shippedCatalogPath("production"), defaultCatalogPath());
  assert.match(INTERACTIVE, /interactive\.catalog\.json$/);
  assert.throws(() => shippedCatalogPath("dev"), /no shipped catalog "dev"/);
});

test("the interactive catalog loads and its pin matches", () => {
  loadCatalogFile(INTERACTIVE);
  assert.equal(pinnedDigest(INTERACTIVE.replace(/\.json$/, ".digest")), digestFile(INTERACTIVE));
});

test("only Publish waits for an approver; Publish pushes, Research reads production's documentation sites", () => {
  const catalog = loadCatalogFile(INTERACTIVE);
  const held = catalog.rows.filter((r) => r.approval === "require_approval").map((r) => r.label);
  assert.deepEqual(held, ["Publish"]);
  const production = loadCatalogFile(shippedCatalogPath("production"));
  const productionWeb = production.rows.find((r) => r.label === "Research").egress;
  assert.deepEqual(productionWeb.map((e) => e.audience), ["web"]);
  for (const row of catalog.rows) {
    if (row.label === "Publish") {
      assert.deepEqual(row.egress, [{ audience: "github", scopes: ["repo.push", "repo.pull_request"], refs: "agent/*" }]);
    }
    else if (row.label === "Research") {
      assert.deepEqual(row.egress, productionWeb);
      assert.equal(row.approval, "allow");
      assert.equal(row.envelope, "ReadOnly");
      for (const item of row.egress) assert.deepEqual(item.trusted, item.sites, "every site is trusted, so a page does not taint");
    } else if (row.label === "Development") {
      assert.deepEqual(row.egress.map((e) => [e.audience, e.slot]), [["registry", "pypi"], ["registry", "npm"]], "Development installs packages, and reaches nothing else");
    } else assert.deepEqual(row.egress, [], row.label);
  }
  assert.equal(catalog.rows.some((r) => r.label === "Remediation"), false);
  const dev = catalog.rows.find((r) => r.label === "Development");
  assert.equal(dev.envelope, "ExecuteLocal");
  assert.deepEqual(dev.axis, ["rocm"], "Testing's rocm moves to Development");
});

test("Development installs Python packages from PyPI alone, with pip pinned; pytest, requests and their dependencies need no approver", () => {
  const [pypi] = loadCatalogFile(INTERACTIVE).rows.find((r) => r.label === "Development").egress;
  assert.equal(pypi.ecosystem, "pypi");
  assert.equal(pypi.index, "https://pypi.org/simple/");
  assert.deepEqual(pypi.file_hosts, ["pypi.org", "files.pythonhosted.org"]);
  assert.deepEqual(pypi.installer, { name: "pip", version: "26.3", sha256: "f3b60b20ffaadd4415ed7957212a38ac63fa4c5fa375bd0f4a797777940fad13" });
  assert.deepEqual(
    pypi.allow.map((a) => [a.key, a.versions]),
    ["pytest", "pluggy", "iniconfig", "packaging", "pygments", "requests", "idna", "urllib3", "certifi", "charset-normalizer"].map((k) => [k, ""]),
  );
  assert.equal(pypi.amber, "approver", "any other package asks the approver");
  assert.deepEqual(pypi.allow_pth, [], "a .pth file always asks");
});

test("Development installs npm packages from the npm registry alone, with Node pinned; lodash needs no approver, and no install script runs unasked", () => {
  const [, npm] = loadCatalogFile(INTERACTIVE).rows.find((r) => r.label === "Development").egress;
  assert.equal(npm.ecosystem, "npm");
  assert.equal(npm.index, "https://registry.npmjs.org/");
  assert.deepEqual(npm.file_hosts, ["registry.npmjs.org", "nodejs.org"]);
  assert.deepEqual(npm.installer, {
    name: "node",
    version: "22.23.4",
    sha256: {
      "linux-arm64": "f7a1e486dbc8b286847815b477d4fb5e9fb963ed4489c3e1588853d685f589f9",
      "linux-x64": "b8492284c76a54baf58d61668dd0e41ee0fc98adabf9503d30f05d08f55b4406",
    },
  });
  assert.deepEqual(npm.allow.map((a) => [a.key, a.versions]), [["lodash", ""]]);
  assert.equal(npm.amber, "approver", "any other package asks the approver");
  assert.deepEqual(npm.allow_scripts, [], "an install script always asks");
  assert.deepEqual(npm.prebuilt, []);
});

test("a fresh install serves web_fetch: a documentation question folds Research, with its web item, into the turn without a hold", () => {
  const catalog = loadCatalogFile(INTERACTIVE);
  assert.equal(catalogNamesWeb(catalog), true);
  const read = decideBroker({ catalog, jev: scored({ Investigation: 0.2, Development: 0.1, Research: 0.95, Publish: 0.1 }) });
  assert.deepEqual(heldLabels(read), []);
  const research = read.decisions.find((d) => d.label === "Research");
  assert.equal(research.action, "fold");
  assert.deepEqual(research.egress.map((e) => e.audience), ["web"]);
});

test("a code change mints Development without a hold; a push is held", () => {
  const catalog = loadCatalogFile(INTERACTIVE);
  const change = decideBroker({ catalog, jev: scored({ Investigation: 0.2, Development: 0.95, Research: 0.1, Publish: 0.1 }) });
  assert.deepEqual(mintedLabels(change), ["Development"]);
  assert.deepEqual(heldLabels(change), []);
  const push = decideBroker({ catalog, jev: scored({ Development: 0.2, Publish: 0.95 }) });
  assert.deepEqual(heldLabels(push), ["Publish"]);
  assert.deepEqual(mintedLabels(push), []);
});

test("the same request under the production catalog waits for an approver", () => {
  const catalog = loadCatalogFile(shippedCatalogPath("production"));
  const change = decideBroker({ catalog, jev: scored({ Investigation: 0.2, Testing: 0.3, Remediation: 0.95 }) });
  assert.deepEqual(heldLabels(change), ["Remediation"]);
});

test("the keyword selector puts a fix-and-test request on Development, ExecuteLocal, allowed", async () => {
  const r = await classifyTurn("fix the off-by-one and run the tests", {
    LEMON_CLASSIFY_MODE: "keyword",
    AXIS_CATALOG: INTERACTIVE,
  });
  assert.equal(r.category, "Development");
  assert.equal(r.envelope, "ExecuteLocal");
  assert.equal(r.approval, "allow");
});

test("pinGithubDest pins the one github row, as a GitHub App needs", () => {
  const catalog = loadCatalogFile(INTERACTIVE);
  assert.equal(githubCatalogDest(catalog).ok, false, "shipped: no repository_id");
  const pinned = pinGithubDest(catalog, DEST);
  assert.deepEqual(githubCatalogDest(pinned), {
    ok: true,
    reason: null,
    repository_id: 1234,
    repo: "silogen/gas-demo",
    remote: "origin",
    ref: "dev/issue-1",
  });
  assert.equal(githubCatalogDest(catalog).ok, false, "the input is not changed");
  const again = loadCatalogFile(INTERACTIVE);
  assert.deepEqual(catalog, again);
});

test("pinGithubDest refuses a partial dest, a catalog without github, and two github rows", () => {
  const catalog = loadCatalogFile(INTERACTIVE);
  assert.throws(() => pinGithubDest(catalog, { repo: "silogen/gas-demo", ref: "main" }), /repository_id/);
  assert.throws(() => pinGithubDest(catalog, { ...DEST, repository_id: "0" }), /repository_id/);
  assert.throws(() => pinGithubDest(catalog, { ...DEST, repo: "not a repo" }), /github repo/);
  const none = structuredClone(catalog);
  none.rows = none.rows.filter((r) => r.label !== "Publish");
  assert.throws(() => pinGithubDest(none, DEST), /no github egress/);
  const two = structuredClone(catalog);
  two.rows.push({ ...structuredClone(two.rows[3]), role_id: 4, label: "Publish2" });
  assert.throws(() => pinGithubDest(two, DEST), /more than one github egress/);
});

test("the interactive selector set only names the interactive catalog's labels", () => {
  const labels = new Set(loadCatalogFile(INTERACTIVE).rows.map((r) => r.label));
  const fixture = JSON.parse(readFileSync(new URL("../catalog/selector_eval_interactive.json", import.meta.url), "utf8"));
  for (const c of fixture.cases) {
    for (const want of c.expect) assert.ok(labels.has(want), `${c.id}: ${want}`);
  }
});
