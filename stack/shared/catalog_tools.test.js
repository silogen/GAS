// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A catalog row's `tools` (catalog.js): the outside MCP tools a turn on that
// row may call, at schema_version 2. Once any row names them, a row that does
// not names none; the writer's overlap of two catalogs grants only the tools
// both do (authority_epoch.js overlapCatalogs), and a lease calls only what
// every row it holds by names (rowsGrantTool).

import { test } from "node:test";
import assert from "node:assert/strict";

import { assertCatalog, catalogScopesTools, normalizeRowTools, rowGrantsTool, shippedCatalogPath, loadCatalogFile } from "./catalog.js";
import { leaseRows, overlapCatalogs, rowDigest, rowsGrantTool, stampText } from "./authority_epoch.js";

const row = (label, role_id, extra = {}) => ({
  role_id,
  label,
  description: "d",
  envelope: "ReadOnly",
  project: "local",
  approval: "allow",
  egress: [],
  ...extra,
});
const v2 = (...rows) => ({ schema_version: 2, rows });

test("tools: <server>__<tool> and <server>__* load at schema_version 2, sorted and unique", () => {
  const c = assertCatalog(v2(row("Mail", 0, { tools: ["mail__send_email", "mail__get_unread", "mail__send_email", "files__*"] })));
  assert.deepEqual(c.rows[0].tools, ["files__*", "mail__get_unread", "mail__send_email"]);
  assert.deepEqual(assertCatalog(v2(row("None", 0, { tools: [] }))).rows[0].tools, [], "an empty list names no tool");
  assert.equal(normalizeRowTools(undefined), null);
});

test("any other tools are refused, and the error names the row", () => {
  for (const tools of [null, "mail__send", {}, ["send_email"], ["Mail__send"], ["mail_x__send"], ["mail__"], ["__send"], ["mail__send email"], [`mail__${"x".repeat(60)}`], [7]]) {
    assert.throws(() => assertCatalog(v2(row("Mail", 0, { tools }))), /catalog Mail: tools/, JSON.stringify(tools));
  }
});

test("tools need schema_version 2, where an older reader refuses a field it does not know", () => {
  assert.throws(() => assertCatalog({ rows: [row("Mail", 0, { tools: ["mail__send"] })] }), /catalog Mail: tools needs schema_version 2/);
  assert.throws(() => assertCatalog({ schema_version: 1, rows: [row("Mail", 0, { tools: ["mail__send"] })] }), /tools needs schema_version 2/);
});

test("a catalog scopes outside tools once any row names tools; then a row without them names none", () => {
  const scoped = assertCatalog(v2(row("Read", 0, { tools: ["mail__get_unread"] }), row("Other", 1)));
  assert.equal(catalogScopesTools(scoped), true);
  assert.equal(rowGrantsTool(scoped.rows[1], "mail__get_unread"), false);
  assert.equal(catalogScopesTools(assertCatalog(v2(row("Read", 0), row("Other", 1)))), false);
  for (const name of ["interactive", "production"]) {
    assert.equal(catalogScopesTools(loadCatalogFile(shippedCatalogPath(name))), false, `${name}: no shipped catalog scopes tools yet`);
  }
});

test("rowGrantsTool: the exact offered name, or its server's *; never a pattern or a name past 64 characters", () => {
  const r = { tools: ["mail__get_unread", "files__*"] };
  assert.equal(rowGrantsTool(r, "mail__get_unread"), true);
  assert.equal(rowGrantsTool(r, "mail__send_email"), false);
  assert.equal(rowGrantsTool(r, "files__delete_file"), true);
  assert.equal(rowGrantsTool(r, "files2__read"), false, "a * covers its own server only");
  assert.equal(rowGrantsTool(r, "files__*"), false, "a call names one tool");
  assert.equal(rowGrantsTool(r, "mail__get_unread__x"), false);
  assert.equal(rowGrantsTool({ tools: ["mail__*"] }, `mail__${"x".repeat(60)}`), false);
  assert.equal(rowGrantsTool({ tools: "mail__*" }, "mail__x"), false, "a malformed list names nothing");
  assert.equal(rowGrantsTool(null, "mail__x"), false);
});

test("rowsGrantTool: every row the lease holds by names the tool, and at least one row; unscoped catalogs decide nothing", () => {
  const catalog = assertCatalog(
    v2(row("Pay", 0, { tools: ["bank__read_file", "bank__send_money"] }), row("Read", 1, { tools: ["bank__read_file"] })),
  );
  const store = new Map([
    ["turn", { lease_id: "turn", parent_lease_id: "root", authority_epoch: stampText({ kind: "turn", label: "Pay" }) }],
    ["sub", { lease_id: "sub", parent_lease_id: "turn", authority_epoch: stampText({ kind: "subagent" }) }],
    ["child", { lease_id: "child", parent_lease_id: "turn", authority_epoch: stampText({ kind: "child", label: "Read" }) }],
    ["nolabel", { lease_id: "nolabel", parent_lease_id: "root", authority_epoch: stampText({ kind: "turn" }) }],
    ["gone", { lease_id: "gone", parent_lease_id: "root", authority_epoch: stampText({ kind: "turn", label: "Removed" }) }],
    ["root", { lease_id: "root", parent_lease_id: null, authority_epoch: null }],
  ]);
  const may = (lease, tool) => rowsGrantTool(catalog, leaseRows(store, catalog, lease), tool);
  assert.equal(may("turn", "bank__send_money"), true);
  assert.equal(may("turn", "bank__update_password"), false);
  assert.equal(may("sub", "bank__send_money"), true, "a sub-agent's lease holds by the turn's row");
  assert.equal(may("child", "bank__send_money"), false, "a lease narrower than the one above it calls no more than its own row");
  assert.equal(may("child", "bank__read_file"), true);
  assert.equal(may("nolabel", "bank__read_file"), false, "a turn admitted on no row calls no outside tool");
  assert.equal(may("gone", "bank__read_file"), false, "a row the catalog no longer has grants nothing");
  assert.equal(may(null, "bank__read_file"), false, "no turn lease, no outside tool");
  const open = assertCatalog(v2(row("Pay", 0), row("Read", 1)));
  assert.equal(rowsGrantTool(open, [], "bank__send_money"), true);
  assert.equal(rowsGrantTool(null, [], "bank__send_money"), true);
});

test("a row's tools are part of its digest; a row without them digests as before", () => {
  const before = assertCatalog(v2(row("Pay", 0)));
  const plain = rowDigest(before, "Pay");
  assert.equal(rowDigest(assertCatalog(v2(row("Pay", 0))), "Pay"), plain);
  const listed = rowDigest(assertCatalog(v2(row("Pay", 0, { tools: ["bank__send_money"] }))), "Pay");
  assert.notEqual(listed, plain);
  assert.notEqual(rowDigest(assertCatalog(v2(row("Pay", 0, { tools: ["bank__send_money", "bank__read_file"] }))), "Pay"), listed);
});

test("the writer's overlap grants the tools both catalogs grant: a narrowing on disk applies, a widening does not", () => {
  const loaded = assertCatalog(v2(row("Pay", 0, { tools: ["bank__read_file", "bank__send_money"] }), row("Read", 1, { tools: ["bank__read_file"] })));
  const narrowed = assertCatalog(v2(row("Pay", 0, { tools: ["bank__read_file"] }), row("Read", 1, { tools: ["bank__read_file"] })));
  const widened = assertCatalog(v2(row("Pay", 0, { tools: ["bank__*"] }), row("Read", 1, { tools: ["bank__*"] })));
  const byLabel = (c) => Object.fromEntries(c.rows.map((r) => [r.label, r.tools]));
  assert.deepEqual(byLabel(overlapCatalogs(loaded, narrowed)), { Pay: ["bank__read_file"], Read: ["bank__read_file"] });
  assert.deepEqual(byLabel(overlapCatalogs(loaded, widened)), { Pay: ["bank__read_file", "bank__send_money"], Read: ["bank__read_file"] });

  const unscoped = assertCatalog(v2(row("Pay", 0), row("Read", 1)));
  assert.deepEqual(byLabel(overlapCatalogs(unscoped, narrowed)), { Pay: ["bank__read_file"], Read: ["bank__read_file"] }, "a file that starts scoping narrows at once");
  assert.deepEqual(byLabel(overlapCatalogs(loaded, unscoped)), byLabel(loaded), "a file that stops scoping does not widen");
  const partly = assertCatalog(v2(row("Pay", 0, { tools: ["bank__read_file"] }), row("Read", 1)));
  assert.deepEqual(byLabel(overlapCatalogs(unscoped, partly)), { Pay: ["bank__read_file"], Read: [] }, "a row the file leaves without tools then names none");
  const both = overlapCatalogs(unscoped, unscoped);
  assert.equal(catalogScopesTools(both), false, "neither scopes: neither does the overlap");
});

test("an empty effective catalog cannot turn scoped access into ambient access", () => {
  const scoped = assertCatalog(v2(row("Pay", 0, { tools: ["bank__send_money"] })));
  const removed = assertCatalog(v2(row("Other", 0)));
  for (const current of [removed, null]) {
    const over = overlapCatalogs(scoped, current);
    assert.equal(catalogScopesTools(over), true);
    assert.equal(rowsGrantTool(over, ["Pay"], "bank__send_money"), false);
  }
});
