// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { assertCatalog } from "./catalog.js";
import { overlapSession, normalizeSession, parseCeiling, sessionPolicy, startCeiling, workRows } from "./session_ceiling.js";
import { overlapCatalogs } from "./authority_epoch.js";

const LABELS = ["Development", "Investigation", "Publish", "Research"];
const block = (over = {}) => ({ ceiling: ["Investigation", "Development"], developer: "narrow", approval_carry_s: 900, ...over });
const catalog = (session) => ({ rows: LABELS.map((label) => ({ label })), ...(session ? { session } : {}) });

test("session block: sorted, default is the ceiling when not named, approval_carry_s kept", () => {
  assert.deepEqual(normalizeSession(block(), LABELS), {
    ceiling: ["Development", "Investigation"],
    default: ["Development", "Investigation"],
    developer: "narrow",
    approval_carry_s: 900,
  });
  assert.deepEqual(normalizeSession(block({ default: [] }), LABELS).default, []);
});

test("session block: refused when malformed, so a typo never widens", () => {
  const refused = [
    [null, /must be an object/],
    [[], /must be an object/],
    [block({ extra: 1 }), /extra is not one of/],
    [block({ ceiling: "Development" }), /ceiling must be a list/],
    [block({ ceiling: ["Deploy"] }), /"Deploy", which is not a row/],
    [block({ ceiling: ["Research", "Research"] }), /Research twice/],
    [block({ default: ["Publish"] }), /Publish, which is outside the ceiling/],
    [block({ developer: "anyone" }), /developer must be/],
    [block({ developer: undefined }), /developer must be/],
    [block({ approval_carry_s: undefined }), /approval_carry_s must be/],
    [block({ approval_carry_s: -1 }), /approval_carry_s must be/],
    [block({ approval_carry_s: 3601 }), /approval_carry_s must be/],
    [block({ approval_carry_s: 1.5 }), /approval_carry_s must be/],
  ];
  for (const [raw, why] of refused) assert.throws(() => normalizeSession(raw, LABELS), why, JSON.stringify(raw));
});

test("a catalog's session block is checked with the catalog, and needs schema_version 2 or later", () => {
  const shipped = JSON.parse(readFileSync(new URL("../catalog/interactive.catalog.json", import.meta.url), "utf8"));
  assert.doesNotThrow(() => assertCatalog(structuredClone(shipped)));
  assert.throws(() => assertCatalog({ ...structuredClone(shipped), session: { ...shipped.session, ceiling: ["Nope"] } }), /catalog session ceiling/);
  assert.throws(() => assertCatalog({ ...structuredClone(shipped), session: { ...shipped.session, developer: "anyone" } }), /catalog session developer/);
});

test("the shipped catalogs start relaxed: every row is the ceiling and the default", () => {
  for (const name of ["interactive", "deskside"]) {
    const c = JSON.parse(readFileSync(new URL(`../catalog/${name}.catalog.json`, import.meta.url), "utf8"));
    const rows = c.rows.map((r) => r.label).sort();
    assert.deepEqual(c.session.ceiling, rows, name);
    assert.deepEqual(c.session.default, rows, name);
    assert.ok(c.session.approval_carry_s <= 900, name);
  }
});

test("parseCeiling: null when unset, [] for none, sorted and unique, refuses what is not a label", () => {
  assert.equal(parseCeiling(undefined), null);
  assert.equal(parseCeiling("  "), null);
  assert.deepEqual(parseCeiling("none"), []);
  assert.deepEqual(parseCeiling(" Research , Development,Research"), ["Development", "Research"]);
  for (const bad of ["Research,", "Re search", "1Row", "a;b", ",none"]) assert.throws(() => parseCeiling(bad), /is not a row label/, bad);
});

test("sessionPolicy: without a block every row, developer narrow, no carry cap", () => {
  assert.deepEqual(sessionPolicy(catalog(null), {}), {
    ceiling: LABELS,
    default: LABELS,
    developer: "narrow",
    approval_carry_s: null,
    declared: false,
  });
});

test("sessionPolicy: GAS_SESSION_CEILING only narrows, and refuses a row outside the catalog's ceiling", () => {
  const c = catalog(normalizeSession(block({ ceiling: LABELS, default: ["Investigation", "Research"], developer: "choose" }), LABELS));
  const p = sessionPolicy(c, { GAS_SESSION_CEILING: "Investigation,Publish" });
  assert.deepEqual(p.ceiling, ["Investigation", "Publish"]);
  assert.deepEqual(p.default, ["Investigation"]);
  assert.deepEqual(sessionPolicy(c, { GAS_SESSION_CEILING: "none" }).ceiling, []);
  const narrow = catalog(normalizeSession(block(), LABELS));
  assert.throws(() => sessionPolicy(narrow, { GAS_SESSION_CEILING: "Publish" }), /Publish, which is outside/);
  assert.throws(() => sessionPolicy(narrow, { GAS_SESSION_CEILING: "Bad Row" }), /is not a row label/);
});

test("startCeiling: the default when nothing is named; what the developer mode allows, else refused", () => {
  const policy = (developer) => ({ ceiling: LABELS, default: ["Investigation", "Research"], developer });
  assert.deepEqual(startCeiling(policy("none"), null), { ok: true, ceiling: ["Investigation", "Research"] });
  assert.deepEqual(startCeiling(policy("none"), ["Research", "Investigation"]).ok, true);
  assert.equal(startCeiling(policy("none"), ["Investigation"]).code, "ceiling_not_chosen");
  assert.equal(startCeiling(policy("none"), []).code, "ceiling_not_chosen");

  assert.deepEqual(startCeiling(policy("narrow"), ["Investigation"]), { ok: true, ceiling: ["Investigation"] });
  assert.deepEqual(startCeiling(policy("narrow"), []), { ok: true, ceiling: [] });
  const wider = startCeiling(policy("narrow"), ["Investigation", "Publish"]);
  assert.equal(wider.ok, false);
  assert.equal(wider.code, "ceiling_outside");
  assert.match(wider.error, /Publish is outside/);

  assert.deepEqual(startCeiling(policy("choose"), ["Publish"]), { ok: true, ceiling: ["Publish"] });
  assert.equal(startCeiling(policy("choose"), ["Deploy"]).code, "ceiling_outside");
});

test("workRows: the rows the work started with, within the ceiling in force now; the default for an older root", () => {
  const p = { ceiling: ["Investigation", "Research"], default: ["Investigation"], developer: "narrow" };
  assert.deepEqual([...workRows(p, ["Investigation", "Publish", "Research"])], ["Investigation", "Research"]);
  assert.deepEqual([...workRows(p, [])], []);
  assert.deepEqual([...workRows(p, null)], ["Investigation"]);
});

test("a narrowing edit narrows the session block too: rows both name, the stricter mode, the shorter carry", () => {
  const a = normalizeSession({ ceiling: LABELS, default: ["Investigation", "Research"], developer: "choose", approval_carry_s: 900 }, LABELS);
  const b = normalizeSession({ ceiling: ["Investigation", "Publish"], developer: "narrow", approval_carry_s: 60 }, LABELS);
  assert.deepEqual(overlapSession(a, b, ["Investigation", "Publish", "Research"]), {
    ceiling: ["Investigation", "Publish"],
    default: ["Investigation"],
    developer: "narrow",
    approval_carry_s: 60,
  });
  assert.deepEqual(overlapSession(null, b, ["Publish"]), { ceiling: ["Publish"], default: ["Publish"], developer: "narrow", approval_carry_s: 60 });
  assert.equal(overlapSession(null, null, LABELS), null);

  const shipped = assertCatalog(JSON.parse(readFileSync(new URL("../catalog/interactive.catalog.json", import.meta.url), "utf8")));
  const edited = { ...shipped, rows: shipped.rows.filter((r) => r.label !== "Publish") };
  edited.session = { ...shipped.session, ceiling: shipped.session.ceiling.filter((l) => l !== "Publish"), default: ["Investigation"], developer: "none" };
  const overlap = overlapCatalogs(shipped, edited);
  assert.doesNotThrow(() => assertCatalog(structuredClone(overlap)), "what is in force after the edit is a catalog");
  assert.deepEqual([overlap.session.ceiling, overlap.session.default, overlap.session.developer], [["Development", "Investigation", "Research"], ["Investigation"], "none"]);
});
