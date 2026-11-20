// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { defaultCatalogPath, loadCatalogFile } from "./catalog.js";
import { loadNativeBaseline, nativeBaselinePath, NATIVE_BASELINE_SCHEMA, parseNativeBaseline } from "./native_baseline.js";
import { digestFile } from "./policy_digest.js";

const doc = (entries, extra = {}) => ({ schema: NATIVE_BASELINE_SCHEMA, source: "enterprise-catalog", entries, ...extra });
const entry = (path, why = "Claude Code writes it") => ({ path, why });

test("the shipped baseline sits beside the catalog, is its owner's, passes its pin, and holds only Claude Code's settings file", () => {
  const catalogPath = defaultCatalogPath();
  const path = nativeBaselinePath(catalogPath);
  assert.match(path, /deskside\.native-baseline\.json$/);
  const loaded = loadNativeBaseline(path, { catalogSource: loadCatalogFile(catalogPath).source, required: true });
  assert.deepEqual(loaded.entries, [".claude/settings.local.json"]);
  assert.equal(loaded.digest, digestFile(path));
});

test("a baseline is refused that another owns, names a path GAS syncs, or is not plainly what it says", () => {
  assert.deepEqual(parseNativeBaseline(doc([entry(".claude/settings.local.json")]), { catalogSource: "enterprise-catalog" }), [".claude/settings.local.json"]);
  const refused = (d, re) => assert.throws(() => parseNativeBaseline(d, { catalogSource: "enterprise-catalog" }), re);
  refused(doc([entry(".claude/settings.local.json")], { source: "someone-else" }), /catalog owner's to keep/);
  refused(doc([entry("src/app.py")]), /a path GAS syncs/);
  refused(doc([entry("CLAUDE.md")]), /a path GAS syncs/);
  refused(doc([entry("../.claude/settings.local.json")]), /not a plain path/);
  refused(doc([entry("/work/project/.envrc")]), /not a plain path/);
  refused(doc([entry(".claude/./settings.local.json")]), /not a plain path/);
  refused(doc([entry(".envrc", " ")]), /does not say why/);
  refused(doc([entry(".envrc"), entry(".envrc")]), /twice/);
  refused(doc([{ path: ".envrc", why: "x", owner: "me" }]), /not \{ path, why \}/);
  refused(doc([], { schema: "other" }), /schema/);
  refused(doc([], { owner: "me" }), /fields it may not: owner/);
  refused(doc([], { source: "" }), /names no source/);
});

test("a baseline whose pin does not match, or without one where it is required, does not load", () => {
  const dir = mkdtempSync(join(tmpdir(), "native-baseline-"));
  const path = join(dir, "x.native-baseline.json");
  writeFileSync(path, JSON.stringify(doc([entry(".claude/settings.local.json")])));
  assert.throws(() => loadNativeBaseline(path, { catalogSource: "enterprise-catalog", required: true }), /pin skipped/);
  assert.deepEqual(loadNativeBaseline(path, { catalogSource: "enterprise-catalog" }).entries, [".claude/settings.local.json"], "outside production a baseline may be unpinned");
  writeFileSync(join(dir, "x.native-baseline.digest"), `sha256:${"0".repeat(64)}\n`);
  assert.throws(() => loadNativeBaseline(path, { catalogSource: "enterprise-catalog" }), /pin mismatch/);
  writeFileSync(join(dir, "x.native-baseline.digest"), `${digestFile(path)}\n`);
  assert.equal(loadNativeBaseline(path, { catalogSource: "enterprise-catalog", required: true }).entries.length, 1);
});
