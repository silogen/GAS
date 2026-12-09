// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { ignoreMatcher, parseGitignore } from "./gitignore.js";

const m = (text, held) => ignoreMatcher(parseGitignore(text), held);

test("a name without a slash matches at any depth; a trailing slash only directories", () => {
  const g = m("*.log\ntarget/\n# a comment\n\n");
  for (const rel of ["a.log", "src/deep/b.log", "target/x", "crates/c/target/debug/app"]) assert.equal(g.ignores(rel), true, rel);
  assert.equal(g.ignores("target", true), true);
  assert.equal(g.ignores("target"), false, "a file named target is not a directory");
  for (const rel of ["a.txt", "log", "src/targets/x"]) assert.equal(g.ignores(rel), false, rel);
});

test("a leading or inner slash anchors at the work's root", () => {
  const g = m("/build\ndocs/out/\n");
  assert.equal(g.ignores("build/x.o"), true);
  assert.equal(g.ignores("tools/build/x.sh"), false);
  assert.equal(g.ignores("docs/out/i.html"), true);
  assert.equal(g.ignores("a/docs/out/i.html"), false);
});

test("**, ? and [...] as git has them", () => {
  const g = m("**/gen/**\nlogs/**/*.tmp\nfile?.bak\n[ab].o\n[!c].x\n");
  for (const rel of ["gen/a", "x/gen/y/z", "logs/a.tmp", "logs/x/y/a.tmp", "file1.bak", "a.o", "d.x"]) assert.equal(g.ignores(rel), true, rel);
  for (const rel of ["gen", "logs/a.txt", "file10.bak", "c.o", "c.x"]) assert.equal(g.ignores(rel), false, rel);
});

test("the last rule decides; nothing inside an ignored directory is taken back", () => {
  const g = m("*.log\n!keep.log\nout/\n!out/keep.txt\n");
  assert.equal(g.ignores("a.log"), true);
  assert.equal(g.ignores("keep.log"), false);
  assert.equal(g.ignores("out/keep.txt"), true, "out/ is ignored, so its files stay ignored");
});

test("a path the work holds, and the directories above it, are never ignored", () => {
  const g = m("build/\n*.gen.js\n", ["src/build/tool.js", "api.gen.js"]);
  assert.equal(g.ignores("src/build", true), false);
  assert.equal(g.ignores("src/build/tool.js"), false);
  assert.equal(g.ignores("src/build/new.js"), true, "a new file in it is");
  assert.equal(g.ignores("api.gen.js"), false);
  assert.equal(g.ignores("b.gen.js"), true);
});

test("escapes, trailing spaces and a pattern that cannot be read", () => {
  const g = m("\\#hash\n\\!bang\nspace.txt   \n[oops\n");
  assert.equal(g.ignores("#hash"), true);
  assert.equal(g.ignores("!bang"), true);
  assert.equal(g.ignores("space.txt"), true);
  assert.equal(g.ignores("[oops"), false, "an unclosed class is skipped");
  assert.equal(m("").ignores("anything"), false);
});
