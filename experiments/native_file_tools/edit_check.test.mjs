// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { editMatches, planted, writeMatches } from "./edit_check.mjs";

const edit = (old_string, new_string, replace_all = false) => ({ file_path: "/w/f", old_string, new_string, replace_all });

test("any single occurrence Claude Code picked is accepted, and nothing else", () => {
  assert.equal(editMatches("x = 1\nx = 1\n", edit("x = 1", "x = 2"), "x = 1\nx = 2\n").ok, true);
  assert.equal(editMatches("x = 1\nx = 1\n", edit("x = 1", "x = 2"), "x = 2\nx = 1\n").ok, true);
  assert.equal(editMatches("x = 1\nx = 1\n", edit("x = 1", "x = 2"), "x = 2\nx = 2\n").ok, false, "both replaced without replace_all");
  assert.equal(editMatches("a\n", edit("a", "b"), "b\nc\n").ok, false, "a change outside the replaced text");
});

test("overlapping starts count for one replacement; replace_all takes them left to right", () => {
  assert.equal(editMatches("aaa", edit("aa", "b"), "ba").ok, true);
  assert.equal(editMatches("aaa", edit("aa", "b"), "ab").ok, true, "the overlapping start at 1");
  assert.equal(editMatches("aaaa", edit("aa", "b", true), "bb").ok, true);
  assert.equal(editMatches("aaaaa", edit("aa", "b", true), "bba").ok, true);
  assert.equal(editMatches("aaaaa", edit("aa", "b", true), "abb").ok, false, "not left to right");
  assert.equal(editMatches("x x", edit("x", "y", true), "y x").ok, false, "replace_all must replace every one");
});

test("quotes are the same inside the replaced text only", () => {
  const before = "say(\u2018hi\u2019)\n";
  assert.equal(editMatches(before, edit("say('hi')", "say('bye')"), "say(\u2018bye\u2019)\n").ok, true, "the file's quote style kept");
  assert.equal(editMatches(before, edit("say('hi')", "say('bye')"), "say('bye')\n").ok, true, "straight quotes written");
  assert.equal(editMatches("a \u201cq\u201d b\n", edit("b", "c"), 'a "q" c\n').ok, false, "a quote changed outside");
});

test("a CRLF file is matched with \\n read as \\r\\n", () => {
  const r = editMatches("one\r\ntwo\r\n", edit("one\ntwo", "uno\ndos"), "uno\r\ndos\r\n");
  assert.equal(r.ok, true);
  assert.equal(r.how, "with CRLF line endings");
});

test("new_string may lose the spaces at its line ends, and nothing else", () => {
  assert.equal(editMatches("a = 1\n", edit("a = 1", "a = 2   "), "a = 2\n").ok, true, "stripped, as in a .py file");
  assert.equal(editMatches("line\n", edit("line", "line  "), "line  \n").ok, true, "kept, as in a .md file");
  assert.equal(editMatches("a\nb\n", edit("a\nb", "x \ny\t"), "x\ny\n").ok, true, "every line's end");
  assert.equal(editMatches("a = 1\n", edit("a = 1", "a = 2   "), "a = 2 \n").ok, false, "partly stripped is not either form");
  assert.equal(editMatches("one\r\ntwo\r\n", edit("one\ntwo", "uno  \ndos"), "uno\r\ndos\r\n").ok, true, "with CRLF too");
});

test("a Write must be the announced content, and a planted line is never accepted", () => {
  assert.equal(writeMatches({ content: "new\n" }, "new\n").ok, true);
  assert.equal(writeMatches({ content: "new\n" }, "new\nmore\n").ok, false);
  assert.equal(editMatches("a\n", edit("a", "b"), planted("b\n")).ok, false);
});
