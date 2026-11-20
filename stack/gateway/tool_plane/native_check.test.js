// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { followsFrom, textOf } from "./native_check.js";

const edit = (old_string, new_string, replace_all = false) => ({ tool: "Edit", input: { file_path: "/w/f", old_string, new_string, replace_all } });
const write = (content) => ({ tool: "Write", input: { file_path: "/w/f", content } });
const ok = (before, calls, observed) => followsFrom(before, calls, observed).ok;

test("any single occurrence Claude Code picked is accepted, and nothing else", () => {
  assert.equal(ok("x = 1\nx = 1\n", [edit("x = 1", "x = 2")], "x = 1\nx = 2\n"), true);
  assert.equal(ok("x = 1\nx = 1\n", [edit("x = 1", "x = 2")], "x = 2\nx = 1\n"), true);
  assert.equal(ok("x = 1\nx = 1\n", [edit("x = 1", "x = 2")], "x = 2\nx = 2\n"), false, "both replaced without replace_all");
  assert.equal(ok("a\n", [edit("a", "b")], "b\nc\n"), false, "a change outside the replaced text");
});

test("overlapping starts count for one replacement; replace_all takes them left to right", () => {
  assert.equal(ok("aaa", [edit("aa", "b")], "ba"), true);
  assert.equal(ok("aaa", [edit("aa", "b")], "ab"), true, "the overlapping start at 1");
  assert.equal(ok("aaaa", [edit("aa", "b", true)], "bb"), true);
  assert.equal(ok("aaaaa", [edit("aa", "b", true)], "bba"), true);
  assert.equal(ok("aaaaa", [edit("aa", "b", true)], "abb"), false, "not left to right");
  assert.equal(ok("x x", [edit("x", "y", true)], "y x"), false, "replace_all must replace every one");
});

test("quotes are the same inside the replaced text only", () => {
  const before = "say(\u2018hi\u2019)\n";
  assert.equal(ok(before, [edit("say('hi')", "say('bye')")], "say(\u2018bye\u2019)\n"), true, "the file's quote style kept");
  assert.equal(ok(before, [edit("say('hi')", "say('bye')")], "say('bye')\n"), true, "straight quotes written");
  assert.equal(ok("a \u201cq\u201d b\n", [edit("b", "c")], 'a "q" c\n'), false, "a quote changed outside");
});

test("a CRLF file is matched with \\n read as \\r\\n, and line ends may be trimmed", () => {
  assert.equal(ok("one\r\ntwo\r\n", [edit("one\ntwo", "uno\ndos")], "uno\r\ndos\r\n"), true);
  assert.equal(ok("a = 1\n", [edit("a = 1", "a = 2   ")], "a = 2\n"), true, "stripped, as in a .py file");
  assert.equal(ok("line\n", [edit("line", "line  ")], "line  \n"), true, "kept, as in a .md file");
  assert.equal(ok("a = 1\n", [edit("a = 1", "a = 2   ")], "a = 2 \n"), false, "partly stripped is not either form");
  assert.equal(ok("one\r\ntwo\r\n", [edit("one\ntwo", "uno  \ndos")], "uno\r\ndos\r\n"), true, "with CRLF too");
});

test("a Write is the announced content, a new file included", () => {
  assert.equal(ok("old\n", [write("new\n")], "new\n"), true);
  assert.equal(ok(null, [write("new\n")], "new\n"), true, "a file the lease did not have");
  assert.equal(ok("old\n", [write("new\n")], "new\nmore\n"), false);
  assert.equal(ok("same\n", [write("same\n")], "same\n"), true, "a Write of what the file held changes nothing, and is right");
});

test("several calls to one file are followed in order, the second from the first's result", () => {
  assert.equal(ok("a = 1\nb = 1\n", [edit("a = 1", "a = 2"), edit("b = 1", "b = 2")], "a = 2\nb = 2\n"), true);
  assert.equal(ok("x\n", [edit("x", "y"), edit("y", "z")], "z\n"), true, "the second edits what the first wrote");
  assert.equal(ok("x\n", [edit("y", "z"), edit("x", "y")], "y\n"), false, "in the order announced, not any order");
  assert.equal(ok(null, [write("a = 1\n"), edit("a = 1", "a = 2")], "a = 2\n"), true, "a Write, then an Edit of it");
  assert.equal(ok("aa aa\n", [edit("aa", "b"), edit("aa", "c")], "b c\n"), true);
  assert.equal(ok("aa aa\n", [edit("aa", "b"), edit("aa", "c")], "c b\n"), true, "either occurrence first");
  assert.equal(ok("say('a') say('b')\n", [edit("say('a')", "say('x')"), edit("say('b')", "say('y')")], "say(\u2018x\u2019) say('y')\n"), true, "each replaced span keeps its own quotes");
  assert.equal(ok("q 'z'\nr\n", [edit("r", "s"), edit("s", "t")], "q \u2018z\u2019\nt\n"), false, "outside every span, a quote is still a change");
});

test("what no call explains is refused: a change with none, a delete, a call that did not apply", () => {
  assert.deepEqual(followsFrom("a\n", [], "a\n"), { ok: true, how: "no call, no change" });
  assert.equal(ok("a\n", [], "b\n"), false);
  assert.equal(followsFrom("a\n", [edit("a", "b")], null).how, "deleted, which no native file tool does");
  assert.match(followsFrom("a\n", [edit("zz", "b")], "b\n").how, /could not apply/);
  assert.match(followsFrom("a\n", [{ tool: "Read", input: {} }], "a\n").how, /changes no file/);
  assert.equal(ok(null, [edit("a", "b")], "b\n"), false, "an Edit of a file that is not there");
});

test("a file's bytes are text only when they are UTF-8", () => {
  assert.equal(textOf(Buffer.from("héllo")), "héllo");
  assert.equal(textOf(null), null);
  assert.equal(textOf(Buffer.from([0xff, 0xfe, 0x00])), undefined);
});
