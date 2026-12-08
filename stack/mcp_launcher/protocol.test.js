// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { frame, lineSplitter } from "./protocol.js";

const collect = (opts = {}) => {
  const lines = [];
  const overflows = [];
  const splitter = lineSplitter({ onLine: (l) => lines.push(l), onOverflow: () => overflows.push(true), ...opts });
  return { lines, overflows, splitter };
};

test("frame: one JSON object and a newline", () => {
  assert.equal(frame({ op: "stop" }), '{"op":"stop"}\n');
});

test("lineSplitter: a line split across pushes, several in one, CRLF and strings", () => {
  const { lines, splitter } = collect();
  splitter.push(Buffer.from('{"a"'));
  splitter.push(Buffer.from(":1}\n{"));
  splitter.push('"b":2}\r\nthird\n');
  splitter.push(Buffer.from("\n"));
  assert.deepEqual(lines, ['{"a":1}', '{"b":2}', "third", ""]);
});

test("lineSplitter: multi-byte text cut between pushes is whole in its line", () => {
  const { lines, splitter } = collect();
  const bytes = Buffer.from("é\u2714\n");
  splitter.push(bytes.subarray(0, 1));
  splitter.push(bytes.subarray(1, 4));
  splitter.push(bytes.subarray(4));
  assert.deepEqual(lines, ["é\u2714"]);
});

test("lineSplitter: a line past the limit, whole or in pieces, calls onOverflow once and stops", () => {
  const whole = collect({ maxBytes: 8 });
  whole.splitter.push(Buffer.from("fits\n123456789\nafter\n"));
  assert.deepEqual(whole.lines, ["fits"]);
  assert.equal(whole.overflows.length, 1);
  whole.splitter.push("more\n");
  assert.deepEqual(whole.lines, ["fits"], "a dead splitter ignores what follows");

  const pieces = collect({ maxBytes: 8 });
  pieces.splitter.push("12345");
  pieces.splitter.push("6789");
  assert.equal(pieces.overflows.length, 1);
  pieces.splitter.push("x\n");
  assert.deepEqual(pieces.lines, []);

  const split = collect({ maxBytes: 8 });
  split.splitter.push("12345");
  split.splitter.push("6789\n");
  assert.equal(split.overflows.length, 1, "the pieces of a line count together");
  assert.deepEqual(split.lines, []);
});

test("lineSplitter: stop() drops what is half read and what comes after", () => {
  const { lines, splitter } = collect();
  splitter.push("half");
  splitter.stop();
  splitter.push(" done\nnext\n");
  assert.deepEqual(lines, []);
});

test("lineSplitter: onLine may stop the splitter, and the rest of the chunk is dropped", () => {
  const lines = [];
  const splitter = lineSplitter({
    onLine: (l) => {
      lines.push(l);
      splitter.stop();
    },
  });
  splitter.push("one\ntwo\n");
  assert.deepEqual(lines, ["one"]);
});
