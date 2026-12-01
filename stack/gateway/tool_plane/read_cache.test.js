// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { test } from "node:test";

import { createReadCache, parseRead, readCacheMode, unsentNote } from "./read_cache.js";

const ran = (text) => ({ ran: true, mcpText: text, result: { code: 0, timedOut: false } });

// What the read program prints for lines [from, to] of `file` (an array, line 1 first).
function body(file, from = 1, to = file.length, more = to < file.length ? to + 1 : null) {
  let s = "";
  for (let n = from; n <= to; n += 1) s += `${String(n).padStart(6)}\t${file[n - 1]}\n`;
  return more ? s + `[more lines follow: read again with offset=${more}]\n` : s;
}
// The read's result as host AXIS returns it: the output trimmed, then its exit.
const printed = (...a) => `${body(...a).trim()}\n[exit 0]`;
// A result the cache puts together: the program's lines as it prints them, then the exit.
const served = (text) => `${text}[exit 0]`;

// A read program over a file the test can change.
function program(file) {
  const state = { file, runs: 0 };
  state.run = (args) => async () => {
    state.runs += 1;
    const from = args.offset ?? 1;
    const to = Math.min(state.file.length, from + (args.limit ?? 2000) - 1);
    return ran(printed(state.file, from, to));
  };
  return state;
}

const lines = (n, tag = "x") => Array.from({ length: n }, (_, i) => `${tag} ${i + 1}`);

test("GAS_READ_CACHE is off by default and refuses an unknown mode", () => {
  assert.equal(readCacheMode({}), "off");
  assert.equal(readCacheMode({ GAS_READ_CACHE: "both" }), "both");
  assert.throws(() => readCacheMode({ GAS_READ_CACHE: "yes" }), /GAS_READ_CACHE/);
});

test("parseRead takes numbered lines in order, the more-lines note and the exit with its notes, nothing else", () => {
  const f = lines(30);
  assert.deepEqual(parseRead(printed(f, 3, 5)), { first: 3, lines: ["x 3", "x 4", "x 5"], more: 6, tail: "[exit 0]" });
  const enveloped = `${printed(f, 1, 2)}\n[envelope ReadOnly: read-only workspace, no network]`;
  assert.equal(parseRead(enveloped).tail, "[exit 0]\n[envelope ReadOnly: read-only workspace, no network]");
  assert.equal(parseRead(body(f, 1, 2)), null, "no exit");
  assert.equal(parseRead("a.py is empty.\n[exit 0]"), null);
  assert.equal(parseRead("[withheld by GAS (sha256:00)]"), null);
  assert.equal(parseRead(`${body(f, 1, 2)}[stderr]\nwarning\n[exit 0]`), null);
  assert.equal(parseRead(served(body(f, 1, 2) + body(f, 4, 4))), null, "a gap");
});

test("off: every read runs and comes back whole", async () => {
  const c = createReadCache({ mode: "off" });
  const p = program(lines(10));
  for (let i = 0; i < 3; i += 1) assert.equal((await c.read({ file_path: "a" }, "L1", p.run({}))).mcpText, printed(p.file));
  assert.equal(p.runs, 3);
});

test("tokens: an overlapping read sends only the new lines and names the read that sent the rest", async () => {
  const events = [];
  const c = createReadCache({ mode: "tokens", emit: (e, f) => events.push([e, f]) });
  const p = program(lines(300));
  const a = { file_path: "a", offset: 1, limit: 100 };
  const b = { file_path: "a", offset: 81, limit: 100 };
  assert.equal((await c.read(a, "L1", p.run(a))).mcpText, printed(p.file, 1, 100));
  const second = (await c.read(b, "L1", p.run(b))).mcpText;
  assert.equal(second, served(unsentNote(81, 100, { first: 1, last: 100 }) + body(p.file, 101, 180)));
  assert.equal(p.runs, 2, "every read still runs");
  assert.equal(events.length, 1);
  assert.equal(events[0][0], "axis.read.unchanged");
  assert.equal(events[0][1].lines_unsent, 20);
  assert.deepEqual(events[0][1].earlier_reads, ["lines 1-100"]);
});

test("tokens: the same read again is one note; fewer than five unchanged lines are sent again", async () => {
  const c = createReadCache({ mode: "tokens" });
  const p = program(lines(50));
  const a = { file_path: "a", offset: 1, limit: 40 };
  await c.read(a, "L1", p.run(a));
  assert.equal((await c.read(a, "L1", p.run(a))).mcpText, served(unsentNote(1, 40, { first: 1, last: 40 }) + "[more lines follow: read again with offset=41]\n"));
  const b = { file_path: "a", offset: 38, limit: 10 };
  assert.equal((await c.read(b, "L1", p.run(b))).mcpText, printed(p.file, 38, 47));
});

test("tokens: a changed line sends the whole result and starts the file's record again", async () => {
  const c = createReadCache({ mode: "tokens" });
  const p = program(lines(20));
  await c.read({ file_path: "a" }, "L1", p.run({}));
  p.file = [...p.file.slice(0, 9), "inserted", ...p.file.slice(9)];
  assert.equal((await c.read({ file_path: "a" }, "L1", p.run({}))).mcpText, printed(p.file));
  assert.equal((await c.read({ file_path: "a" }, "L1", p.run({}))).mcpText, served(unsentNote(1, 21, { first: 1, last: 21 })));
});

test("skip: a range inside what the lease already got is answered without running, as the program prints it", async () => {
  const events = [];
  const c = createReadCache({ mode: "skip", emit: (e) => events.push(e) });
  const p = program(lines(300));
  const a = { file_path: "a", offset: 1, limit: 120 };
  const b = { file_path: "a", offset: 100, limit: 120 };
  await c.read(a, "L1", p.run(a));
  await c.read(b, "L1", p.run(b));
  assert.equal(p.runs, 2, "lines 121-219 were not held");
  const inside = { file_path: "a", offset: 50, limit: 100 };
  assert.equal((await c.read(inside, "L1", p.run(inside))).mcpText, served(body(p.file, 50, 149)));
  assert.equal(p.runs, 2);
  assert.deepEqual(events, ["axis.toolcall.cached"]);
});

test("skip: the end of the file is known only from a read that reached it", async () => {
  const c = createReadCache({ mode: "skip" });
  const p = program(lines(30));
  await c.read({ file_path: "a" }, "L1", p.run({}));
  const tail = { file_path: "a", offset: 25, limit: 100 };
  assert.equal((await c.read(tail, "L1", p.run(tail))).mcpText, served(body(p.file, 25, 30)));
  const past = { file_path: "a", offset: 40 };
  await c.read(past, "L1", p.run(past));
  assert.equal(p.runs, 2, "a read past the end is run, for the program's own message");
});

test("skip: write, edit or run, or a new lease, empties what is held", async () => {
  const c = createReadCache({ mode: "skip" });
  const p = program(lines(10));
  await c.read({ file_path: "a" }, "L1", p.run({}));
  await c.read({ file_path: "a" }, "L2", p.run({}));
  assert.equal(p.runs, 2);
  c.mutated();
  await c.read({ file_path: "a" }, "L2", p.run({}));
  assert.equal(p.runs, 3);
});

test("both: a held range the model was also sent comes back as a note", async () => {
  const c = createReadCache({ mode: "both" });
  const p = program(lines(10));
  await c.read({ file_path: "a" }, "L1", p.run({}));
  assert.equal((await c.read({ file_path: "a" }, "L1", p.run({}))).mcpText, served(unsentNote(1, 10, { first: 1, last: 10 })));
  assert.equal(p.runs, 1);
});

test("a refused, failed or withheld read is neither held nor trimmed", async () => {
  const c = createReadCache({ mode: "both" });
  let n = 0;
  const texts = [
    { ran: true, mcpText: "[stderr]\ndenied\n[exit 1]", result: { code: 1 } },
    ran("[withheld by GAS (sha256:00): this tool result could not be checked in time]"),
    ran(printed(lines(3))),
  ];
  const run = async () => texts[n++];
  assert.equal((await c.read({ file_path: "a" }, "L1", run)).mcpText, "[stderr]\ndenied\n[exit 1]");
  assert.match((await c.read({ file_path: "a" }, "L1", run)).mcpText, /^\[withheld/);
  assert.equal((await c.read({ file_path: "a" }, "L1", run)).mcpText, printed(lines(3)));
  assert.equal(n, 3);
});
