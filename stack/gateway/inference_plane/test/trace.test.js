// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { newTraceId, newSpanId, TraceState, readTraceState, traceStatePath, traceparent, parseTraceparent } from "../trace.js";
import { isNewUserTurn } from "../anthropic.js";

const scratch = async (fn) => {
  const dir = await mkdtemp(join(tmpdir(), "trace-"));
  try {
    return await fn(new TraceState("sess", { AXIS_TRACE_STATE: join(dir, "t.json") }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
};

test("a call's trace is under the request that asked for it; a call no request asked for stays under the turn's root", () =>
  scratch((ts) => {
    const turn = ts.startTurn();
    const asking = { trace_id: turn.trace_id, span_id: newSpanId() };
    ts.noteAsked(["toolu_a", "toolu_b"], asking);
    assert.deepEqual(ts.forCall("toolu_a"), { ...turn, parent_span_id: asking.span_id });
    assert.deepEqual(ts.forCall("toolu_unknown"), turn);
    assert.deepEqual(ts.forCall(null), turn);
  }));

test("a call whose request is in an earlier turn links to it instead", () =>
  scratch((ts) => {
    const first = ts.startTurn();
    const asking = { trace_id: first.trace_id, span_id: newSpanId() };
    ts.noteAsked(["toolu_a"], asking);
    const second = ts.startTurn();
    assert.deepEqual(ts.forCall("toolu_a"), {
      ...second,
      links: [{ trace_id: first.trace_id, span_id: asking.span_id, attributes: { "gas.link.type": "asked_by" } }],
    });
    assert.equal(ts.resultParent("toolu_a", second), null, "nor is its result under a span of another trace");
  }));

test("a result is under its call, else under the request that asked for it", () =>
  scratch((ts) => {
    const turn = ts.startTurn();
    const asking = { trace_id: turn.trace_id, span_id: newSpanId() };
    ts.noteAsked(["toolu_ran", "toolu_harness"], asking);
    const call = { trace_id: turn.trace_id, span_id: newSpanId() };
    ts.noteRan("toolu_ran", call);
    assert.equal(ts.resultParent("toolu_ran", turn), call.span_id);
    assert.equal(ts.resultParent("toolu_harness", turn), asking.span_id);
    assert.equal(ts.resultParent("toolu_none", turn), null);
  }));

test("a request takes the links to the results it carried once, one per call", () =>
  scratch((ts) => {
    const turn = ts.startTurn();
    const r1 = { trace_id: turn.trace_id, span_id: newSpanId() };
    const again = { trace_id: turn.trace_id, span_id: newSpanId() };
    ts.noteFed(3, "toolu_a", r1);
    ts.noteFed(3, "toolu_a", again);
    assert.deepEqual(ts.takeFed(3), [{ ...r1, attributes: { "gas.link.type": "fed_by", "gas.tool_use_id": "toolu_a" } }]);
    assert.deepEqual(ts.takeFed(3), []);
    assert.deepEqual(ts.takeFed(4), []);
  }));

test("the registry forgets the oldest calls past its size", () =>
  scratch((ts) => {
    const turn = ts.startTurn();
    for (let i = 0; i < 1100; i += 1) ts.noteAsked([`toolu_${i}`], { trace_id: turn.trace_id, span_id: newSpanId() });
    assert.equal(ts.forCall("toolu_0").parent_span_id, undefined);
    assert.ok(ts.forCall("toolu_1099").parent_span_id);
  }));

test("traceparent round-trips a span and refuses anything else", () => {
  const span = { trace_id: newTraceId(), span_id: newSpanId() };
  assert.deepEqual(parseTraceparent(traceparent(span)), span);
  assert.equal(traceparent({ trace_id: "t1", span_id: span.span_id }), null);
  for (const bad of [null, "", "00-abc-def-01", `01-${span.trace_id}-${span.span_id}`]) assert.equal(parseTraceparent(bad), null);
});

test("trace/span ids use OTEL hex format (32 / 16 chars)", () => {
  assert.match(newTraceId(), /^[0-9a-f]{32}$/);
  assert.match(newSpanId(), /^[0-9a-f]{16}$/);
});

test("traceStatePath honors AXIS_TRACE_STATE override", () => {
  assert.equal(traceStatePath("s", { AXIS_TRACE_STATE: "/tmp/x.json" }), "/tmp/x.json");
});

test("traceStatePath derives a session-safe default path", () => {
  const p = traceStatePath("cc-a/b c", { TMPDIR: "/tmp" });
  assert.equal(p, join("/tmp", "axis-trace-cc-a_b_c.json"));
});

test("startTurn mints a new trace + root span and bumps the turn", async () => {
  const dir = await mkdtemp(join(tmpdir(), "trace-"));
  try {
    const env = { AXIS_TRACE_STATE: join(dir, "t.json") };
    const ts = new TraceState("sess", env);
    const t0 = ts.startTurn();
    assert.equal(t0.turn, 0);
    assert.match(t0.trace_id, /^[0-9a-f]{32}$/);
    const t1 = ts.startTurn();
    assert.equal(t1.turn, 1);
    assert.notEqual(t0.trace_id, t1.trace_id);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("ensure() creates a trace once, then reuses it (no turn bump)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "trace-"));
  try {
    const env = { AXIS_TRACE_STATE: join(dir, "t.json") };
    const ts = new TraceState("sess", env);
    const a = ts.ensure();
    const b = ts.ensure();
    assert.equal(a.trace_id, b.trace_id);
    assert.equal(a.turn, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("statefile is persisted and readable by the tool plane's reader", async () => {
  const dir = await mkdtemp(join(tmpdir(), "trace-"));
  try {
    const env = { AXIS_TRACE_STATE: join(dir, "t.json") };
    const ts = new TraceState("sess", env);
    const t = ts.startTurn();
    const onDisk = JSON.parse(await readFile(env.AXIS_TRACE_STATE, "utf8"));
    assert.equal(onDisk.trace_id, t.trace_id);
    assert.equal(onDisk.root_span_id, t.root_span_id);
    assert.equal(onDisk.session, "sess");
    // readTraceState is what the connector uses.
    const read = readTraceState("sess", env);
    assert.equal(read.trace_id, t.trace_id);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("readTraceState returns null when no statefile exists", () => {
  assert.equal(readTraceState("nope", { AXIS_TRACE_STATE: "/tmp/does-not-exist-xyz.json" }), null);
});

// --- turn detection (isNewUserTurn) --------------------------------------
test("a fresh string user prompt is a new turn", () => {
  assert.equal(isNewUserTurn({ messages: [{ role: "user", content: "fix the bug" }] }), true);
});

test("a tool_result continuation is NOT a new turn", () => {
  const body = {
    messages: [
      { role: "user", content: "fix the bug" },
      { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "run", input: {} }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: "ok" }] },
    ],
  };
  assert.equal(isNewUserTurn(body), false);
});

test("a new human message after a tool loop IS a new turn", () => {
  const body = {
    messages: [
      { role: "user", content: "fix the bug" },
      { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "run", input: {} }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: "ok" }] },
      { role: "assistant", content: "done" },
      { role: "user", content: "now add a test" },
    ],
  };
  assert.equal(isNewUserTurn(body), true);
});

test("empty/garbled body defaults to a new turn (trace always exists)", () => {
  assert.equal(isNewUserTurn({}), true);
  assert.equal(isNewUserTurn({ messages: [] }), true);
});

test("last message from assistant is not a new user turn", () => {
  assert.equal(
    isNewUserTurn({ messages: [{ role: "user", content: "hi" }, { role: "assistant", content: "yo" }] }),
    false,
  );
});

test("a system message after the user's (Claude Code's reminders) leaves the turn as it was", () => {
  const reminder = { role: "system", content: [{ type: "text", text: "# Environment\nPrimary working directory: /w" }] };
  assert.equal(isNewUserTurn({ messages: [{ role: "user", content: [{ type: "text", text: "fix the bug" }] }, reminder] }), true);
  const continuation = {
    messages: [
      { role: "user", content: "fix the bug" },
      { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "run", input: {} }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: "ok" }] },
      reminder,
    ],
  };
  assert.equal(isNewUserTurn(continuation), false);
  assert.equal(isNewUserTurn({ messages: [{ role: "user", content: "hi" }, { role: "assistant", content: "yo" }, reminder] }), false);
});

test("messages that are all system or developer ones open no turn: the harness's text alone is not a user's", () => {
  const reminder = { role: "system", content: [{ type: "text", text: "# Environment\nPrimary working directory: /w" }] };
  assert.equal(isNewUserTurn({ messages: [reminder] }), false);
  assert.equal(isNewUserTurn({ messages: [{ role: "developer", content: "fix the bug" }, reminder] }), false);
});
