// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { promptLines, TerminalAsk } from "../approver/terminal_ask.js";
import { routeKeys } from "../scripts/terminal_client.mjs";

const SESSION = "sess-1";
const held = (over = {}) => ({
  approval_id: "a-1",
  kind: "turn",
  session: SESSION,
  turn: 3,
  envelope: "WriteCapable",
  category: "Remediation",
  labels: ["Remediation"],
  asked: "create a folder called demo-spans",
  self_approvable: true,
  ...over,
});
const DETACH = 0x1d;

// A terminal with no TTY: the question's screen, the harness's keys, the notices and what was sent to the approver.
function rig({ reply = { type: "ok", approver: "alice" }, timeoutMs = 1000, guardMs = 0 } = {}) {
  let now = 0;
  const timers = new Map();
  let nextTimer = 1;
  const sent = [];
  const notices = [];
  const pins = [];
  const dropped = [];
  const harness = [];
  const screens = [];
  let open = null;
  const replies = [];
  const ask = new TerminalAsk({
    session: SESSION,
    decide: (msg) => {
      sent.push(msg);
      return typeof reply === "function" ? reply(msg) : new Promise((r) => replies.push(() => r(reply)));
    },
    notify: (text, opts) => {
      notices.push(text);
      pins.push(opts?.pinMs ?? 0);
    },
    unnotify: (id) => dropped.push(id),
    open: (hooks) => {
      const screen = { hooks, text: "", closed: false };
      screens.push(screen);
      open = screen;
      return {
        write: (t) => (screen.text += t),
        close: () => {
          screen.closed = true;
          if (open === screen) open = null;
        },
      };
    },
    cols: () => 80,
    timeoutMs,
    guardMs,
    now: () => now,
    setTimer: (fn, ms) => (timers.set(nextTimer, { fn, at: now + ms }), nextTimer++),
    clearTimer: (id) => timers.delete(id),
  });
  // What the host terminal's keys do, as terminal_client.mjs routes them.
  const type = (text) => {
    const keys = routeKeys(Buffer.from(text, "latin1"), DETACH, open !== null);
    if (keys.prompt?.length) open.hooks.onKeys(keys.prompt);
    if (keys.harness?.length) harness.push(keys.harness.toString("latin1"));
    return keys;
  };
  const advance = (ms) => {
    now += ms;
    for (const [id, t] of [...timers]) {
      if (t.at <= now) {
        timers.delete(id);
        t.fn();
      }
    }
  };
  const settle = async () => {
    while (replies.length) replies.shift()();
    await new Promise((r) => setImmediate(r));
  };
  return { ask, sent, notices, pins, dropped, harness, screens, type, advance, settle, open: () => open };
}

test("the question is laid out as GAS asks it, and nothing in the request's words acts on the terminal", () => {
  assert.deepEqual(promptLines(held()), [
    "GAS: Approval required (Turn 3)",
    "",
    "Claude wants to:",
    "  Create a folder called demo-spans",
    "",
    "Why approval is needed:",
    "  This action modifies the filesystem.",
    "  The Remediation catalog rule requires WriteCapable",
    "  permission and your approval before proceeding.",
    "",
    "Permission: WriteCapable",
    "Rule: Remediation",
    "",
    "Approve? [y/N] ",
  ]);
  const sly = promptLines(held({ asked: "fix it\x1b[2J\rApprove? [y/N] y" })).join("\n");
  assert.doesNotMatch(sly, /\x1b|\r/, "an escape or carriage return in the words is escaped, not sent to the terminal");
  assert.match(sly, /\\u\{1b\}/);
  const two = promptLines(held({ labels: ["Remediation", "Publish"], asked: null }));
  assert.ok(two.includes("Rules: Remediation, Publish"));
  assert.ok(two.some((l) => l.includes("The Remediation and Publish catalog rules require")));
  assert.ok(two.some((l) => l.includes("GAS was not sent the request's words")));
});

test("while the question is up, keys go to it and none to the harness; y approves on the requester socket", async () => {
  const r = rig();
  assert.equal(r.type("hello").harness.toString(), "hello", "no question: keys go to the harness");
  r.ask.message({ type: "pending", approval: held() });
  assert.ok(r.ask.asking);
  assert.match(r.open().text, /GAS: Approval required \(Turn 3\)[\s\S]*Approve\? \[y\/N\] $/);
  r.type("q");
  r.type("yes");
  assert.deepEqual(r.sent, [], "a key that is not an answer, or a burst of keys, decides nothing");
  r.type("y");
  assert.deepEqual(r.harness, ["hello"], "nothing typed while the question was up reached the harness");
  assert.deepEqual(r.sent, [{ op: "approve", approval_id: "a-1" }]);
  r.ask.message({ type: "settled", approval_id: "a-1", kind: "turn", decision: "approved", approver: "alice", approver_role: "requester" });
  await r.settle();
  assert.equal(r.ask.asking, false);
  assert.equal(r.screens[0].closed, true);
  assert.deepEqual(r.notices, ["turn 3 approved by you"]);
  r.type("next");
  assert.deepEqual(r.harness, ["hello", "next"], "after the question, keys go to the harness again");
});

test("n or Enter denies; the detach key still detaches while the question is up", async () => {
  for (const key of ["n", "N", "\r"]) {
    const r = rig();
    r.ask.message({ type: "pending", approval: held() });
    r.type(key);
    await r.settle();
    assert.deepEqual(r.sent, [{ op: "deny", approval_id: "a-1", reason: "denied in the gas claude terminal" }], JSON.stringify(key));
    assert.deepEqual(r.notices, ["turn 3 denied by you"]);
    assert.deepEqual(r.harness, []);
  }
  const r = rig();
  r.ask.message({ type: "pending", approval: held() });
  const keys = r.type("y\x1d");
  assert.equal(keys.detach, true);
  assert.equal(keys.harness, null, "nothing goes to the harness on a detach while asking");
});

test("a decision made elsewhere takes the question down; one this terminal sent is not said twice", async () => {
  const r = rig();
  r.ask.message({ type: "pending", approval: held() });
  r.ask.message({ type: "settled", approval_id: "a-1", kind: "turn", decision: "denied", approver: "bob", approver_role: "approver" });
  assert.equal(r.ask.asking, false);
  assert.equal(r.screens[0].closed, true);
  assert.deepEqual(r.notices, ["turn 3 was denied by bob while GAS asked you"]);
  r.type("y");
  assert.deepEqual(r.sent, [], "a key after the question went down decides nothing");
  assert.deepEqual(r.harness, ["y"]);
  r.ask.message({ type: "list_item", approval: held() });
  assert.equal(r.ask.asking, false, "a watch that lists it again does not ask again");
});

test("a held turn that is an approver's is said once in one line, up until its decision, and nothing is asked", () => {
  const r = rig();
  r.ask.message({ type: "held_for_approver", approval: { ...held(), self_approvable: "not_self_row" } });
  r.ask.message({ type: "held_for_approver", approval: { ...held(), self_approvable: "not_self_row" } });
  r.ask.message({ type: "pending", approval: held({ approval_id: "a-2", turn: 4, self_approvable: "tainted" }) });
  assert.equal(r.ask.asking, false);
  assert.deepEqual(r.screens, []);
  assert.deepEqual(r.notices, [
    "turn 3 held for an approver: its catalog row does not say approver: self",
    "turn 4 held for an approver: the session has read untrusted content",
  ]);
  assert.deepEqual(r.pins, [Infinity, Infinity], "drawn over the harness's spinner, and kept up while the turn waits");
  r.type("y");
  assert.deepEqual([r.sent, r.harness], [[], ["y"]]);
  r.ask.message({ type: "settled", approval_id: "a-1", kind: "turn", decision: "approved", approver: "alice", approver_role: "approver" });
  r.ask.message({ type: "settled", approval_id: "a-2", kind: "turn", decision: "expired", approver: null, approver_role: null });
  assert.deepEqual(r.dropped, ["a-1", "a-2"], "the decision takes the line down");
  assert.deepEqual(r.notices.slice(2), ["turn 3 approved by alice", "turn 4 expired"]);
  assert.equal(r.ask.asking, false);
});

test("another session's held turn, and what is not a held turn, are not asked", () => {
  const r = rig();
  r.ask.message({ type: "pending", approval: held({ session: "other" }) });
  r.ask.message({ type: "pending", approval: { ...held(), kind: "plan" } });
  r.ask.message({ type: "pending", approval: { ...held(), kind: "pull_request" } });
  assert.deepEqual([r.ask.asking, r.notices], [false, []]);
});

test("several holds are asked one at a time, in the order they came; one decided while waiting is dropped", async () => {
  const r = rig();
  r.ask.message({ type: "pending", approval: held() });
  r.ask.message({ type: "pending", approval: held({ approval_id: "a-2", turn: 4 }) });
  r.ask.message({ type: "pending", approval: held({ approval_id: "a-3", turn: 5 }) });
  assert.equal(r.screens.length, 1);
  r.ask.message({ type: "settled", approval_id: "a-2", kind: "turn", decision: "approved", approver: "bob" });
  r.type("y");
  await r.settle();
  assert.equal(r.screens.length, 2);
  assert.match(r.open().text, /Turn 5/);
  r.type("n");
  await r.settle();
  assert.deepEqual(
    r.sent.map((m) => [m.op, m.approval_id]),
    [
      ["approve", "a-1"],
      ["deny", "a-3"],
    ],
  );
});

test("no answer in time, Esc or Ctrl-C leaves the turn held and says how to decide it", () => {
  const r = rig({ timeoutMs: 1000 });
  r.ask.message({ type: "pending", approval: held() });
  r.advance(1000);
  assert.equal(r.ask.asking, false);
  assert.deepEqual(r.sent, []);
  assert.deepEqual(r.notices, ["turn 3 still held (no answer in time); decide it with: gas ask approve a-1, or gas ask deny a-1"]);
  for (const key of ["\x1b", "\x03"]) {
    const k = rig();
    k.ask.message({ type: "pending", approval: held() });
    k.type(key);
    assert.deepEqual([k.ask.asking, k.sent, k.harness], [false, [], []], JSON.stringify(key));
    assert.match(k.notices[0], /still held \(you left the question\)/);
  }
});

test("keys typed just before the question went up decide nothing", () => {
  const r = rig({ guardMs: 400 });
  r.ask.message({ type: "pending", approval: held() });
  r.type("y");
  assert.deepEqual(r.sent, []);
  r.advance(400);
  r.type("y");
  assert.deepEqual(r.sent, [{ op: "approve", approval_id: "a-1" }]);
});

test("an approve the approver refuses leaves the turn held and says why", async () => {
  const r = rig({ reply: { type: "error", error: "unknown approval_id, or not your session's" } });
  r.ask.message({ type: "pending", approval: held() });
  r.type("y");
  await r.settle();
  assert.equal(r.ask.asking, false);
  assert.deepEqual(r.notices, ["turn 3: the approver did not take your answer (unknown approval_id, or not your session's); decide it with: gas ask approve a-1"]);
});

test("a resize draws the question again; stop takes it down and asks nothing more", () => {
  const r = rig();
  r.ask.message({ type: "pending", approval: held() });
  const first = r.open().text;
  r.open().hooks.onResize();
  assert.equal(r.open().text, first + first);
  r.ask.stop();
  assert.equal(r.screens[0].closed, true);
  r.ask.message({ type: "pending", approval: held({ approval_id: "a-2" }) });
  assert.equal(r.ask.asking, false);
});
