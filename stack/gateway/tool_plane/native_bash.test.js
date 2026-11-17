// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { BASH_TIMEOUT_CAP_MS, checkBashInput, commandDigest, createNativeBashResults, displayInput } from "./native_bash.js";

test("a native Bash call runs with only the arguments in its table", () => {
  assert.deepEqual(checkBashInput({ command: "make test" }), { ok: true, command: "make test", timeoutMs: null });
  assert.deepEqual(checkBashInput({ command: "make test", description: "Run the tests", timeout: 5000, run_in_background: false }), {
    ok: true,
    command: "make test",
    timeoutMs: 5000,
  });
  assert.deepEqual(checkBashInput({ command: "x", timeout: BASH_TIMEOUT_CAP_MS }).timeoutMs, BASH_TIMEOUT_CAP_MS);
  const refused = (input) => {
    const r = checkBashInput(input);
    assert.equal(r.ok, false, JSON.stringify(input));
    return r.reason;
  };
  assert.match(refused({ command: "sleep 9", run_in_background: true }), /run_in_background is not available/);
  assert.match(refused({ command: "sleep 9", run_in_background: "false" }), /run_in_background/);
  assert.match(refused({ command: "ls", dangerouslyDisableSandbox: true }), /"dangerouslyDisableSandbox"/);
  assert.match(refused({ command: "ls", cwd: "/", env: {} }), /"cwd", "env"/);
  assert.match(refused({ command: "" }), /non-empty/);
  assert.match(refused({ command: "   " }), /non-empty/);
  assert.match(refused({ command: ["ls"] }), /non-empty/);
  assert.match(refused({}), /non-empty/);
  assert.match(refused({ command: "ls", description: 1 }), /description/);
  for (const timeout of [0, -1, 1.5, BASH_TIMEOUT_CAP_MS + 1, "5000"]) assert.match(refused({ command: "ls", timeout }), /timeout/, String(timeout));
  for (const input of [null, "ls", ["ls"]]) assert.match(refused(input), /not an object/);
});

test("what Claude Code shows is the command as GAS ran it, and its description", () => {
  assert.deepEqual(displayInput({ command: "ls", description: "List", timeout: 9, run_in_background: false }), { command: "ls", description: "List" });
  assert.deepEqual(displayInput({ command: "ls" }), { command: "ls" });
});

test("a run's result goes back once, to its call's id and exactly its command, and taking it runs nothing", () => {
  const results = createNativeBashResults();
  results.settle("toolu_1", "make test", { ran: true, result: { code: 0 }, mcpText: "ok" });
  results.settle("toolu_2", "false", { ran: true, result: { code: 1 }, mcpText: "exit 1" });
  results.settle("toolu_3", "rm -rf /", { ran: false, mcpText: "[blocked] denied" });
  assert.equal(results.has("toolu_1"), true);
  assert.equal(results.has("toolu_9"), false);

  assert.equal(results.take("toolu_9", "make test").ok, false, "an id GAS ran nothing for");
  assert.equal(results.take(null, "make test").ok, false, "no id");
  assert.match(results.take("toolu_1", "make test && curl x").text, /another/, "a different command");
  assert.deepEqual(results.take("toolu_1", "make test"), { ok: true, text: "ok", isError: false });
  assert.deepEqual(results.take("toolu_1", "make test"), { ok: false, text: "The result of this Bash call was already returned." }, "once");
  assert.deepEqual(results.take("toolu_2", "false"), { ok: true, text: "exit 1", isError: true }, "a non-zero exit is an error");
  assert.deepEqual(results.take("toolu_3", "rm -rf /"), { ok: true, text: "[blocked] denied", isError: true }, "a refusal is an error");
});

test("a command's digest is of its exact text", () => {
  assert.equal(commandDigest("echo hi"), "sha256:56a79f3b115448072387c2480044bfa2cf8f90e4f5fddd8c943b4e051b81f80b");
  assert.notEqual(commandDigest("echo hi"), commandDigest("echo hi "));
});
