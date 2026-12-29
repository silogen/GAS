// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import test from "node:test";

import { judgeNativeCall, judgeRewind, projectRelative } from "./native_files.js";

const call = (name, input) => ({ id: "toolu_1", name, input });
const admitAll = async () => ({});

test("a native call names a file under the project, judged by its path there", () => {
  assert.deepEqual(projectRelative("/work/project/src/a.py"), { rel: "src/a.py" });
  assert.deepEqual(projectRelative("/work/project/src/../b.py"), { rel: "b.py" });
  for (const bad of ["/work/project", "/work/session/L1/a.py", "/work/project/../session/x", "src/a.py", "/etc/passwd", null]) {
    assert.ok(projectRelative(bad).reason, String(bad));
  }
});

test("a write to a path GAS never syncs is refused, a read of one is not", async () => {
  const asked = [];
  const admit = async (ask) => (asked.push(ask), {});
  for (const path of [".git/hooks/post-checkout", ".envrc", ".vscode/settings.json", "sub/.git"]) {
    const v = await judgeNativeCall(call("Write", { file_path: `/work/project/${path}`, content: "x" }), { envelope: "WriteCapable", admit });
    assert.equal(v.allow, false, path);
    assert.match(v.reason, /never syncs/, path);
  }
  assert.equal(asked.length, 0, "the policy engines are not asked about what is refused before them");
  const read = await judgeNativeCall(call("Read", { file_path: "/work/project/.claude/settings.local.json" }), { envelope: "ReadOnly", admit });
  assert.deepEqual(read, { allow: true, path: ".claude/settings.local.json" });
  assert.deepEqual(asked[0], { id: "toolu_1", tool: "Read", input: { file_path: ".claude/settings.local.json" } }, "judged by the path relative to the project");
});

test("a write in a ReadOnly turn is refused; outside the project, anything is", async () => {
  const edit = call("Edit", { file_path: "/work/project/a.py", old_string: "x", new_string: "y" });
  assert.match((await judgeNativeCall(edit, { envelope: "ReadOnly", admit: admitAll })).reason, /ReadOnly/);
  assert.match((await judgeNativeCall(edit, { envelope: null, admit: admitAll })).reason, /ReadOnly/, "no envelope is ReadOnly");
  assert.deepEqual(await judgeNativeCall(edit, { envelope: "WriteCapable", admit: admitAll }), { allow: true, path: "a.py" });
  const outside = await judgeNativeCall(call("Read", { file_path: "/home/harness/.claude/x" }), { envelope: "WriteCapable", admit: admitAll });
  assert.match(outside.reason, /not a file under \/work\/project/);
  assert.match((await judgeNativeCall(call("Bash", { command: "id" }), { envelope: "WriteCapable", admit: admitAll })).reason, /not one of the file tools/);
});

test("a write refused in a held turn says the hold as the model is told it, not only that the lease is ReadOnly", async () => {
  const write = call("Write", { file_path: "/work/project/demo-spans/.keep", content: "" });
  const held = "turn 3 asked for WriteCapable (Remediation) and is held for approval (approval a-1) since 2026-12-18T10:00:00Z: the user or an approver decides it";
  const v = await judgeNativeCall(write, { envelope: "ReadOnly", admit: admitAll, held });
  assert.equal(v.reason, `GAS refused this Write: this turn's lease is ReadOnly: ${held}.`);
  assert.doesNotMatch(v.reason, /Say what you would change instead/);
  assert.equal((await judgeNativeCall(write, { envelope: "WriteCapable", admit: admitAll, held })).allow, true, "a lease that may write is not refused for the hold");
  const read = await judgeNativeCall(call("Read", { file_path: "/work/project/a.py" }), { envelope: "ReadOnly", admit: admitAll, held });
  assert.equal(read.allow, true, "a read is not refused for the hold");
});

test("the policy engines' refusal, an approval it needs and an unavailable check all refuse, with the engine's reason", async () => {
  const write = call("Write", { file_path: "/work/project/a.py", content: "x" });
  const engine = (inputs) => async () => ({ ...inputs, admissionEngine: { reason: "rule CMD-1" } });
  assert.match((await judgeNativeCall(write, { envelope: "WriteCapable", admit: engine({ policyWouldDeny: true }) })).reason, /does not allow it \(rule CMD-1\)/);
  assert.match(
    (await judgeNativeCall(write, { envelope: "WriteCapable", admit: engine({ requireApproval: true }) })).reason,
    /needs an approver's decision \(rule CMD-1\), and Claude Code's own file tools cannot wait for one, so nothing was changed\. Tell the user; do not try it another way\.$/,
  );
  assert.match((await judgeNativeCall(write, { envelope: "WriteCapable", admit: engine({ guardUnavailable: true }) })).reason, /unavailable/);
  assert.match((await judgeNativeCall(write, { envelope: "WriteCapable", admit: engine({ policyWouldDeny: true }) })).reason, /^GAS refused this Write: /);
});

test("a rewind to an earlier lease's state is judged again as a Write of it; one this lease held is not; a ReadOnly lease takes none", async () => {
  const asked = [];
  const admit = async (ask) => (asked.push(ask), ask.input.content.includes("secret") ? { policyWouldDeny: true, admissionEngine: { reason: "rule DATA-1" } } : {});
  const rewind = (content, current) => ({ id: "gas-rewind:a.py", path: "a.py", content, current });
  assert.deepEqual(await judgeRewind(rewind("x = 1\n", true), { envelope: "WriteCapable", admit }), { allow: true });
  assert.equal(asked.length, 0, "a state this lease held is not judged again");
  assert.deepEqual(await judgeRewind(rewind("x = 1\n", false), { envelope: "WriteCapable", admit }), { allow: true });
  assert.deepEqual(asked[0], { id: "gas-rewind:a.py", tool: "Write", input: { file_path: "a.py", content: "x = 1\n" } });
  const refused = await judgeRewind(rewind("secret = 1\n", false), { envelope: "WriteCapable", admit });
  assert.deepEqual(refused, { allow: false, reason: "the policy does not allow it (rule DATA-1)." }, "the content rules see it");
  await judgeRewind(rewind(null, false), { envelope: "WriteCapable", admit });
  assert.equal(asked.at(-1).input.content, "", "a file gone is judged as a Write of nothing");
  assert.match((await judgeRewind(rewind("x = 1\n", true), { envelope: "ReadOnly", admit })).reason, /ReadOnly/);
  const never = await judgeRewind({ id: "r", path: ".envrc", content: "x", current: false }, { envelope: "WriteCapable", admit });
  assert.match(never.reason, /never syncs/);
});

