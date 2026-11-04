// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { HARNESS_PROFILES, defineProfile, harnessProfile, namesMcpByPrefix, namingOf, toolNaming, userText } from "./harness_profile.js";
import { ingressConfig } from "./ingress.js";

const ROW = {
  id: "example",
  wires: ["anthropic-messages"],
  toolNames: ["mcp__{server}__{tool}"],
  bookkeeping: [],
  injected: [],
  compactionMarker: null,
};
const row = (over) => defineProfile({ ...ROW, ...over });

test("claude-code: the gateway's tools as mcp__<server>__<tool>, and its bookkeeping", () => {
  const cc = HARNESS_PROFILES["claude-code"];
  assert.deepEqual(cc.wires, ["anthropic-messages"]);
  assert.deepEqual(cc.bookkeeping, ["TodoWrite", "TaskCreate", "TaskGet", "TaskList", "TaskUpdate", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode"]);
  const n = toolNaming({ profile: cc, server: "axis" });
  assert.equal(n.spell("run"), "mcp__axis__run");
  assert.deepEqual(n.names("qa__ask"), ["mcp__axis__qa__ask"]);
  assert.equal(n.tool("mcp__axis__qa__ask"), "qa__ask");
  assert.equal(n.tool("mcp__axis_evil__run"), null);
  assert.equal(n.tool("Bash"), null);
  assert.equal(n.served("TodoWrite"), true);
  assert.equal(n.served("Bash"), false);
  assert.equal(n.mcpLike("mcp__other__fetch"), true);
  assert.equal(n.mcpLike("Bash"), false);
});

test("with the gateway's tool list, only a listed tool is the gateway's", () => {
  const n = toolNaming({ server: "axis", own: new Set(["run", "qa__ask"]) });
  assert.equal(n.tool("mcp__axis__run"), "run");
  assert.equal(n.tool("mcp__axis__qa__ask"), "qa__ask");
  assert.equal(n.tool("mcp__axis__not_a_real_tool"), null);
  assert.equal(n.served("mcp__axis__not_a_real_tool"), false);
  assert.equal(n.served("ExitPlanMode"), true, "the harness's bookkeeping is never on /mcp");
});

test("other harnesses' forms: a separator, and a Responses namespace beside a flat name", () => {
  const own = new Set(["run", "read"]);
  const opencode = toolNaming({ profile: row({ toolNames: ["{server}_{tool}"] }), server: "axis", own });
  assert.equal(opencode.tool("axis_run"), "run");
  assert.equal(opencode.tool("axis_write"), null);
  assert.equal(opencode.mcpLike("axis_run"), false, "no fixed prefix: a built-in cannot be told from another server's tool by name");

  const copilot = toolNaming({ profile: row({ toolNames: ["{server}-{tool}"] }), server: "axis", own });
  assert.equal(copilot.spell("read"), "axis-read");
  assert.equal(copilot.tool("axis-read"), "read");

  const codex = toolNaming({
    profile: row({ wires: ["openai-responses"], toolNames: [{ namespace: "mcp__{server}", name: "{tool}" }, "mcp__{server}__{tool}"] }),
    server: "axis",
    own,
  });
  assert.equal(codex.tool("run", "mcp__axis"), "run");
  assert.equal(codex.tool("run", "mcp__other"), null);
  assert.equal(codex.tool("run"), null, "outside the namespace, run is not the gateway's");
  assert.equal(codex.tool("mcp__axis__run"), "run");
  assert.equal(codex.mcpLike("search", "mcp__notion"), true);
  assert.deepEqual(codex.names("run"), ["mcp__axis__run"]);
  assert.equal(codex.spell("run"), "mcp__axis__run");
  const nsOnly = toolNaming({ profile: row({ wires: ["openai-responses"], toolNames: [{ namespace: "mcp__{server}", name: "{tool}" }] }), server: "axis" });
  assert.equal(nsOnly.spell("run"), "mcp__axis__run", "a record joins namespace and name as Codex does");
});

test("a server name is taken literally, in a name and in a match", () => {
  const n = toolNaming({ server: "a$&b.c" });
  assert.equal(n.spell("run"), "mcp__a$&b.c__run");
  assert.equal(n.tool("mcp__a$&b.c__run"), "run");
  assert.equal(n.tool("mcp__aXb.c__run"), null);
});

test("defineProfile: a closed shape, checked whole", () => {
  assert.throws(() => row({ hooks: ["x"] }), /unknown field hooks: .*needs a wire/);
  const { injected: _, ...missing } = ROW;
  assert.throws(() => defineProfile(missing), /missing injected/);
  assert.throws(() => row({ id: "Bad Id" }), /id must be/);
  assert.throws(() => row({ wires: [] }), /wires must name/);
  assert.throws(() => row({ wires: ["grpc"] }), /wires must name/);
  assert.throws(() => row({ toolNames: [] }), /at least one form/);
  assert.throws(() => row({ toolNames: ["mcp__{tool}"] }), /\{server\} and then \{tool\}/);
  assert.throws(() => row({ toolNames: ["{tool}__{server}"] }), /\{server\} and then \{tool\}/);
  assert.throws(() => row({ toolNames: ["{server}.{tool}"] }), /character no tool name may/);
  assert.throws(() => row({ toolNames: [{ namespace: "mcp__{server}", name: "{tool}" }] }), /needs the openai-responses wire/);
  assert.throws(
    () => row({ wires: ["openai-responses"], toolNames: [{ namespace: "mcp__{server}", name: "x_{tool}" }] }),
    /names the tool as "\{tool\}"/,
  );
  assert.throws(() => row({ toolNames: [() => "x"] }), /neither a string nor/);
  assert.throws(() => row({ bookkeeping: ["Todo Write"] }), /bookkeeping must list/);
  assert.throws(() => row({ injected: ["(?:)"] }), /matches some text, not none/);
  assert.throws(() => row({ injected: ["("] }), /does not compile/);
  assert.throws(() => row({ compactionMarker: " " }), /compactionMarker/);
  assert.ok(Object.isFrozen(row({})) && Object.isFrozen(row({}).toolNames));
});

test("harnessProfile: GAS_HARNESS names it, claude-code unless set; one GAS has no profile for refuses the start", () => {
  assert.equal(harnessProfile({}).id, "claude-code");
  assert.equal(harnessProfile({ GAS_HARNESS: " claude-code " }).id, "claude-code");
  assert.throws(() => harnessProfile({ GAS_HARNESS: "aider" }), /GAS_HARNESS=aider: GAS has no profile/);
  assert.throws(() => harnessProfile({ GAS_HARNESS: "constructor" }), /no profile/);
  assert.equal(ingressConfig({}).harness.id, "claude-code");
  assert.throws(() => ingressConfig({ GAS_HARNESS: "cursor" }), /no profile/);
});

test("OpenCode, Copilot CLI and Codex: each names the gateway's tools as its capture shows", () => {
  const n = (id) => toolNaming({ profile: HARNESS_PROFILES[id], server: "axis", own: new Set(["run"]) });
  assert.equal(n("opencode").spell("run"), "axis_run");
  assert.equal(n("opencode").served("todowrite"), true);
  assert.equal(n("copilot-cli").spell("run"), "axis-run");
  assert.equal(n("copilot-cli").tool("axis-run"), "run");
  assert.equal(n("codex").tool("run", "mcp__axis"), "run");
  assert.equal(n("codex").tool("mcp__axis__run"), "run");
  assert.equal(n("codex").served("request_user_input"), true);
  assert.deepEqual(HARNESS_PROFILES["copilot-cli"].wires, ["openai-chat", "openai-responses", "anthropic-messages"]);
});

test("strip needs MCP names with a fixed prefix: OpenCode and Copilot CLI refuse it, and take strip-all or refuse", () => {
  assert.deepEqual(
    Object.values(HARNESS_PROFILES).map((p) => [p.id, namesMcpByPrefix(p)]),
    [["claude-code", true], ["opencode", false], ["copilot-cli", false], ["codex", true]],
  );
  for (const id of ["opencode", "copilot-cli"]) {
    assert.throws(() => ingressConfig({ GAS_HARNESS: id, GAS_UNGOVERNED_TOOLS: "strip" }), /strip cannot tell another MCP server's tools .*use strip-all or refuse/);
    assert.throws(() => ingressConfig({ GAS_HARNESS: id }, { production: true }), /use strip-all or refuse/, "strip is production's default");
    assert.equal(ingressConfig({ GAS_HARNESS: id, GAS_UNGOVERNED_TOOLS: "strip-all" }).harness.id, id);
    assert.equal(ingressConfig({ GAS_HARNESS: id }).harness.id, id, "keep, the default outside production");
  }
  assert.equal(ingressConfig({ GAS_HARNESS: "codex", GAS_UNGOVERNED_TOOLS: "strip" }).harness.id, "codex");
});

test("userText: what the profile says the harness wrote into a message is taken out", () => {
  assert.equal(userText("  fix it  ", HARNESS_PROFILES["claude-code"]), "  fix it  ", "no patterns, no change");
  const p = row({ injected: ["<environment_context>[\\s\\S]*?</environment_context>"] });
  assert.equal(userText("<environment_context>cwd=/w</environment_context>\nfix the test", p), "fix the test");
  assert.equal(userText("a <environment_context>x</environment_context> b <environment_context>y</environment_context>", p), "a  b");
});

test("namingOf: a server name stands for Claude Code's forms", () => {
  assert.equal(namingOf("gas").spell("run"), "mcp__gas__run");
  assert.equal(namingOf(undefined).spell("run"), "mcp__axis__run");
  const n = toolNaming({ server: "x" });
  assert.equal(namingOf(n), n);
  assert.equal(namingOf("axis", new Set(["run"])).served("mcp__axis__read"), false);
});
