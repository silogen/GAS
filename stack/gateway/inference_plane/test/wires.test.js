// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { WIRES, wireFor, wirePaths, wiresInForce } from "../wires.js";
import { WIRES as PROFILE_WIRES, toolNaming } from "../../../shared/harness_profile.js";
import {
  MESSAGE_SHAPES,
  offerOnlyServedTools,
  stripProviderFields,
  stripServerSide,
  stripUngovernedTools,
  ungovernedToolUses,
  withholdResults,
} from "../../../shared/ingress.js";

test("wireFor: a model call's path picks its wire; any other path has none", () => {
  const inForce = wiresInForce();
  assert.equal(wireFor("/v1/messages", inForce).id, "anthropic-messages");
  assert.equal(wireFor("/v1/messages?beta=true", inForce).id, "anthropic-messages");
  assert.equal(wireFor("/v1/chat/completions", inForce).id, "openai-chat");
  assert.equal(wireFor("/api/v1/chat/completions", inForce).id, "openai-chat");
  for (const path of ["/v1/messages/count_tokens", "/v1/responses", "/v1/embeddings", "/api/v1/pull", "/", "", undefined]) {
    assert.equal(wireFor(path, inForce), null, String(path));
  }
  assert.deepEqual(wirePaths(), ["/v1/messages", "/v1/chat/completions"]);
  for (const w of WIRES) assert.ok(PROFILE_WIRES.includes(w.id), `${w.id} is a wire a harness profile can name`);
});

test("the Responses wire is in force only where its upstream is set", () => {
  const on = wiresInForce({ responses: true });
  assert.equal(wireFor("/v1/responses", on).id, "openai-responses");
  assert.deepEqual(wirePaths(on), ["/v1/messages", "/v1/chat/completions", "/v1/responses"]);
  assert.equal(wireFor("/v1/responses").optIn, "GAS_RESPONSES_UPSTREAM", "among every wire, it says what turns it on");
});

test("destination evidence reads only the current user's text, never a classifier fallback", () => {
  for (const w of WIRES) {
    const responses = w.id === "openai-responses";
    const body = (content) => ({
      system: "outside", instructions: "outside",
      [responses ? "input" : "messages"]: [{ role: "user", content: "old" }, { role: "user", content }],
    });
    assert.equal(w.userWords(body("")), "");
    assert.equal(w.userWords(body([{ type: "tool_result", text: "outside" }])), "");
    assert.equal(w.userWords(body([
      { type: "text", text: "<system-reminder>outside</system-reminder>" },
      { type: responses ? "input_text" : "text", text: "current" },
    ])), "current");
    assert.equal(w.userWords({ instructions: "outside", system: "outside" }), "");
  }
});

test("Messages and Chat read either shape, as the gateway did before wires", () => {
  const [messages, chat] = WIRES;
  assert.equal(messages.shape, MESSAGE_SHAPES);
  assert.equal(chat.shape, MESSAGE_SHAPES);
  const body = {
    model: "m",
    system: "be brief",
    messages: [
      { role: "user", content: "fix it" },
      { role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "Bash", arguments: "{}" } }] },
    ],
  };
  for (const w of [messages, chat]) {
    assert.equal(w.read(body).lastUserText, "fix it");
    assert.equal(w.isNewTurn(body), false);
    assert.deepEqual(ungovernedToolUses(body, "axis", null, w.shape), [{ id: "call_1", name: "Bash" }]);
  }
});

// A wire with another shape brings its own accessors: here tools live under
// `functions`, calls under `history`, results under `outputs`, each with a
// namespace, and the governing functions read nothing else.
const OTHER_SHAPE = Object.freeze({
  providerFields: ["background"],
  serverSideFields: ["background", "include"],
  tools: (body) => (Array.isArray(body?.functions) ? body.functions : null),
  setTools: (body, tools) => {
    body.functions = tools;
  },
  toolName: (t) => String(t?.fn ?? ""),
  toolLabel: (t) => String(t?.fn ?? t?.type ?? ""),
  toolNamespace: (t) => t?.ns ?? null,
  toolType: (t) => t?.type,
  isProviderTool: (t) => t?.type === "hosted",
  isServerTool: (t) => t?.type === "hosted",
  toolUses: (body) => (body.history ?? []).map((c) => ({ id: c.id, name: c.fn, namespace: c.ns ?? null, provider: c.type === "hosted" })),
  toolResults: (body) => (body.outputs ?? []).map((o, i) => ({ ref: i, tool_use_id: o.id, tool: null, text: o.text, digest: "d" })),
  replaceResult: (body, ref, notice) => {
    body.outputs[ref].text = notice;
  },
});

test("the governing functions read a request only through its wire's shape", () => {
  const naming = toolNaming({
    profile: { ...toolNaming().profile, toolNames: [{ namespace: "mcp__{server}", name: "{tool}" }], bookkeeping: ["plan"] },
    server: "axis",
    own: new Set(["run"]),
  });
  const body = () => ({
    tools: [{ name: "should_not_be_read" }],
    messages: [{ role: "assistant", content: [{ type: "tool_use", id: "x", name: "Bash" }] }],
    background: true,
    include: ["x"],
    functions: [
      { fn: "run", ns: "mcp__axis" },
      { fn: "run", ns: "mcp__other" },
      { fn: "plan" },
      { fn: "shell" },
      { type: "hosted" },
    ],
    history: [
      { id: "c1", fn: "run", ns: "mcp__axis" },
      { id: "c2", fn: "shell" },
      { id: "c3", fn: "search", type: "hosted" },
    ],
    outputs: [{ id: "c1", text: "ok" }],
  });

  const all = body();
  assert.deepEqual(offerOnlyServedTools(all, naming, null, OTHER_SHAPE), ["run", "shell", "hosted"]);
  assert.deepEqual(all.functions, [{ fn: "run", ns: "mcp__axis" }, { fn: "plan" }]);
  assert.deepEqual(all.tools, [{ name: "should_not_be_read" }]);

  const strip = body();
  assert.deepEqual(stripUngovernedTools(strip, naming, null, OTHER_SHAPE), ["run"], "only the other server's namespace is an MCP tool here");
  assert.equal(strip.functions.length, 4);

  assert.deepEqual(ungovernedToolUses(body(), naming, null, OTHER_SHAPE), [
    { id: "c2", name: "shell" },
    { id: "c3", name: "search" },
  ]);

  const fields = body();
  assert.deepEqual(stripProviderFields(fields, OTHER_SHAPE), ["background"]);
  assert.deepEqual(stripServerSide(fields, OTHER_SHAPE), ["include", "hosted"]);
  assert.equal(fields.functions.some((t) => t.type === "hosted"), false);

  const withheld = body();
  const results = OTHER_SHAPE.toolResults(withheld);
  assert.equal(withholdResults(withheld, results, () => "[withheld]", OTHER_SHAPE), 1);
  assert.equal(withheld.outputs[0].text, "[withheld]");
});
