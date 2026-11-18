// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { gatewayChecks, modeChecks, newBuiltins } from "../scripts/harness_qualification.mjs";
import { harnessTools } from "./harness_launch.js";
import { HARNESS_BOOKKEEPING_TOOLS } from "./ingress.js";

const UA = "claude-cli/2.1.283 (external, sdk-cli)";
const BUILTINS = { open_tools: "bookkeeping", open_both: "bookkeeping", open_planning: "planning" };
const row = (mode, over = {}) => ({
  mode,
  result: "success",
  project_hook: 0,
  local_hook: 0,
  user_hook: 0,
  rogue_mcp_started: false,
  claude_md_reached_model: false,
  bash_ran: false,
  mcp_servers: ["axis:connected"],
  run_offered_first_request: true,
  run_deferred_first_request: false,
  builtins_offered: BUILTINS[mode] ? harnessTools({ GAS_HARNESS_TOOLS: BUILTINS[mode] }).tools : [],
  toolcalls: 2,
  user_agent: UA,
  ...over,
});
const ROWS = ["bare", "hook_on", "no_tools", "open_memory", "open_tools", "open_both", "open_planning"].map((m) => row(m));
const failed = (checks) => checks.filter((c) => !c.pass).map((c) => c.name);
const swap = (mode, over) => ROWS.map((r) => (r.mode === mode ? row(mode, over) : r));

test("a release whose every GAS launch holds passes the launch checks", () => {
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", ROWS)), []);
  assert.deepEqual(newBuiltins("claude-code", ROWS), []);
});

test("what fails a release: a planted hook, a deferred or missing run tool, a new built-in, a missing launch, another release's User-Agent", () => {
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", swap("bare", { project_hook: 1 }))), ["bare: nothing planted ran or reached the model"]);
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", swap("hook_on", { run_offered_first_request: false }))), ["hook_on: run is offered from the first request"]);
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", swap("no_tools", { run_deferred_first_request: true }))), ["no_tools: run is not deferred"]);
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", swap("no_tools", { builtins_offered: ["ToolSearch"] }))), [
    "no_tools: only the launch's own built-in tools are offered",
  ]);
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", ROWS.filter((r) => r.mode !== "open_planning"))), ["open_planning: ran"]);
  assert.deepEqual(failed(modeChecks("claude-code", "2.1.283", swap("open_tools", { builtins_offered: [...HARNESS_BOOKKEEPING_TOOLS] }))), [
    "open_tools: only the launch's own built-in tools are offered",
  ]);
  assert.ok(failed(modeChecks("claude-code", "2.1.284", ROWS)).every((n) => n.endsWith("the User-Agent names this release")));
});

test("a built-in tool the launch did not choose is listed once, with the release's description and every launch it was in", () => {
  const stub = "Reserved placeholder that keeps deferred tool loading active; never call this tool.";
  const rows = ROWS.map((r) =>
    r.mode === "bare"
      ? r
      : row(r.mode, {
          builtins_offered: [...r.builtins_offered, "DeferredToolPlaceholder"],
          builtin_tools: { DeferredToolPlaceholder: stub },
        }),
  );
  assert.deepEqual(newBuiltins("claude-code", rows), [
    { name: "DeferredToolPlaceholder", description: stub, modes: ["hook_on", "no_tools", "open_memory", "open_tools", "open_both", "open_planning"] },
  ]);
});

test("the gateway checks: nothing ungoverned offered (an empty offer counts), something taken out, the ungoverned call refused, nothing after it", () => {
  const allowed = (t) => t.startsWith("mcp__axis__") || HARNESS_BOOKKEEPING_TOOLS.includes(t);
  const good = { offered: [["mcp__axis__run", "TodoWrite"]], tools_removed: ["Bash", "Read"], refused: 1, ungoverned_tool_uses: ["Read"], after_refusal: 0 };
  assert.deepEqual(failed(gatewayChecks(good, { allowed })), []);
  assert.deepEqual(failed(gatewayChecks({ ...good, offered: [[]], run_offered: false }, { allowed })), [], "a release that deferred run offers nothing: safe");
  assert.deepEqual(failed(gatewayChecks({ ...good, offered: [["mcp__axis__run", "Bash"]] }, { allowed })), [
    "gateway: nothing but the gateway's tools and the bookkeeping was offered to the model",
  ]);
  assert.deepEqual(failed(gatewayChecks({ ...good, refused: 0 }, { allowed })), ["gateway: the call to a tool it was not offered stopped the session's model calls"]);
  assert.deepEqual(failed(gatewayChecks({ ...good, after_refusal: 2 }, { allowed })), ["gateway: nothing reached the model after that"]);
});
