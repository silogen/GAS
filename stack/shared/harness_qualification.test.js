// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

import { NO_PLAN } from "../gateway/planning.js";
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

const PERMISSION_TOOL = join(dirname(fileURLToPath(import.meta.url)), "../../tests/agent_harness_integrations/claude_code/hook_eval/permission_tool.mjs");

test("permission_tool.mjs: the planning launch's server lists permission beside the tool plane's tools, passes their calls on, and denies every prompt with no approver", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "permission-tool-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const server = join(dir, "server.mjs");
  writeFileSync(
    server,
    `import { createInterface } from "node:readline";
createInterface({ input: process.stdin }).on("line", (line) => {
  const m = JSON.parse(line);
  const result = m.method === "tools/list" ? { tools: [{ name: "run", inputSchema: { type: "object" } }] } : { content: [{ type: "text", text: "ran " + m.params?.name }] };
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\\n");
});
`,
  );
  const log = join(dir, "permission.jsonl");
  const child = spawn(process.execPath, [PERMISSION_TOOL, log, server], { stdio: ["pipe", "pipe", "inherit"] });
  t.after(() => child.kill());
  const waiting = new Map();
  createInterface({ input: child.stdout }).on("line", (line) => {
    const m = JSON.parse(line);
    waiting.get(m.id)?.(m);
    waiting.delete(m.id);
  });
  let id = 0;
  const rpc = (method, params) =>
    new Promise((resolve) => {
      waiting.set(++id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  const prompt = async (tool_name, input) => JSON.parse((await rpc("tools/call", { name: "permission", arguments: { tool_name, input } })).result.content[0].text);

  assert.deepEqual((await rpc("tools/list", {})).result.tools.map((x) => x.name), ["run", "permission"]);
  assert.equal((await rpc("tools/call", { name: "run", arguments: { command: "true" } })).result.content[0].text, "ran run");
  assert.deepEqual(await prompt("mcp__axis__run", { command: "true" }), {
    behavior: "deny",
    message: "GAS answers only ExitPlanMode and AskUserQuestion here; mcp__axis__run stays closed.",
  });
  assert.deepEqual(await prompt("ExitPlanMode", {}), { behavior: "deny", message: NO_PLAN });
  assert.equal((await prompt("ExitPlanMode", { plan: "Fix the test." })).behavior, "deny", "no approver approves a plan");
  assert.equal((await prompt("AskUserQuestion", { questions: [{ question: "Which branch?" }] })).behavior, "deny", "no one answers");
  assert.deepEqual(
    readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)),
    ["mcp__axis__run", "ExitPlanMode", "ExitPlanMode", "AskUserQuestion"].map((tool_name) => ({ tool_name, behavior: "deny" })),
  );
});
