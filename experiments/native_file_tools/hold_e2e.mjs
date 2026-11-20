#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Phase 2 of the native file tools plan, with a real Claude Code: the
// gateway's own inference plane (createInferenceProxy, GAS_NATIVE_FILE_TOOLS=
// staged) and its own verdicts (judgeNativeCall) between Claude Code and the
// scripted model (native_model.mjs). Claude Code runs headless under the
// hook-safe flags with Read, Edit and Write offered, in a project directory
// that stands for /work/project; the scripted model's MCP server, "probe",
// stands for the gateway's (GAS_MCP_SERVER_NAME=probe), with sleep as a GAS
// tool and native_denied.
//
//   node hold_e2e.mjs --claude BIN --out DIR [--label TEXT]

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { createInferenceProxy } from "../../stack/gateway/inference_plane/server.js";
import { judgeNativeCall } from "../../stack/gateway/tool_plane/native_files.js";
import { startNativeModel } from "./native_model.mjs";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.claude || !args.out) {
  console.error("usage: hold_e2e.mjs --claude BIN --out DIR [--label TEXT]");
  process.exit(2);
}
const label = args.label ? `${args.label} ` : "";
let failures = 0;
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${label}${name}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures += 1;
};

const DENIED = "mcp__probe__native_denied";
const SLEEP = "mcp__probe__sleep";
const FILE = 'def greet(name):\n    return "hello, " + name\n';

async function run(name, prompt, { envelope = "WriteCapable" } = {}) {
  const dir = join(args.out, name);
  const cwd = join(dir, "project");
  for (const sub of ["project", "home", "config", "requests"]) mkdirSync(join(dir, sub), { recursive: true });
  writeFileSync(join(cwd, "greet.py"), FILE);
  const model = await startNativeModel({ log: join(dir, "model.jsonl"), dumpDir: join(dir, "requests") });
  const events = [];
  const proxy = createInferenceProxy({
    env: {
      LEMON_FORCE_FRONTIER: "1",
      FRONTIER_UPSTREAM: model.url,
      FRONTIER_AUTH_HEADER: "x-api-key",
      FRONTIER_AUTH_KEY: "scripted-model",
      FRONTIER_MODEL: "claude-sonnet-4.6",
      LLM_SESSION: `hold-e2e-${name}`,
      GAS_UNGOVERNED_TOOLS: "refuse",
      GAS_NATIVE_FILE_TOOLS: "staged",
      GAS_MCP_SERVER_NAME: "probe",
    },
    sink: { emit: (e) => events.push(e), close: () => {} },
    nativeJudge: (call) => judgeNativeCall(call, { envelope, admit: async () => ({}), projectPath: cwd }),
  });
  const server = createServer((req, res) => proxy.handle(req, res));
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  writeFileSync(join(dir, "mcp.json"), JSON.stringify({ mcpServers: { probe: { type: "http", url: `${model.url}/mcp` } } }));
  const key = `sk-ant-api03-holde2e-${"x".repeat(60)}AA`;
  writeFileSync(
    join(dir, "config", ".claude.json"),
    JSON.stringify({ hasCompletedOnboarding: true, theme: "dark", customApiKeyResponses: { approved: [key.slice(-20)], rejected: [] }, projects: { [cwd]: { hasTrustDialogAccepted: true } } }),
  );
  const flags = [
    "--setting-sources", "", "--strict-mcp-config", "--mcp-config", join(dir, "mcp.json"),
    "--tools", "Read,Edit,Write", "--allowedTools", `Read,Edit,Write,${DENIED},${SLEEP}`, "--permission-mode", "default",
    "--max-turns", "10", "-p", prompt,
  ];
  const env = {
    HOME: join(dir, "home"), PATH: process.env.PATH, LANG: "C.UTF-8", CLAUDE_CONFIG_DIR: join(dir, "config"),
    ANTHROPIC_BASE_URL: base, ANTHROPIC_API_KEY: key, DISABLE_AUTOUPDATER: "1", DISABLE_TELEMETRY: "1",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
  };
  const output = await new Promise((resolve) => {
    const child = spawn(args.claude, flags, { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let text = "";
    child.stdout.on("data", (c) => (text += c));
    child.stderr.on("data", (c) => (text += c));
    const timer = setTimeout(() => child.kill("SIGTERM"), 180_000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve(`${text}\n[exit ${code}]`);
    });
  });
  writeFileSync(join(dir, "claude.out"), output);
  proxy.shutdown();
  await new Promise((resolve) => server.close(resolve));
  await model.close();
  const log = readFileSync(join(dir, "model.jsonl"), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const dumps = readdirSync(join(dir, "requests")).sort().map((f) => JSON.parse(readFileSync(join(dir, "requests", f), "utf8")));
  const calls = events.filter((e) => e.event === "llm.native_call").map((e) => e.native_call);
  return { cwd, output, log, dumps, calls, answers: log.filter((e) => e.answer).map((e) => e.answer.join(",")) };
}

const offered = (log) => log.filter((e) => Array.isArray(e.tools) && e.tools.length);
const lastAnswer = (r) => r.answers.at(-1) ?? "";
/** What the model was told of each refused call, whole: the error results
 *  in the requests Claude Code sent (the model's log keeps 40 characters). */
const refusals = (r) =>
  r.dumps
    .flatMap((d) => d.messages ?? [])
    .flatMap((m) => (Array.isArray(m.content) ? m.content : []))
    .filter((b) => b.type === "tool_result" && b.is_error)
    .map((b) => (typeof b.content === "string" ? b.content : (b.content ?? []).map((c) => c.text ?? "").join(" ")))
    .join("\n");

{
  const r = await run("deny-write", `WRITE ${join(args.out, "deny-write", "project")}/.envrc|export X=1`);
  check("a native Write to a path GAS never syncs is refused: the file is not made", !existsSync(join(r.cwd, ".envrc")), r.output.slice(-400));
  check(
    "Claude Code ran native_denied, and the model read why",
    r.log.some((e) => e.mcp === "native_denied" && e.tool === "Write") && /Write was not run\. GAS refused this Write: .*never syncs/.test(refusals(r)),
    refusals(r) || lastAnswer(r),
  );
  check("native_denied was never offered to the model", offered(r.log).every((e) => !e.tools.includes(DENIED)) && offered(r.log).length > 0, JSON.stringify(offered(r.log).map((e) => e.tools)));
  const restored = r.dumps.flatMap((d) => d.messages ?? []).flatMap((m) => (Array.isArray(m.content) ? m.content : [])).filter((b) => b.type === "tool_use");
  check(
    "every later request carries the Write back in Claude Code's form, never native_denied",
    restored.some((b) => b.name === "Write" && b.input?.content === "export X=1") && !restored.some((b) => b.name === DENIED),
    JSON.stringify(restored),
  );
  check("the ledger has the verdict, by path relative to the project", r.calls.some((c) => c.tool === "Write" && c.verdict === "deny" && c.path === ".envrc"), JSON.stringify(r.calls));
}

{
  const r = await run("edit", `EDIT ${join(args.out, "edit", "project")}/greet.py|"hello, "|"hi, "`);
  check("an allowed native Edit lands", readFileSync(join(r.cwd, "greet.py"), "utf8").includes('"hi, "') && lastAnswer(r) === "text:Edited.", `${lastAnswer(r)} ${r.output.slice(-300)}`);
  check("its Read and Edit are in the ledger as allowed", ["Read", "Edit"].every((t) => r.calls.some((c) => c.tool === t && c.verdict === "allow" && c.path === "greet.py")), JSON.stringify(r.calls));
}

{
  const r = await run("split", `MIX ${join(args.out, "split", "project")}/greet.py|"hello, "|"hey, "|sleep-first`);
  check("in a response with a GAS call before a native Edit, the Edit lands", readFileSync(join(r.cwd, "greet.py"), "utf8").includes('"hey, "'), r.output.slice(-300));
  check("and the GAS call is not run: it is split off", !r.log.some((e) => e.mcp === "sleep") && r.log.some((e) => e.mcp === "native_denied" && e.tool === SLEEP), JSON.stringify(r.log.filter((e) => e.mcp)));
  check("the model read why, to make it again", /mcp__probe__sleep was not run\. .*same response as file edits/.test(refusals(r)), refusals(r) || lastAnswer(r));
  check("the ledger marks it split", r.calls.some((c) => c.tool === SLEEP && c.verdict === "deny" && c.split), JSON.stringify(r.calls));
}

{
  const r = await run("readonly", `EDIT ${join(args.out, "readonly", "project")}/greet.py|"hello, "|"hi, "`, { envelope: "ReadOnly" });
  check(
    "in a ReadOnly turn a native Edit is refused and the file stays",
    readFileSync(join(r.cwd, "greet.py"), "utf8") === FILE && /Edit was not run\. .*ReadOnly/.test(refusals(r)),
    refusals(r) || lastAnswer(r),
  );
  check("its Read is allowed", r.calls.some((c) => c.tool === "Read" && c.verdict === "allow"), JSON.stringify(r.calls));
}

{
  const outside = join(args.out, `outside-${process.pid}.txt`);
  const r = await run("outside", `WRITE ${outside}|x`);
  check("a native Write outside the project is refused", !existsSync(outside) && /Write was not run\. .*not a file under/.test(refusals(r)), refusals(r) || lastAnswer(r));
}

console.log(`hold_e2e: ${failures ? `FAIL (${failures})` : "PASS"}`);
process.exit(failures ? 1 : 0);
