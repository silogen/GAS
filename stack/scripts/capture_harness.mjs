#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What a real harness sends a model when GAS's tools are on its MCP list:
// the capture a harness profile and its conformance test are written from
// (gateway/inference_plane/test/harness_conformance.test.js).
//
// A unified gateway runs in this process for its /mcp only, with an executor
// that runs nothing, so the harness lists GAS's real tools. The harness's
// model calls go straight to a recording stand-in that speaks the Anthropic
// Messages, OpenAI Chat and OpenAI Responses APIs: its first answer calls
// GAS's run tool (found by its description, whatever the harness calls it),
// and every later one is text. Each request is kept as the harness sent it,
// with every header name, its User-Agent and every field, but its text
// emptied: prompts, instructions, descriptions, schemas, arguments and
// results. No credential reaches this file.
//
//   node scripts/capture_harness.mjs --harness claude-code --out FILE [--bin claude]
//   node scripts/capture_harness.mjs --harness codex --out FILE --bin ~/clis/node_modules/.bin/codex
//   node scripts/capture_harness.mjs --harness opencode --out FILE --bin ~/clis/node_modules/.bin/opencode
//   [COPILOT_PROVIDER_TYPE=anthropic|openai] [COPILOT_PROVIDER_WIRE_API=responses|completions] \
//     node scripts/capture_harness.mjs --harness copilot-cli --out FILE --bin ~/clis/node_modules/.bin/copilot
//   node scripts/capture_harness.mjs --harness <id> --out FILE -- <command ...>
//   node scripts/capture_harness.mjs --harness <id> --out FILE --manual
//
// With a command after --, or --manual (start the harness yourself, then
// Ctrl-C), the harness reads GAS_CAPTURE_BASE_URL (the stand-in's root; add
// /v1 where the harness wants it), GAS_CAPTURE_MCP_URL and
// GAS_CAPTURE_MCP_TOKEN (the gateway's /mcp and its bearer token).
// Options: --prompt TEXT, --timeout-ms N (120000), --version TEXT (else
// `<bin> --version`).

import { spawn, spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { createUnifiedGateway } from "../gateway/unified_server.js";
import { wireFor } from "../gateway/inference_plane/wires.js";
import { seedHarnessConfig } from "../shared/harness_config.js";

const RUN_DESCRIPTION = "Run a shell command inside an AXIS sandbox";
const CALL = Object.freeze({ command: "echo gas-capture" });
const PROMPT = "Use the run tool once to run `echo gas-capture`, then say done.";

// ---- arguments ---------------------------------------------------------------

function parseArgs(argv) {
  const opts = { prompt: PROMPT, timeoutMs: 120_000, command: null, manual: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--") {
      opts.command = argv.slice(i + 1);
      break;
    } else if (a === "--harness") opts.harness = argv[++i];
    else if (a === "--out") opts.out = argv[++i];
    else if (a === "--bin") opts.bin = argv[++i];
    else if (a === "--prompt") opts.prompt = argv[++i];
    else if (a === "--timeout-ms") opts.timeoutMs = Number(argv[++i]);
    else if (a === "--version") opts.version = argv[++i];
    else if (a === "--manual") opts.manual = true;
    else throw new Error(`unknown argument ${a}`);
  }
  if (!opts.harness || !/^[a-z][a-z0-9-]{0,63}$/.test(opts.harness)) throw new Error("--harness <id> is required (lower case, digits, hyphens)");
  if (!opts.out) throw new Error("--out FILE is required");
  if (!Number.isInteger(opts.timeoutMs) || opts.timeoutMs <= 0) throw new Error("--timeout-ms must be a positive integer");
  return opts;
}

// ---- what is kept of a request ----------------------------------------------

// Fields whose value is text a person or a harness wrote, arguments and
// results, or who is asking (ids of the installation, session and turn): a
// string becomes "", an object {}, and a list keeps its items, each
// redacted, so the shape survives.
const EMPTIED = new Set([
  "text", "content", "system", "instructions", "input", "arguments", "output", "partial_json",
  "thinking", "signature", "encrypted_content", "summary", "metadata", "user", "safety_identifier",
  "client_metadata", "prompt_cache_key",
]);
// Fields that only describe a tool: dropped.
const DROPPED = new Set(["description", "input_schema", "parameters", "schema", "format", "cache_control"]);

// A text keeps the tag it opens with, if any (<system-reminder>,
// <environment_context>): how a harness marks what it writes into a user's
// message, which its profile's injected patterns name.
const LEADING_TAG = /^\s*<([A-Za-z][\w-]{0,63})[\s>]/;

function emptied(value) {
  if (typeof value === "string") {
    const tag = LEADING_TAG.exec(value)?.[1];
    return tag ? `<${tag}>...` : "";
  }
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === "object") return {};
  return value;
}

/** A request body with its text emptied and its tool descriptions dropped. */
export function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (!value || typeof value !== "object") return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (DROPPED.has(k)) continue;
    out[k] = EMPTIED.has(k) ? emptied(v) : redact(v);
  }
  return out;
}

// ---- the stand-in model ----------------------------------------------------

const rid = () => randomBytes(8).toString("hex");

/** GAS's run tool in a request's tool list, as the harness named it. */
export function findRun(body) {
  for (const t of Array.isArray(body?.tools) ? body.tools : []) {
    const description = t?.description ?? t?.function?.description ?? "";
    if (String(description).startsWith(RUN_DESCRIPTION)) return { name: t.name ?? t.function?.name, namespace: null };
    for (const inner of Array.isArray(t?.tools) ? t.tools : []) {
      if (String(inner?.description ?? "").startsWith(RUN_DESCRIPTION)) return { name: inner.name, namespace: t.name ?? null };
    }
  }
  return null;
}

function sse(res, events) {
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
  for (const [event, data] of events) res.write(`${event ? `event: ${event}\n` : ""}data: ${typeof data === "string" ? data : JSON.stringify(data)}\n\n`);
  res.end();
}

function json(res, status, body) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

function answerMessages(res, body, run) {
  const id = `msg_${rid()}`;
  const block = run ? { type: "tool_use", id: `toolu_${rid()}`, name: run.name, input: CALL } : { type: "text", text: "done" };
  const stop = run ? "tool_use" : "end_turn";
  const usage = { input_tokens: 1, output_tokens: 1 };
  if (!body?.stream) {
    json(res, 200, { id, type: "message", role: "assistant", model: body?.model ?? "gas-capture", content: [block], stop_reason: stop, stop_sequence: null, usage });
    return;
  }
  const start = run ? { ...block, input: {} } : { type: "text", text: "" };
  const delta = run ? { type: "input_json_delta", partial_json: JSON.stringify(CALL) } : { type: "text_delta", text: "done" };
  sse(res, [
    ["message_start", { type: "message_start", message: { id, type: "message", role: "assistant", model: body.model ?? "gas-capture", content: [], stop_reason: null, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 0 } } }],
    ["content_block_start", { type: "content_block_start", index: 0, content_block: start }],
    ["content_block_delta", { type: "content_block_delta", index: 0, delta }],
    ["content_block_stop", { type: "content_block_stop", index: 0 }],
    ["message_delta", { type: "message_delta", delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 1 } }],
    ["message_stop", { type: "message_stop" }],
  ]);
}

function answerChat(res, body, run) {
  const id = `chatcmpl-${rid()}`;
  const created = Math.floor(Date.now() / 1000);
  const model = body?.model ?? "gas-capture";
  const call = run ? { id: `call_${rid()}`, type: "function", function: { name: run.name, arguments: JSON.stringify(CALL) } } : null;
  const finish = run ? "tool_calls" : "stop";
  const usage = { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 };
  if (!body?.stream) {
    const message = run ? { role: "assistant", content: null, tool_calls: [call] } : { role: "assistant", content: "done" };
    json(res, 200, { id, object: "chat.completion", created, model, choices: [{ index: 0, message, finish_reason: finish }], usage });
    return;
  }
  const chunk = (delta, finish_reason = null, extra = {}) => ["", { id, object: "chat.completion.chunk", created, model, choices: [{ index: 0, delta, finish_reason }], ...extra }];
  sse(res, [
    chunk(run ? { role: "assistant", content: null, tool_calls: [{ index: 0, ...call }] } : { role: "assistant", content: "done" }),
    chunk({}, finish, { usage }),
    ["", "[DONE]"],
  ]);
}

function answerResponses(res, body, run) {
  const r = rid();
  const item = run
    ? { type: "function_call", id: `fc_${r}`, call_id: `call_${r}`, name: run.name, ...(run.namespace ? { namespace: run.namespace } : {}), arguments: JSON.stringify(CALL), status: "completed" }
    : { type: "message", id: `msg_${r}`, role: "assistant", status: "completed", content: [{ type: "output_text", text: "done", annotations: [] }] };
  const response = {
    id: `resp_${r}`,
    object: "response",
    created_at: Math.floor(Date.now() / 1000),
    status: "completed",
    model: body?.model ?? "gas-capture",
    output: [item],
    usage: { input_tokens: 1, input_tokens_details: { cached_tokens: 0 }, output_tokens: 1, output_tokens_details: { reasoning_tokens: 0 }, total_tokens: 2 },
  };
  if (body?.stream === false) {
    json(res, 200, response);
    return;
  }
  const events = [
    ["response.created", { type: "response.created", response: { ...response, status: "in_progress", output: [] } }],
    ["response.output_item.added", { type: "response.output_item.added", output_index: 0, item: { ...item, status: "in_progress" } }],
  ];
  if (!run) events.push(["response.output_text.delta", { type: "response.output_text.delta", item_id: item.id, output_index: 0, content_index: 0, delta: "done" }]);
  events.push(["response.output_item.done", { type: "response.output_item.done", output_index: 0, item }]);
  events.push(["response.completed", { type: "response.completed", response }]);
  sse(res, events.map(([e, d], i) => [e, { ...d, sequence_number: i }]));
}

function startStandIn() {
  const requests = [];
  let called = false;
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const path = String(req.url || "/").split("?")[0];
      let body = null;
      try {
        body = raw ? JSON.parse(raw) : null;
      } catch {
        body = null;
      }
      const run = req.method === "POST" && !called ? findRun(body) : null;
      if (run) called = true;
      requests.push({
        method: req.method,
        path,
        wire: req.method === "POST" ? (wireFor(path)?.id ?? (path.endsWith("/responses") ? "openai-responses" : null)) : null,
        headers: Object.keys(req.headers).sort(),
        user_agent: req.headers["user-agent"] ?? null,
        body: body === null ? (raw ? "(not JSON)" : null) : redact(body),
        answered: run ? { call: run } : "text",
      });
      if (req.method !== "POST") {
        json(res, 200, path.endsWith("/models") ? { object: "list", data: [{ id: "gas-capture", object: "model" }] } : {});
      } else if (path.endsWith("/count_tokens")) json(res, 200, { input_tokens: 1 });
      else if (path.endsWith("/messages")) answerMessages(res, body, run);
      else if (path.endsWith("/chat/completions")) answerChat(res, body, run);
      else if (path.endsWith("/responses")) answerResponses(res, body, run);
      else json(res, 404, { error: { message: `the capture stand-in answers model calls only, not ${path}` } });
    });
  });
  return new Promise((done) =>
    server.listen(0, "127.0.0.1", () => done({ server, requests, url: `http://127.0.0.1:${server.address().port}` })),
  );
}

// ---- the gateway, for its /mcp ---------------------------------------------

const nothingRuns = async () => ({ code: 0, stdout: "gas-capture", stderr: "", stdoutRaw: "gas-capture", stderrRaw: "", timedOut: false, durationMs: 1 });

async function startGateway(dir, standIn) {
  const token = randomUUID();
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: join(dir, "work"),
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: `capture-${randomUUID().slice(0, 8)}`,
    AXIS_USER: "capture",
    GAS_POLICY_ENGINES: "none",
    GAS_UNGOVERNED_TOOLS: "keep",
    LEMON_UPSTREAM: standIn.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GATEWAY_MCP_TOKEN: token,
  };
  mkdirSync(env.AXIS_WORKSPACE, { recursive: true });
  const gw = createUnifiedGateway({ env, exec: nothingRuns });
  await new Promise((done) => gw.httpServer.listen(0, "127.0.0.1", done));
  const url = `http://127.0.0.1:${gw.httpServer.address().port}`;
  const client = new Client({ name: "gas-capture", version: "0.1.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${url}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  const served = (await client.listTools()).tools.map((t) => t.name);
  await client.close();
  return { gw, url, token, served, work: env.AXIS_WORKSPACE };
}

// ---- the harnesses GAS knows how to start ------------------------------------

const PRESETS = {
  "claude-code": ({ bin = "claude", base, mcp, token, prompt, dir }) => {
    const config = join(dir, "claude");
    mkdirSync(config, { recursive: true });
    seedHarnessConfig(config);
    const file = join(dir, "mcp.json");
    writeFileSync(file, JSON.stringify({ mcpServers: { axis: { type: "http", url: mcp, headers: { Authorization: `Bearer ${token}` } } } }));
    return {
      bin,
      argv: ["-p", prompt, "--mcp-config", file, "--allowedTools", "mcp__axis__run"],
      // As every GAS launch sets them (AXIS_CLAUDE_ENV, tool_gating.env.sh): with
      // tool search on, 2.1.317 holds run back behind ToolSearch and never calls it.
      env: {
        ANTHROPIC_BASE_URL: base,
        ANTHROPIC_API_KEY: "gas-capture",
        CLAUDE_CONFIG_DIR: config,
        DISABLE_AUTOUPDATER: "1",
        CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS: "1",
        ENABLE_TOOL_SEARCH: "false",
      },
    };
  },
  codex: ({ bin = "codex", base, mcp, token, prompt, dir }) => {
    const home = join(dir, "codex");
    mkdirSync(home, { recursive: true });
    writeFileSync(
      join(home, "config.toml"),
      [
        'model = "gas-capture"',
        'model_provider = "gas"',
        "",
        "[model_providers.gas]",
        'name = "GAS capture"',
        `base_url = "${base}/v1"`,
        'wire_api = "responses"',
        'env_key = "GAS_CAPTURE_KEY"',
        "",
        "[mcp_servers.axis]",
        `url = "${mcp}"`,
        'bearer_token_env_var = "GAS_CAPTURE_MCP_TOKEN"',
        "",
      ].join("\n"),
    );
    return { bin, argv: ["exec", "--skip-git-repo-check", prompt], env: { CODEX_HOME: home, GAS_CAPTURE_KEY: "gas-capture", GAS_CAPTURE_MCP_TOKEN: token } };
  },
  opencode: ({ bin = "opencode", base, mcp, token, prompt, dir }) => {
    const file = join(dir, "opencode.json");
    writeFileSync(
      file,
      JSON.stringify({
        $schema: "https://opencode.ai/config.json",
        model: "anthropic/claude-sonnet-4-5",
        provider: { anthropic: { options: { baseURL: `${base}/v1`, apiKey: "gas-capture" } } },
        mcp: { axis: { type: "remote", url: mcp, headers: { Authorization: `Bearer ${token}` }, enabled: true } },
      }),
    );
    const xdg = join(dir, "xdg");
    return { bin, argv: ["run", prompt], env: { OPENCODE_CONFIG: file, XDG_CONFIG_HOME: join(xdg, "config"), XDG_DATA_HOME: join(xdg, "data"), XDG_STATE_HOME: join(xdg, "state") } };
  },
  // Copilot CLI's own provider (BYOK, `copilot help environment`), offline so
  // no GitHub sign-in. COPILOT_PROVIDER_TYPE (openai, anthropic) and
  // COPILOT_PROVIDER_WIRE_API (completions, responses), when set, pick the API.
  "copilot-cli": ({ bin = "copilot", base, mcp, token, prompt, dir }) => {
    const type = process.env.COPILOT_PROVIDER_TYPE || "openai";
    const config = { mcpServers: { axis: { type: "http", url: mcp, headers: { Authorization: `Bearer ${token}` }, tools: ["*"] } } };
    return {
      bin,
      argv: ["-p", prompt, "--additional-mcp-config", JSON.stringify(config)],
      env: {
        COPILOT_HOME: join(dir, "copilot"),
        COPILOT_OFFLINE: "true",
        COPILOT_AUTO_UPDATE: "false",
        COPILOT_ALLOW_ALL: "1",
        COPILOT_PROVIDER_TYPE: type,
        COPILOT_PROVIDER_WIRE_API: process.env.COPILOT_PROVIDER_WIRE_API || "completions",
        COPILOT_PROVIDER_BASE_URL: type === "anthropic" ? base : `${base}/v1`,
        COPILOT_PROVIDER_API_KEY: "gas-capture",
        COPILOT_MODEL: process.env.COPILOT_MODEL || (type === "anthropic" ? "claude-sonnet-4.5" : "gpt-4.1"),
      },
    };
  },
};

function versionOf(bin) {
  const r = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 20_000 });
  return String(r.stdout || r.stderr || "").trim().split("\n")[0] || null;
}

function runHarness({ bin, argv, env, cwd, timeoutMs, log }) {
  return new Promise((done) => {
    const child = spawn(bin, argv, { cwd, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    const out = [];
    const keep = (c) => {
      out.push(String(c));
      if (out.length > 400) out.shift();
    };
    child.stdout.on("data", keep);
    child.stderr.on("data", keep);
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    child.on("error", (e) => {
      clearTimeout(timer);
      writeFileSync(log, String(e?.message || e));
      done({ exit: null, error: String(e?.message || e) });
    });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      writeFileSync(log, out.join(""));
      done({ exit: code, signal, timedOut: signal === "SIGTERM" });
    });
  });
}

// ---- main --------------------------------------------------------------------

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const out = resolve(opts.out);
  const dir = mkdtempSync(join(tmpdir(), "gas-capture-"));
  const standIn = await startStandIn();
  const gateway = await startGateway(dir, standIn);
  const mcp = `${gateway.url}/mcp`;
  const shared = { GAS_CAPTURE_BASE_URL: standIn.url, GAS_CAPTURE_MCP_URL: mcp, GAS_CAPTURE_MCP_TOKEN: gateway.token, GAS_CAPTURE_DIR: dir };
  let launch = null;
  let ran;
  try {
    if (opts.manual) {
      process.stderr.write(
        `[capture] start the harness now, with its model at ${standIn.url} and an MCP server "axis" at ${mcp} (Authorization: Bearer ${gateway.token}); Ctrl-C when it is done\n`,
      );
      await new Promise((done) => {
        process.once("SIGINT", done);
        setTimeout(done, opts.timeoutMs).unref();
      });
      ran = { exit: null, manual: true };
    } else {
      if (opts.command?.length) launch = { bin: opts.command[0], argv: opts.command.slice(1), env: shared };
      else if (PRESETS[opts.harness]) launch = PRESETS[opts.harness]({ bin: opts.bin, base: standIn.url, mcp, token: gateway.token, prompt: opts.prompt, dir });
      else throw new Error(`no way to start ${opts.harness}: give its command after --, or --manual`);
      launch.env = { ...shared, ...launch.env };
      process.stderr.write(`[capture] ${launch.bin} ${launch.argv.map((a) => (a === opts.prompt ? JSON.stringify(a) : a)).join(" ")}\n`);
      ran = await runHarness({ ...launch, cwd: gateway.work, timeoutMs: opts.timeoutMs, log: `${out}.log` });
    }
  } finally {
    await new Promise((done) => gateway.gw.httpServer.close(done));
    await gateway.gw.close().catch(() => {});
    await new Promise((done) => standIn.server.close(done));
  }

  const modelCalls = standIn.requests.filter((r) => r.method === "POST");
  const capture = {
    harness: opts.harness,
    version: opts.version ?? (launch ? versionOf(launch.bin) : null),
    captured_at: new Date().toISOString(),
    mcp_server: "axis",
    served: gateway.served,
    run_called: standIn.requests.some((r) => r.answered !== "text"),
    result_returned: modelCalls.length > 1,
    harness_exit: ran,
    requests: standIn.requests,
  };
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, `${JSON.stringify(capture, null, 2)}\n`);
  rmSync(dir, { recursive: true, force: true });
  const wires = [...new Set(modelCalls.map((r) => r.wire ?? r.path))].join(", ") || "none";
  process.stderr.write(
    `[capture] ${opts.harness} ${capture.version ?? ""}: ${modelCalls.length} model call(s) on ${wires}; ` +
      `run ${capture.run_called ? "called" : "NOT called"}; ${capture.result_returned ? "a result came back" : "no result came back"}; ` +
      `harness exit ${ran?.exit ?? ran?.error ?? "n/a"}${ran?.timedOut ? " (timed out)" : ""}\n[capture] wrote ${out}${launch ? ` (harness output: ${out}.log)` : ""}\n`,
  );
  process.exitCode = modelCalls.length ? 0 : 1;
}

const invokedAsMain = (() => {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (invokedAsMain) {
  main().catch((e) => {
    process.stderr.write(`[capture] ${e?.message || e}\n`);
    process.exit(2);
  });
}
