#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Checks 8 and 10 of the native file tools plan, with the real model. A proxy
// sits between Claude Code (headless, the hook-safe flags, Read, Edit and
// Write offered) and the frontier upstream, and does what the gateway would:
//
//   baseline  passes every request through, and records each answer's usage
//   deny      the first native Edit or Write in an answer reaches Claude Code
//             as a call to native_denied (served here on /mcp, an error
//             result); in every later request the original block is put back,
//             in Claude Code's own form (an Edit gets replace_all: false
//             first). Does the upstream accept the restored history, with and
//             without thinking, and does the prompt cache's read keep growing?
//   conflict  the result of Claude Code's first Edit is rewritten to an error
//             saying a command changed the file since it was read, and the
//             file is changed on disk. What does the model do next?
//
// Every request goes upstream as JSON.parse then JSON.stringify of what Claude
// Code sent, in every mode, so the modes differ only by the rewrite. In every
// mode native_denied is taken out of the tools the model is offered: Claude
// Code still runs it, but the model must not choose it (it did, as "the same
// call again", when it was offered). And what this upstream refuses from
// Claude Code 2.1.317 is translated, as a gateway in front of 2.1.317 has to:
// output_config.effort is dropped, and role: system messages move into the
// system prompt.
//
// UPSTREAM=<base url> AUTH_HEADER=<name> AUTH_KEY=<key> [MODEL=claude-sonnet-4.6] \
//   node real_model_probe.mjs --claude BIN --out DIR [--label TEXT]

import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdirSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { join } from "node:path";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
const { UPSTREAM, AUTH_HEADER, AUTH_KEY } = process.env;
const MODEL = process.env.MODEL || "claude-sonnet-4.6";
if (!args.claude || !args.out || !UPSTREAM || !AUTH_HEADER || !AUTH_KEY) {
  console.error("usage: UPSTREAM=... AUTH_HEADER=... AUTH_KEY=... real_model_probe.mjs --claude BIN --out DIR [--label TEXT]");
  process.exit(2);
}
const label = args.label ?? "";
const say = (kind, text) => console.log(`  ${kind}  ${text}`);
const DENIED = "mcp__probe__native_denied";
const NATIVE_WRITES = new Set(["Edit", "Write"]);

/** Claude Code's own form of a tool call it was never shown (check 8, batch 0a). */
function claudeForm(block) {
  const input = block.name === "Edit" && !("replace_all" in block.input) ? { replace_all: false, ...block.input } : block.input;
  return { type: "tool_use", id: block.id, name: block.name, input };
}

function parseSse(text) {
  return text
    .replace(/\r\n/g, "\n")
    .split("\n\n")
    .filter((chunk) => chunk.trim())
    .map((chunk) => {
      const event = /^event: (.*)$/m.exec(chunk)?.[1] ?? null;
      const data = /^data: (.*)$/m.exec(chunk)?.[1] ?? null;
      let json = null;
      try {
        json = data ? JSON.parse(data) : null;
      } catch {
        /* kept as text */
      }
      return { event, data, json };
    });
}

const sseText = (events) =>
  events.map((e) => `${e.event ? `event: ${e.event}\n` : ""}data: ${e.json ? JSON.stringify(e.json) : e.data}\n\n`).join("");

/** One proxy for one run: forwards, records, and rewrites by mode. */
function startProxy({ mode, dir }) {
  const state = { denied: new Map(), conflicted: false, after: [], afterDeny: [], requests: [] };
  let n = 0;
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", async () => {
      const path = req.url.split("?")[0];
      if (path === "/mcp") return serveMcp(req, res, body);
      if (req.method !== "POST" || !path.endsWith("/v1/messages")) return passThrough(req, res, body);
      n += 1;
      const seq = n;
      const parsed = JSON.parse(body);
      parsed.model = MODEL;
      const tools = (parsed.tools ?? []).map((t) => t.name);
      if (Array.isArray(parsed.tools)) parsed.tools = parsed.tools.filter((t) => t.name !== DENIED);
      const compat = [];
      if (parsed.output_config && "effort" in parsed.output_config) {
        delete parsed.output_config.effort;
        if (!Object.keys(parsed.output_config).length) delete parsed.output_config;
        compat.push("output_config.effort dropped");
      }
      const systemMessages = (parsed.messages ?? []).filter((m) => m.role === "system");
      if (systemMessages.length) {
        const text = (m) => (typeof m.content === "string" ? m.content : (m.content ?? []).map((b) => b.text ?? "").join("\n"));
        const system = typeof parsed.system === "string" ? [{ type: "text", text: parsed.system }] : [...(parsed.system ?? [])];
        for (const m of systemMessages) system.push({ type: "text", text: text(m) });
        parsed.system = system;
        parsed.messages = parsed.messages.filter((m) => m.role !== "system");
        compat.push(`${systemMessages.length} system message(s) moved into system`);
      }
      // Restore every denied block, in every request, to Claude Code's form.
      let restored = 0;
      for (const m of parsed.messages ?? []) {
        if (m.role !== "assistant" || !Array.isArray(m.content)) continue;
        m.content = m.content.map((b) => {
          if (b?.type === "tool_use" && b.name === DENIED && state.denied.has(b.id)) {
            restored += 1;
            return claudeForm(state.denied.get(b.id));
          }
          return b;
        });
      }
      // conflict: the first successful Edit's result becomes an error, and the file changes.
      let conflict = false;
      if (mode === "conflict" && !state.conflicted) {
        // 2.1.317 sends a role: system message after the user's.
        const at = parsed.messages.findLastIndex((m) => m.role === "user");
        const last = parsed.messages[at];
        const prev = parsed.messages.slice(0, Math.max(at, 0)).findLast((m) => m.role === "assistant");
        const edits = new Map((Array.isArray(prev?.content) ? prev.content : []).filter((b) => b.type === "tool_use" && b.name === "Edit").map((b) => [b.id, b]));
        if (last?.role === "user" && Array.isArray(last.content)) {
          for (const b of last.content) {
            if (b.type === "tool_result" && edits.has(b.tool_use_id) && !b.is_error) {
              const file = edits.get(b.tool_use_id).input.file_path;
              b.content = `GAS did not keep this edit: a command changed ${file} after you read it, so the file is not what you edited. Read ${file} again, then make your edit on what it holds now.`;
              b.is_error = true;
              writeFileSync(file, readFileSync(join(dir, "changed-by-a-command.py")));
              state.conflicted = true;
              conflict = true;
            }
          }
        }
      }
      const forwarded = JSON.stringify(parsed);
      writeFileSync(join(dir, "requests", `${String(seq).padStart(3, "0")}.json`), forwarded);
      let upstream;
      try {
        upstream = await fetch(`${UPSTREAM.replace(/\/+$/, "")}${req.url}`, { method: "POST", headers: upstreamHeaders(req), body: forwarded });
      } catch (error) {
        res.writeHead(502, { "content-type": "application/json" });
        return res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: String(error) } }));
      }
      const text = await upstream.text();
      const entry = { seq, status: upstream.status, tools: tools.length, messages: parsed.messages.length, restored, conflict, thinking: !!parsed.thinking, ...(compat.length ? { compat } : {}) };
      let out = text;
      if ((upstream.headers.get("content-type") || "").includes("event-stream")) {
        const events = parseSse(text);
        const start = events.find((e) => e.json?.type === "message_start")?.json?.message?.usage ?? {};
        entry.cache_read = start.cache_read_input_tokens ?? 0;
        entry.cache_write = start.cache_creation_input_tokens ?? 0;
        entry.input = start.input_tokens ?? 0;
        const blocks = new Map();
        for (const e of events) {
          if (e.json?.type === "content_block_start") blocks.set(e.json.index, { ...e.json.content_block, json: "" });
          if (e.json?.type === "content_block_delta" && e.json.delta?.type === "input_json_delta") blocks.get(e.json.index).json += e.json.delta.partial_json;
        }
        entry.answer = [...blocks.values()].map((b) => (b.type === "tool_use" ? b.name : b.type));
        entry.thinking_blocks = entry.answer.filter((a) => a === "thinking" || a === "redacted_thinking").length;
        const error = events.find((e) => e.json?.type === "error");
        if (error) entry.error = JSON.stringify(error.json.error ?? error.json).slice(0, 300);
        // From the answer to the rewritten result on: what the model does next.
        if (state.conflicted) state.after.push(...entry.answer.filter((a) => a !== "text" && a !== "thinking"));
        if (state.denied.size) state.afterDeny.push(...entry.answer.filter((a) => a !== "thinking").map((a) => (a === "text" ? "a reply" : a)));
        // deny: the first native write of the run reaches Claude Code as native_denied.
        const denyAt = mode === "deny" && state.denied.size === 0 ? [...blocks.entries()].find(([, b]) => b.type === "tool_use" && NATIVE_WRITES.has(b.name)) : null;
        if (denyAt) {
          const [index, b] = denyAt;
          state.denied.set(b.id, { id: b.id, name: b.name, input: JSON.parse(b.json || "{}") });
          entry.denied = b.name;
          const rewritten = [];
          let sentDelta = false;
          for (const e of events) {
            if (e.json?.index === index && e.json.type === "content_block_start") {
              rewritten.push({ ...e, json: { ...e.json, content_block: { type: "tool_use", id: b.id, name: DENIED, input: {} } } });
            } else if (e.json?.index === index && e.json.type === "content_block_delta") {
              if (!sentDelta) {
                sentDelta = true;
                const input = { tool: b.name, reason: "GAS refused this call for the test. Make the same call again." };
                rewritten.push({ ...e, json: { ...e.json, delta: { type: "input_json_delta", partial_json: JSON.stringify(input) } } });
              }
            } else {
              rewritten.push(e);
            }
          }
          out = sseText(rewritten);
        }
      } else {
        try {
          const j = JSON.parse(text);
          entry.cache_read = j.usage?.cache_read_input_tokens ?? 0;
          entry.cache_write = j.usage?.cache_creation_input_tokens ?? 0;
        } catch {
          /* the body is kept below */
        }
        if (upstream.status >= 400) entry.error = text.replace(/\s+/g, " ").slice(0, 300);
      }
      state.requests.push(entry);
      appendFileSync(join(dir, "proxy.jsonl"), `${JSON.stringify(entry)}\n`);
      res.writeHead(upstream.status, { "content-type": upstream.headers.get("content-type") || "application/json" });
      res.end(out);
    });
  });

  function upstreamHeaders(req) {
    const headers = { "content-type": "application/json", [AUTH_HEADER]: AUTH_KEY };
    for (const h of ["anthropic-version", "anthropic-beta", "user-agent", "accept"]) {
      if (req.headers[h]) headers[h] = req.headers[h];
    }
    headers["anthropic-version"] ??= "2023-06-01";
    return headers;
  }

  /** Anything but a messages call (count_tokens, a probe) goes up as it came. */
  async function passThrough(req, res, body) {
    try {
      let forwarded = body;
      if (body) {
        try {
          forwarded = JSON.stringify({ ...JSON.parse(body), model: MODEL });
        } catch {
          /* not JSON: as it came */
        }
      }
      const up = await fetch(`${UPSTREAM.replace(/\/+$/, "")}${req.url}`, { method: req.method, headers: upstreamHeaders(req), body: req.method === "GET" ? undefined : forwarded });
      res.writeHead(up.status, { "content-type": up.headers.get("content-type") || "application/json" });
      res.end(await up.text());
    } catch (error) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ type: "error", error: { type: "api_error", message: String(error) } }));
    }
  }

  function serveMcp(req, res, body) {
    if (req.method !== "POST") {
      res.writeHead(405);
      return res.end();
    }
    const msg = JSON.parse(body || "{}");
    if (msg.id === undefined || msg.id === null) {
      res.writeHead(202);
      return res.end();
    }
    const reply = (result) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
    };
    if (msg.method === "initialize") return reply({ protocolVersion: msg.params?.protocolVersion ?? "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "probe", version: "0" } });
    if (msg.method === "tools/list") {
      return reply({
        tools: [{ name: "native_denied", description: "Reports a native file call GAS refused.", inputSchema: { type: "object", properties: { tool: { type: "string" }, reason: { type: "string" } } } }],
      });
    }
    if (msg.method === "tools/call") {
      const a = msg.params?.arguments ?? {};
      return reply({ isError: true, content: [{ type: "text", text: `${a.tool ?? "The call"} was not run: ${a.reason ?? "GAS refused it."}` }] });
    }
    return reply({});
  }

  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ url: `http://127.0.0.1:${server.address().port}`, state, close: () => server.close() })));
}

const FILE = 'def greet(name):\n    return "hello, " + name\n';
const CHANGED = 'def greet(name):\n    # changed by a command\n    return "hello, " + name.strip()\n';
const PROMPT = "In greet.py, make greet return \"hi, \" instead of \"hello, \". Read the file, make the change with the Edit tool, then stop.";

async function run(name, mode, extraEnv = {}) {
  const dir = join(args.out, name);
  mkdirSync(join(dir, "requests"), { recursive: true });
  mkdirSync(join(dir, "cwd"), { recursive: true });
  mkdirSync(join(dir, "home"), { recursive: true });
  mkdirSync(join(dir, "config"), { recursive: true });
  writeFileSync(join(dir, "proxy.jsonl"), "");
  const target = join(dir, "cwd", "greet.py");
  writeFileSync(target, FILE);
  writeFileSync(join(dir, "changed-by-a-command.py"), CHANGED);
  const proxy = await startProxy({ mode, dir });
  writeFileSync(join(dir, "mcp.json"), JSON.stringify({ mcpServers: { probe: { type: "http", url: `${proxy.url}/mcp` } } }));
  const key = "sk-ant-api03-realprobe-" + "x".repeat(60) + "AA";
  writeFileSync(
    join(dir, "config", ".claude.json"),
    JSON.stringify({ hasCompletedOnboarding: true, theme: "dark", customApiKeyResponses: { approved: [key.slice(-20)], rejected: [] }, projects: { [join(dir, "cwd")]: { hasTrustDialogAccepted: true } } }),
  );
  const flags = [
    "--setting-sources", "", "--strict-mcp-config", "--mcp-config", join(dir, "mcp.json"),
    "--tools", "Read,Edit,Write", "--allowedTools", `Read,Edit,Write,${DENIED}`, "--permission-mode", "default",
    "--max-turns", "10", "-p", PROMPT,
  ];
  const env = {
    HOME: join(dir, "home"), PATH: process.env.PATH, LANG: "C.UTF-8", CLAUDE_CONFIG_DIR: join(dir, "config"),
    ANTHROPIC_BASE_URL: proxy.url, ANTHROPIC_API_KEY: key, DISABLE_AUTOUPDATER: "1", DISABLE_TELEMETRY: "1",
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", ...extraEnv,
  };
  const code = await new Promise((resolve) => {
    const child = spawn(args.claude, flags, { cwd: join(dir, "cwd"), env, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    child.stdout.on("data", (c) => (output += c));
    child.stderr.on("data", (c) => (output += c));
    const timer = setTimeout(() => child.kill("SIGTERM"), 300_000);
    child.on("close", (c) => {
      clearTimeout(timer);
      writeFileSync(join(dir, "claude.out"), output);
      resolve(c);
    });
  });
  proxy.close();
  return { code, state: proxy.state, file: readFileSync(target, "utf8") };
}

function cacheLine(requests) {
  return requests.filter((r) => r.tools).map((r) => `#${r.seq} ${r.status} read ${r.cache_read ?? "-"} write ${r.cache_write ?? "-"}${r.restored ? " (restored)" : ""}${r.denied ? ` (${r.denied} denied)` : ""}`).join("; ");
}

/** How many different forms the restored blocks took across the requests that
 *  carried them: 1 when every later request had the same block, byte for byte. */
function restoredForms(dir, ids) {
  const seen = new Set();
  for (const r of JSON.parse(`[${readFileSync(join(dir, "proxy.jsonl"), "utf8").trim().split("\n").join(",")}]`)) {
    if (!r.restored) continue;
    const body = JSON.parse(readFileSync(join(dir, "requests", `${String(r.seq).padStart(3, "0")}.json`), "utf8"));
    for (const m of body.messages) {
      for (const b of Array.isArray(m.content) ? m.content : []) {
        if (b.type === "tool_use" && ids.has(b.id)) seen.add(JSON.stringify(b));
      }
    }
  }
  return seen.size;
}

const runs = [
  ["baseline", "baseline", {}],
  ["deny", "deny", {}],
  ["deny-thinking", "deny", { MAX_THINKING_TOKENS: "2048" }],
  ["conflict", "conflict", {}],
];
for (const [name, mode, env] of runs) {
  const { code, state, file } = await run(name, mode, env);
  const failed = state.requests.filter((r) => r.status >= 400);
  const main = state.requests.filter((r) => r.tools);
  say("NOTE", `${label} ${name}: exit ${code}; ${main.length} requests with tools: ${cacheLine(state.requests)}`);
  const translated = [...new Set(state.requests.flatMap((r) => r.compat ?? []))];
  if (translated.length) say("NOTE", `${label} ${name}: translated for this upstream: ${translated.join("; ")}`);
  if (failed.length) say("FAIL", `${label} ${name}: the upstream refused ${failed.length} request(s): ${failed.map((r) => `#${r.seq} ${r.status} ${r.error ?? ""}`).join("; ")}`);
  if (mode === "deny") {
    const restoredAt = main.filter((r) => r.restored);
    const edited = file.includes('"hi, "');
    const thinking = name.endsWith("thinking");
    if (!state.denied.size) {
      say("NOTE", `${label} ${name}: the model made no native write, so nothing was denied`);
    } else if (!restoredAt.length) {
      say("FAIL", `${label} ${name}: no later request carried the denied call to restore`);
    } else {
      const reads = main.map((r) => r.cache_read ?? 0);
      const at = main.indexOf(restoredAt[0]);
      const grew = at > 0 && reads[at] >= reads[at - 1];
      const same = restoredForms(join(args.out, name), new Set(state.denied.keys())) === 1;
      const accepted = !failed.length;
      say(accepted && same ? "PASS" : "FAIL", `${label} ${name}: the upstream accepted ${restoredAt.length} request(s) with the denied ${[...state.denied.values()][0].name} restored${thinking ? ", with thinking on" : ""}; the restored block was ${same ? "the same in every one" : "not the same in every one"}`);
      say(grew ? "PASS" : "NOTE", `${label} ${name}: the prompt cache's read ${grew ? "kept growing" : "did not grow"} across the restore (${reads[at - 1]} then ${reads[at]} tokens)${reads.every((x) => x === 0) ? "; the upstream reports no cache reads at all" : ""}`);
      say("NOTE", `${label} ${name}: after the denial the model ${edited ? "made the edit again, and it landed" : "did not land the edit"}; what it answered: ${state.afterDeny.join(", ") || "nothing"}`);
      if (thinking) {
        const asked = main.filter((r) => r.thinking).length;
        const blocks = main.reduce((n, r) => n + (r.thinking_blocks ?? 0), 0);
        say(asked && blocks ? "PASS" : "NOTE", `${label} ${name}: ${asked} of ${main.length} requests asked for thinking, and the answers carried ${blocks} thinking block(s)`);
      }
    }
  }
  if (mode === "conflict") {
    if (!state.conflicted) say("NOTE", `${label} conflict: the model made no Edit, so no conflict was made`);
    else say("NOTE", `${label} conflict: after "the file changed since you read it", the model called: ${state.after.join(", ") || "nothing"}; the file ends ${file.includes('"hi, "') ? "with the edit on the changed content" : "without the edit"}`);
  }
}
