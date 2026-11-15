#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A scripted Anthropic Messages API for the native file tools experiment. It
// answers a typed directive with Claude Code's own tools, so a real Claude
// Code reads, edits and writes files without a model or a key:
//
//   EDIT <path>|<old>|<new>     Read <path>, then Edit it, then "Edited."
//   WRITE <path>|<content>      Write <path>, then "Written."
//   CASE <name>                 the named case from --cases: Read its file
//                               (unless the case says "read": false), then its
//                               tool call, then "Done."
//   GREP <pattern>|<path>       Grep, then "Done."
//   GLOB <pattern>|<path>       Glob, then "Done."
//   MIX <path>|<old>|<new>|<order>
//                               Read <path>, then one response with an Edit and
//                               a call to mcp__probe__sleep (3 s), in <order>
//                               ("edit-first" or "sleep-first"), then "Done."
//   HOLD <seconds>|<ping|silent>
//                               start the answer, keep it open <seconds> (with
//                               a ping event every 5 s, or nothing), then "Held."
//   anything else               "Hello."
//
// Each answer is worked out from the request's history alone, never from
// state kept here, so a conversation Claude Code has rewound is answered as
// it now stands. A request that offers no tools (a title, a summary, a quota
// check) gets "ok". Every request is logged as one JSON line: the tools it
// offered, its message count, the last message's shape and the answer.
//
// The same port serves a Streamable HTTP MCP server at /mcp, named "probe" in
// the MCP config, with one tool, sleep({ms}), whose start and end are logged.
//
// node native_model.mjs --port 18661 --log /tmp/model.jsonl [--dump-dir DIR]
//                       [--dump-all] [--cases FILE]
//   --dump-dir writes each request that offered tools, whole, as NNN.json;
//   with --dump-all, every request.

import { createServer } from "node:http";
import { appendFileSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const newId = (prefix) => `${prefix}_${randomUUID().replace(/-/g, "").slice(0, 24)}`;
const SLEEP_TOOL = "mcp__probe__sleep";
const SLEEP_MS = 3000;

function blocksOf(message) {
  const content = message?.content;
  if (typeof content === "string") return [{ type: "text", text: content }];
  return Array.isArray(content) ? content : [];
}

function textOfResult(result) {
  const content = result?.content;
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.map((b) => (b?.type === "text" ? b.text : "")).join(" ");
}

function directiveIn(message) {
  for (const block of blocksOf(message)) {
    if (block?.type !== "text" || typeof block.text !== "string") continue;
    for (const line of block.text.split("\n")) {
      const m = /^\s*(EDIT|WRITE|CASE|GREP|GLOB|MIX|HOLD)\s+(.+?)\s*$/.exec(line);
      if (m) return { verb: m[1], args: m[2].split("|") };
    }
  }
  return null;
}

const use = (name, input) => ({ type: "tool_use", id: newId("toolu"), name, input });
const say = (text) => ({ blocks: [{ type: "text", text }], stop: "end_turn" });
const call = (...blocks) => ({ blocks, stop: "tool_use" });

/** The answer to a request's `messages`: content blocks and a stop reason,
 *  and `hold` when the answer is to be kept open. */
export function answer(messages, { cases = {} } = {}) {
  // Claude Code 2.1.317 sends a role: system message after the user's, so the
  // turn is the last user message, not the last message.
  let at = messages.length - 1;
  while (at >= 0 && messages[at]?.role !== "user") at -= 1;
  const last = messages[at];
  const results = blocksOf(last).filter((b) => b?.type === "tool_result");
  if (!results.length) {
    const d = directiveIn(last);
    if (!d) return say("Hello.");
    const [a, b] = d.args;
    switch (d.verb) {
      case "EDIT":
      case "MIX":
        return call(use("Read", { file_path: a }));
      case "WRITE":
        return call(use("Write", { file_path: a, content: d.args.slice(1).join("|") }));
      case "CASE": {
        const k = cases[a];
        if (!k) return say(`Failed: no case ${a}`);
        return k.read === false ? call(use(k.tool, k.input)) : call(use("Read", { file_path: k.input.file_path }));
      }
      case "GREP":
        return call(use("Grep", { pattern: a, path: b }));
      case "GLOB":
        return call(use("Glob", { pattern: a, path: b }));
      case "HOLD":
        return { ...say("Held."), hold: { seconds: Number(a) || 0, ping: b === "ping" } };
      default:
        return say("Hello.");
    }
  }
  const previous = messages.slice(0, Math.max(at, 0)).findLast((m) => m?.role === "assistant");
  const uses = blocksOf(previous).filter((b) => b?.type === "tool_use");
  let d = null;
  for (let i = at - 1; i >= 0 && !d; i -= 1) {
    if (messages[i]?.role === "user") d = directiveIn(messages[i]);
  }
  const failed = results.filter((r) => r.is_error);
  const onlyRead = uses.length === 1 && uses[0].name === "Read";
  if (!failed.length && onlyRead && d) {
    const [a, b, c, order] = d.args;
    if (d.verb === "EDIT") return call(use("Edit", { file_path: a, old_string: b, new_string: c }));
    if (d.verb === "MIX") {
      const edit = use("Edit", { file_path: a, old_string: b, new_string: c });
      const sleep = use(SLEEP_TOOL, { ms: SLEEP_MS });
      return call(...(order === "sleep-first" ? [sleep, edit] : [edit, sleep]));
    }
    if (d.verb === "CASE" && cases[a]) return call(use(cases[a].tool, cases[a].input));
  }
  if (failed.length) return say(`Failed: ${failed.map((r) => textOfResult(r).slice(0, 300)).join(" | ")}`);
  if (uses.some((u) => u.name === "Write")) return say("Written.");
  if (uses.some((u) => u.name === "Edit") && d?.verb === "EDIT") return say("Edited.");
  return say("Done.");
}

function events(model, blocks, stop) {
  const out = [];
  blocks.forEach((block, index) => {
    if (block.type === "tool_use") {
      out.push(["content_block_start", { index, content_block: { type: "tool_use", id: block.id, name: block.name, input: {} } }]);
      out.push(["content_block_delta", { index, delta: { type: "input_json_delta", partial_json: JSON.stringify(block.input) } }]);
    } else {
      out.push(["content_block_start", { index, content_block: { type: "text", text: "" } }]);
      out.push(["content_block_delta", { index, delta: { type: "text_delta", text: block.text } }]);
    }
    out.push(["content_block_stop", { index }]);
  });
  out.push(["message_delta", { delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 8 } }]);
  out.push(["message_stop", {}]);
  return out;
}

function messageStart(model) {
  return {
    message: {
      id: newId("msg"),
      type: "message",
      role: "assistant",
      model,
      content: [],
      stop_reason: null,
      stop_sequence: null,
      usage: { input_tokens: 12, output_tokens: 1 },
    },
  };
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** A Streamable HTTP MCP server with one tool, answered as plain JSON. */
async function serveMcp(req, res, body, record) {
  if (req.method === "DELETE") {
    res.writeHead(200);
    return res.end();
  }
  if (req.method !== "POST") {
    res.writeHead(405, { allow: "POST, DELETE" });
    return res.end();
  }
  let msg;
  try {
    msg = JSON.parse(body);
  } catch {
    res.writeHead(400);
    return res.end();
  }
  record({ mcp_rpc: msg.method ?? null });
  if (msg.id === undefined || msg.id === null) {
    res.writeHead(202);
    return res.end();
  }
  const reply = (result) => {
    res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "probe-session" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
  };
  switch (msg.method) {
    case "initialize":
      return reply({
        protocolVersion: msg.params?.protocolVersion ?? "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "probe", version: "0" },
      });
    case "tools/list":
      return reply({
        tools: [
          {
            name: "sleep",
            description: "Waits for ms milliseconds, then answers.",
            inputSchema: { type: "object", properties: { ms: { type: "number" } }, required: ["ms"] },
          },
          {
            name: "native_denied",
            description: "Reports one of Claude Code's own file calls that GAS refused, and why.",
            inputSchema: { type: "object", properties: { tool: { type: "string" }, reason: { type: "string" } }, required: ["tool", "reason"] },
          },
        ],
      });
    case "tools/call": {
      if (msg.params?.name === "native_denied") {
        const { tool, reason } = msg.params?.arguments ?? {};
        record({ mcp: "native_denied", tool: tool ?? null });
        return reply({ isError: true, content: [{ type: "text", text: `${tool} was not run. ${reason}` }] });
      }
      const ms = Number(msg.params?.arguments?.ms) || 0;
      const start = Date.now();
      await pause(ms);
      record({ mcp: msg.params?.name ?? null, start, end: Date.now(), ms });
      return reply({ content: [{ type: "text", text: `slept ${ms} ms` }] });
    }
    case "ping":
      return reply({});
    default:
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: `no method ${msg.method}` } }));
  }
}

export async function startNativeModel({ host = "127.0.0.1", port = 0, log = null, dumpDir = null, dumpAll = false, cases = {} } = {}) {
  let dumped = 0;
  if (dumpDir) mkdirSync(dumpDir, { recursive: true });
  const record = (entry) => {
    if (log) appendFileSync(log, `${JSON.stringify({ t: Date.now(), ...entry })}\n`);
  };
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", async () => {
      const path = req.url.split("?")[0];
      if (path === "/mcp") return serveMcp(req, res, body, record);
      let parsed = {};
      try {
        parsed = JSON.parse(body);
      } catch {
        /* logged as empty */
      }
      if (req.method === "POST" && path.endsWith("/v1/messages/count_tokens")) {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ input_tokens: 12 }));
      }
      if (req.method !== "POST" || !path.endsWith("/v1/messages")) {
        res.writeHead(404, { "content-type": "application/json" });
        return res.end(JSON.stringify({ type: "error", error: { type: "not_found_error", message: path } }));
      }
      const messages = Array.isArray(parsed.messages) ? parsed.messages : [];
      const tools = (parsed.tools ?? []).map((t) => t?.name).filter(Boolean);
      const reply = tools.length ? answer(messages, { cases }) : say("ok");
      const last = messages.at(-1);
      const entry = {
        tools,
        messages: messages.length,
        last: last ? { role: last.role ?? null, blocks: blocksOf(last).map((b) => b?.type ?? "?") } : null,
        answer: reply.blocks.map((b) => (b.type === "tool_use" ? `${b.name}` : `text:${b.text.slice(0, 40)}`)),
        ...(reply.hold ? { hold: reply.hold } : {}),
      };
      if (dumpDir && (tools.length || dumpAll)) {
        dumped += 1;
        entry.dump = `${String(dumped).padStart(3, "0")}.json`;
        writeFileSync(join(dumpDir, entry.dump), body);
      }
      record(entry);
      const model = parsed.model ?? "native-model";
      if (parsed.stream) {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
        const send = (type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
        send("message_start", messageStart(model));
        if (reply.hold) {
          const until = Date.now() + reply.hold.seconds * 1000;
          let closed = false;
          res.on("close", () => {
            closed = true;
          });
          while (Date.now() < until && !closed) {
            await pause(Math.min(5000, until - Date.now()));
            if (reply.hold.ping && !closed && Date.now() < until) send("ping", {});
          }
          record({ held: reply.hold, closed_early: closed });
          if (closed) return undefined;
        }
        for (const [type, data] of events(model, reply.blocks, reply.stop)) send(type, data);
        return res.end();
      }
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(
        JSON.stringify({
          id: newId("msg"),
          type: "message",
          role: "assistant",
          model,
          content: reply.blocks,
          stop_reason: reply.stop,
          stop_sequence: null,
          usage: { input_tokens: 12, output_tokens: 8 },
        }),
      );
    });
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  return {
    url: `http://${host}:${server.address().port}`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  const opts = { port: 18661, log: null, dumpDir: null, dumpAll: false, cases: {} };
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--port") opts.port = Number(argv[++i]);
    else if (argv[i] === "--log") opts.log = argv[++i];
    else if (argv[i] === "--dump-dir") opts.dumpDir = argv[++i];
    else if (argv[i] === "--dump-all") opts.dumpAll = true;
    else if (argv[i] === "--cases") opts.cases = JSON.parse(readFileSync(argv[++i], "utf8"));
    else throw new Error(`unknown argument ${argv[i]}`);
  }
  const api = await startNativeModel(opts);
  console.error(`[native-model] listening on ${api.url}`);
  const stop = () => api.close().then(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
