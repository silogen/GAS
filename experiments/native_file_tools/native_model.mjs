#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A scripted Anthropic Messages API for the native file tools experiment. It
// answers a typed directive with Claude Code's own file tools, so a real
// Claude Code reads, edits and writes files without a model or a key:
//
//   EDIT <path>|<old>|<new>   Read <path>, then Edit it, then "Edited."
//   WRITE <path>|<content>    Write <path>, then "Written."
//   anything else             "Hello."
//
// Each answer is worked out from the request's history alone, never from
// state kept here, so a conversation Claude Code has rewound is answered as
// it now stands. A request that offers no tools (a title, a summary, a quota
// check) gets "ok". Every request is logged as one JSON line: the tools it
// offered, its message count, the last message's shape and the answer.
//
// node native_model.mjs --port 18661 --log /tmp/model.jsonl [--dump-dir DIR]
//   --dump-dir also writes each request that offered tools, whole, as NNN.json.

import { createServer } from "node:http";
import { appendFileSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const newId = (prefix) => `${prefix}_${randomUUID().replace(/-/g, "").slice(0, 24)}`;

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
      const m = /^\s*(EDIT|WRITE)\s+(.+?)\s*$/.exec(line);
      if (m) return { verb: m[1], args: m[2].split("|") };
    }
  }
  return null;
}

/** The answer to a request's `messages`: content blocks and a stop reason. */
export function answer(messages) {
  // Claude Code 2.1.317 sends a role: system message after the user's, so the
  // turn is the last user message, not the last message.
  let at = messages.length - 1;
  while (at >= 0 && messages[at]?.role !== "user") at -= 1;
  const last = messages[at];
  const results = blocksOf(last).filter((b) => b?.type === "tool_result");
  if (results.length) {
    const previous = messages.slice(0, Math.max(at, 0)).findLast((m) => m?.role === "assistant");
    const uses = blocksOf(previous).filter((b) => b?.type === "tool_use");
    const use = uses.find((u) => u.id === results[0].tool_use_id) ?? uses.at(-1);
    let directive = null;
    for (let i = at - 1; i >= 0 && !directive; i -= 1) {
      if (messages[i]?.role === "user") directive = directiveIn(messages[i]);
    }
    const failed = results.find((r) => r.is_error);
    if (!failed && use?.name === "Read" && directive?.verb === "EDIT") {
      const [file_path, old_string, new_string] = directive.args;
      return {
        blocks: [{ type: "tool_use", id: newId("toolu"), name: "Edit", input: { file_path, old_string, new_string } }],
        stop: "tool_use",
      };
    }
    if (failed) return { blocks: [{ type: "text", text: `Failed: ${textOfResult(failed).slice(0, 300)}` }], stop: "end_turn" };
    return { blocks: [{ type: "text", text: use?.name === "Write" ? "Written." : "Edited." }], stop: "end_turn" };
  }
  const directive = directiveIn(last);
  if (directive?.verb === "EDIT") {
    return { blocks: [{ type: "tool_use", id: newId("toolu"), name: "Read", input: { file_path: directive.args[0] } }], stop: "tool_use" };
  }
  if (directive?.verb === "WRITE") {
    const [file_path, ...rest] = directive.args;
    return {
      blocks: [{ type: "tool_use", id: newId("toolu"), name: "Write", input: { file_path, content: rest.join("|") } }],
      stop: "tool_use",
    };
  }
  return { blocks: [{ type: "text", text: "Hello." }], stop: "end_turn" };
}

function events(model, blocks, stop) {
  const out = [
    [
      "message_start",
      {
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
      },
    ],
  ];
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

export async function startNativeModel({ host = "127.0.0.1", port = 0, log = null, dumpDir = null } = {}) {
  let dumped = 0;
  if (dumpDir) mkdirSync(dumpDir, { recursive: true });
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => {
      body += c;
    });
    req.on("end", () => {
      const path = req.url.split("?")[0];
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
      const reply = tools.length ? answer(messages) : { blocks: [{ type: "text", text: "ok" }], stop: "end_turn" };
      const last = messages.at(-1);
      const entry = {
        t: Date.now(),
        tools,
        messages: messages.length,
        last: last ? { role: last.role ?? null, blocks: blocksOf(last).map((b) => b?.type ?? "?") } : null,
        answer: reply.blocks.map((b) => (b.type === "tool_use" ? `${b.name}` : `text:${b.text.slice(0, 40)}`)),
      };
      if (dumpDir && tools.length) {
        dumped += 1;
        entry.dump = `${String(dumped).padStart(3, "0")}.json`;
        writeFileSync(join(dumpDir, entry.dump), body);
      }
      if (log) appendFileSync(log, `${JSON.stringify(entry)}\n`);
      const model = parsed.model ?? "native-model";
      if (parsed.stream) {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
        for (const [type, data] of events(model, reply.blocks, reply.stop)) {
          res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
        }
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
  const opts = { port: 18661, log: null, dumpDir: null };
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--port") opts.port = Number(argv[++i]);
    else if (argv[i] === "--log") opts.log = argv[++i];
    else if (argv[i] === "--dump-dir") opts.dumpDir = argv[++i];
    else throw new Error(`unknown argument ${argv[i]}`);
  }
  const api = await startNativeModel(opts);
  console.error(`[native-model] listening on ${api.url}`);
  const stop = () => api.close().then(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
