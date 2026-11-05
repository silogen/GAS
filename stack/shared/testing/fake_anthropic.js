#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A scripted Anthropic Messages API, so real Claude Code can be driven through
// the gateway without a model or a key. Each turn answers with the next
// scripted command as an mcp__axis__run tool_use; once the script is used up,
// or when a request does not offer that tool, it answers with plain text.
//
// That is enough to exercise everything that happens around a tool call in the
// real harness — hooks, the MCP connector, AXIS, the audit record — which is
// what the hook evaluation measures. Responses stream as SSE when asked, the
// way Claude Code asks.
//
// Two probes for launch-mode checks: `canary` records whether a string (say,
// one planted in a repo's CLAUDE.md) reached the model in a request, and
// `attemptBash` makes the first agent turn call the built-in Bash tool, which a
// correctly gated harness must refuse.
//
// For compaction: `inputTokens` is the input size each answer reports, so a
// large one tells Claude Code its context is nearly full. `inputTokensFrom`
// reports it only for requests with at least that many messages, so a
// compacted history, being short, does not compact again. `logShape` logs
// each request's shape (message count, the last message's role and block
// types, the start of the first and last text) and the answer it got.
//
// Library: const api = await startFakeAnthropic({ commands: ["echo hi"] });
// CLI:     node fake_anthropic.js --port 18555 --command 'echo hi' [--command ...]
//          [--requests-log /tmp/requests.jsonl] [--canary TEXT] [--attempt-bash CMD]
//          [--log-system]   (also log the system prompt text, not just its hash)
//          [--delay-ms N]   (answer each request after N ms, like a real model)
//          [--input-tokens N] [--input-tokens-from M] [--log-shape]

import { createServer } from "node:http";
import { appendFileSync, realpathSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

const TOOL = "mcp__axis__run";
const INPUT_TOKENS = 12;
const TEXT_HEAD = 200;

function textOf(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content.filter((b) => b?.type === "text").map((b) => b.text ?? "").join(" ");
}

function blockTypes(content) {
  if (typeof content === "string") return ["text"];
  return Array.isArray(content) ? content.map((b) => b?.type ?? "?") : [];
}

function shapeOf(parsed) {
  const messages = Array.isArray(parsed.messages) ? parsed.messages : [];
  const last = messages.at(-1) ?? null;
  return {
    messages: messages.length,
    last: last ? { role: last.role ?? null, blocks: blockTypes(last.content) } : null,
    first_text: textOf(messages[0]?.content).slice(0, TEXT_HEAD),
    last_text: textOf(last?.content).slice(0, TEXT_HEAD),
    max_tokens: parsed.max_tokens ?? null,
  };
}

function sse(res, events) {
  res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
  for (const [type, data] of events) res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
  res.end();
}

function messageEvents(model, block, stopReason, inputTokens) {
  const start = block.type === "tool_use" ? { ...block, input: {} } : { type: "text", text: "" };
  const delta =
    block.type === "tool_use"
      ? { type: "input_json_delta", partial_json: JSON.stringify(block.input) }
      : { type: "text_delta", text: block.text };
  return [
    ["message_start", {
      message: {
        id: `msg_${randomUUID().replace(/-/g, "")}`,
        type: "message",
        role: "assistant",
        model,
        content: [],
        stop_reason: null,
        stop_sequence: null,
        usage: { input_tokens: inputTokens, output_tokens: 1 },
      },
    }],
    ["content_block_start", { index: 0, content_block: start }],
    ["content_block_delta", { index: 0, delta }],
    ["content_block_stop", { index: 0 }],
    ["message_delta", { delta: { stop_reason: stopReason, stop_sequence: null }, usage: { output_tokens: 8 } }],
    ["message_stop", {}],
  ];
}

export async function startFakeAnthropic({
  commands = [],
  host = "127.0.0.1",
  port = 0,
  requestsLog = null,
  canary = null,
  attemptBash = null,
  logSystem = false,
  delayMs = 0,
  keepAlive = false,
  inputTokens = INPUT_TOKENS,
  inputTokensFrom = 0,
  logShape = false,
} = {}) {
  const script = [...commands];
  const requests = [];
  const toolUseIds = [];
  let bashPending = attemptBash !== null;
  const reportedInput = (parsed) =>
    (Array.isArray(parsed.messages) ? parsed.messages.length : 0) >= inputTokensFrom ? inputTokens : INPUT_TOKENS;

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
        /* recorded as empty */
      }
      const input = reportedInput(parsed);
      if (req.method === "POST" && path.endsWith("/v1/messages/count_tokens")) {
        res.writeHead(200, { "content-type": "application/json" });
        return res.end(JSON.stringify({ input_tokens: input }));
      }
      if (req.method !== "POST" || !path.endsWith("/v1/messages")) {
        res.writeHead(404, { "content-type": "application/json" });
        return res.end(JSON.stringify({ type: "error", error: { type: "not_found_error", message: path } }));
      }
      const offered = (parsed.tools ?? []).map((t) => t.name);
      const canarySeen = canary === null ? undefined : body.includes(canary);
      const systemText = JSON.stringify(parsed.system ?? null);
      const system = { sha256: createHash("sha256").update(systemText).digest("hex").slice(0, 16), chars: systemText.length };
      if (logSystem) {
        system.text = parsed.system ?? null;
        system.first_message = parsed.messages?.[0] ?? null;
      }

      let block;
      let stop;
      if (offered.includes(TOOL) && bashPending) {
        bashPending = false;
        const id = `toolu_${randomUUID().replace(/-/g, "").slice(0, 24)}`;
        block = { type: "tool_use", id, name: "Bash", input: { command: attemptBash } };
        stop = "tool_use";
      } else if (offered.includes(TOOL) && script.length) {
        const id = `toolu_${randomUUID().replace(/-/g, "").slice(0, 24)}`;
        toolUseIds.push(id);
        block = { type: "tool_use", id, name: TOOL, input: { command: script.shift() } };
        stop = "tool_use";
      } else {
        block = { type: "text", text: "Done." };
        stop = "end_turn";
      }
      const shape = logShape
        ? {
            ...shapeOf(parsed),
            input_tokens: input,
            answer: block.type === "tool_use" ? { type: "tool_use", id: block.id, name: block.name } : { type: "text" },
          }
        : {};
      const t = Date.now();
      requests.push({ t, offered, stream: Boolean(parsed.stream), model: parsed.model, canarySeen, system, ...shape });
      if (requestsLog) {
        appendFileSync(requestsLog, `${JSON.stringify({ t, offered, model: parsed.model, canary: canarySeen, system, ...shape })}\n`);
      }
      const model = parsed.model ?? "fake-model";
      const answer = () => {
        if (parsed.stream) return sse(res, messageEvents(model, block, stop, input));
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            id: `msg_${randomUUID().replace(/-/g, "")}`,
            type: "message",
            role: "assistant",
            model,
            content: [block],
            stop_reason: stop,
            stop_sequence: null,
            usage: { input_tokens: input, output_tokens: 8 },
          }),
        );
      };
      // A real model takes seconds per turn; delayMs stands in for that.
      if (delayMs > 0) setTimeout(answer, delayMs);
      else answer();
    });
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  if (!keepAlive) server.unref();

  return {
    url: `http://${host}:${server.address().port}`,
    requests,
    /** The tool_use ids handed out, in order: what the hook and the connector
     *  should both record. */
    toolUseIds,
    remaining: () => script.length,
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
  const opts = { commands: [], port: 18555, requestsLog: null, canary: null, attemptBash: null, logSystem: false, delayMs: 0 };
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--port") opts.port = Number(argv[++i]);
    else if (argv[i] === "--command") opts.commands.push(argv[++i]);
    else if (argv[i] === "--requests-log") opts.requestsLog = argv[++i];
    else if (argv[i] === "--canary") opts.canary = argv[++i];
    else if (argv[i] === "--attempt-bash") opts.attemptBash = argv[++i];
    else if (argv[i] === "--log-system") opts.logSystem = true;
    else if (argv[i] === "--delay-ms") opts.delayMs = Number(argv[++i]);
    else if (argv[i] === "--input-tokens") opts.inputTokens = Number(argv[++i]);
    else if (argv[i] === "--input-tokens-from") opts.inputTokensFrom = Number(argv[++i]);
    else if (argv[i] === "--log-shape") opts.logShape = true;
    else throw new Error(`unknown argument ${argv[i]}`);
  }
  const api = await startFakeAnthropic({ ...opts, keepAlive: true });
  console.error(`[fake-anthropic] listening on ${api.url} with ${opts.commands.length} scripted command(s)`);
  const stop = () => api.close().then(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
