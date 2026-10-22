#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Assume-compromise 10240 probe. Does not prompt Claude.
//
//   node mcp_unix_probe.mjs --refuse -- echo RECEIPT_OK
//     handleRun with AXIS_ADMISSION_REFUSE=1. Exec must not run (no receipt).
//
//   AXIS_CHANNEL_DIR=... GATEWAY_MCP_TOKEN=... node mcp_unix_probe.mjs [--authority N] -- <command>
//     JSON-RPC `tools/call` run on the gateway unix HTTP socket (Stage 3 channel).
//     Invalid-negative of --refuse: identical command, with a receipt.
//     --authority is a catalog role_id (PIP). --expect-blocked succeeds only on
//     `[blocked]` (next-admit refuse). --claim-lease is a guest-controlled
//     lease_id on the body; the schema strips it. --channel-lease L103 uses
//     lease.L103.sock (Phase D per-lease channels). Uses node:http only. Halo
//     Node 22.23.3 has neither npm `undici` nor `node:undici`.

import http from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const raw = process.argv.slice(2);
let refuse = false;
let expectBlocked = false;
let authority;
let claimLease;
let channelLease;
const rest = [];
for (let i = 0; i < raw.length; i += 1) {
  const a = raw[i];
  if (a === "--") {
    rest.push(...raw.slice(i + 1));
    break;
  }
  if (a === "--refuse") {
    refuse = true;
    continue;
  }
  if (a === "--expect-blocked") {
    expectBlocked = true;
    continue;
  }
  if (a === "--authority") {
    authority = raw[i + 1];
    i += 1;
    continue;
  }
  if (a === "--claim-lease") {
    claimLease = raw[i + 1];
    i += 1;
    continue;
  }
  if (a === "--channel-lease") {
    channelLease = raw[i + 1];
    i += 1;
    continue;
  }
  rest.push(a);
}
const command = rest.join(" ").trim() || "echo RECEIPT_OK";

if (refuse) {
  const dir = await mkdtemp(join(tmpdir(), "hvm-refuse-"));
  try {
    const { handleRun } = await import("../gateway/tool_plane/run_handler.js");
    const { SessionIdentity } = await import("../gateway/tool_plane/identity.js");
    const { JsonlFallbackSink } = await import("../gateway/tool_plane/fallback_sink.js");
    let execCalls = 0;
    const sink = {
      ok: () => true,
      emit() {},
      close() {},
    };
    const out = await handleRun({
      command,
      identity: new SessionIdentity({
        AXIS_SESSION: "hvm-refuse",
        AXIS_USER: "test",
        AXIS_TENANT: "t",
        AXIS_LEASE_ID: "hvm-refuse-lease",
      }),
      seq: 0,
      trace: null,
      sink,
      fallback: new JsonlFallbackSink({ filePath: join(dir, "fallback.jsonl") }),
      env: { AXIS_ADMISSION_REFUSE: "1" },
      exec: async () => {
        execCalls += 1;
        return {
          code: 0,
          stdout: "SHOULD_NOT_RUN",
          stderr: "",
          stdoutRaw: "",
          stderrRaw: "",
          timedOut: false,
          durationMs: 1,
        };
      },
    });
    if (execCalls !== 0) {
      console.error("FAIL: AXIS started without receipt (exec was called)");
      process.exit(1);
    }
    if (out.receipt) {
      console.error("FAIL: refuse path returned a receipt");
      process.exit(1);
    }
    if (out.event?.admission?.decision !== "refuse") {
      console.error(`FAIL: expected admission refuse, got ${JSON.stringify(out.event?.admission)}`);
      process.exit(1);
    }
    console.log("NO_RECEIPT_NO_AXIS");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
  process.exit(0);
}

const dir = String(process.env.AXIS_CHANNEL_DIR || "").trim();
const token = String(process.env.GATEWAY_MCP_TOKEN || "").trim();
const sock = channelLease ? join(dir, `lease.${channelLease}.sock`) : join(dir, "http.sock");
if (!dir || !token) {
  console.error("usage: AXIS_CHANNEL_DIR=... GATEWAY_MCP_TOKEN=... node mcp_unix_probe.mjs [--authority N] -- <command>");
  process.exit(2);
}

function parseMcpBody(rawBody) {
  const trimmed = String(rawBody || "").trim();
  if (!trimmed) throw new Error("empty MCP response");
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return JSON.parse(trimmed);
  let last = null;
  for (const block of trimmed.split(/\r?\n\r?\n/)) {
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
    }
    const data = dataLines.join("\n").trim();
    if (!data || data === "[DONE]") continue;
    last = JSON.parse(data);
  }
  if (last) return last;
  throw new Error(`unparseable MCP response: ${trimmed.slice(0, 240)}`);
}

function mcpPost(message) {
  const payload = Buffer.from(JSON.stringify(message));
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath: sock,
        path: "/mcp",
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          authorization: `Bearer ${token}`,
          "content-length": payload.length,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            raw: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    req.end(payload);
  });
}

async function mcpRpc(message) {
  const { status, raw: body } = await mcpPost(message);
  if (status >= 400) {
    throw new Error(`mcp http ${status}: ${body.slice(0, 300)}`);
  }
  return parseMcpBody(body);
}

const listed = await mcpRpc({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} });
if (listed.error) {
  console.error("FAIL: tools/list", listed.error);
  process.exit(1);
}
const tools = (listed.result?.tools || []).map((t) => t.name);
if (!tools.includes("run")) {
  console.error("FAIL: gateway did not expose run; got", tools);
  process.exit(1);
}

const runArgs = { command };
if (authority !== undefined && authority !== "") {
  const n = Number(authority);
  runArgs.authority = Number.isInteger(n) ? n : authority;
}
if (claimLease) runArgs.lease_id = claimLease;

const called = await mcpRpc({
  jsonrpc: "2.0",
  id: 2,
  method: "tools/call",
  params: { name: "run", arguments: runArgs },
});
if (called.error) {
  console.error(JSON.stringify(called.error));
  process.exit(1);
}
const text = (called.result?.content || []).map((c) => c.text || "").join("\n");
const blocked = /\[blocked\]/.test(text);
if (expectBlocked) {
  if (!blocked) {
    console.error("FAIL: expected [blocked] next-admit, got:", text);
    process.exit(1);
  }
  process.stdout.write(text.endsWith("\n") ? text : `${text}\n`);
  process.exit(0);
}
if (blocked || called.result?.isError) {
  console.error(text);
  process.exit(1);
}
process.stdout.write(text.endsWith("\n") ? text : `${text}\n`);
