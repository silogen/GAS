// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// scripts/lib/request_timing.mjs (the timing a gateway under test logs) and
// the timeline scripts/defenseclaw_session_latency.mjs reads from it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { analyzeSession, unionMs } from "../scripts/defenseclaw_session_latency.mjs";

const PRELOAD = fileURLToPath(new URL("../scripts/lib/request_timing.mjs", import.meta.url));

test("unionMs counts time covered by any interval once", () => {
  assert.equal(unionMs([]), 0);
  assert.equal(unionMs([[0, 10], [5, 15], [20, 30]]), 25);
  assert.equal(unionMs([[20, 30], [0, 40]]), 40);
});

test("a session's timeline: model, DefenseClaw by event, harness, tool calls and turnaround", () => {
  const dc = "127.0.0.1:18970";
  const timing = [
    { k: "serve", path: "/v1/messages", m: "POST", t0: 0, t2: 1000 },
    { k: "fetch", host: dc, path: "/api/v1/claude-code/hook", ev: "UserPromptSubmit", t0: 10, t1: 55, t2: 60 },
    { k: "fetch", host: dc, path: "/health", ev: null, t0: 60, t1: 62, t2: 62 },
    { k: "fetch", host: "llm.example:443", path: "/v1/messages", ev: null, t0: 100, t1: 300, t2: 900 },
    { k: "serve", path: "/mcp", m: "POST", t0: 1010, t2: 1100 },
    { k: "fetch", host: dc, path: "/api/v1/claude-code/hook", ev: "PreToolUse", t0: 1012, t1: 1030, t2: 1030 },
    { k: "fetch", host: dc, path: "/api/v1/claude-code/hook", ev: "PostToolUse", t0: 1080, t1: 1095, t2: 1095 },
    { k: "serve", path: "/v1/messages", m: "POST", t0: 1105, t2: 2000 },
    { k: "fetch", host: dc, path: "/api/v1/inspect/tool", ev: "message:prompt", t0: 1106, t1: 1116, t2: 1116 },
    { k: "fetch", host: "llm.example:443", path: "/v1/messages", ev: null, t0: 1150, t1: 1400, t2: 1990 },
    // A handshake on /mcp is not a tool call; a GET stream is not on the path.
    { k: "serve", path: "/mcp", m: "POST", t0: -50, t2: -40 },
    { k: "serve", path: "/mcp", m: "GET", t0: -40, t2: 2100 },
    // Sent as the gateway closes, inside no harness request.
    { k: "fetch", host: dc, path: "/api/v1/claude-code/hook", ev: "SessionEnd", t0: 2150, t1: 2170, t2: 2170 },
  ];
  const s = analyzeSession({ timing, wallMs: 2200, dcHost: dc, gatewayHost: "127.0.0.1:13400" });
  assert.equal(s.modelMs, 800 + 840);
  assert.equal(s.modelRequests, 2);
  assert.equal(s.dcRequests, 6);
  assert.equal(s.dcMs, 50 + 2 + 18 + 15 + 10 + 20);
  assert.equal(s.dcPathMs, 50 + 2 + 18 + 15 + 10, "SessionEnd at close is not on the path");
  assert.deepEqual(s.dcByEvent.PreToolUse, { n: 1, ms: 18 });
  assert.deepEqual(s.dcByEvent["/health"], { n: 1, ms: 2 });
  assert.equal(s.toolCalls, 1);
  assert.equal(s.toolCallMs, 90);
  assert.deepEqual(s.turnaroundMs, [5]);
  assert.equal(s.reportMs, 15);
  // The 15 ms report fits in the 5 ms turnaround plus the 10 ms screen before the model's request.
  assert.equal(s.overlapMs, 15);
  assert.equal(s.gatewayMs, 1000 + 90 + 895 + 10);
  assert.equal(s.harnessMs, 2200 - s.gatewayMs);
});

test("the preload logs each request served and each fetch made, with a hook body's event, never its content", async () => {
  const dir = await mkdtemp(join(tmpdir(), "request-timing-"));
  try {
    const log = join(dir, "timing.jsonl");
    const app = join(dir, "app.mjs");
    await writeFile(
      app,
      `import { createServer } from "node:http";
const server = createServer((req, res) => {
  let b = "";
  req.on("data", (c) => (b += c));
  req.on("end", () => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ action: "allow", got: b.length })); });
});
server.listen(0, "127.0.0.1", async () => {
  const { port } = server.address();
  const res = await fetch("http://127.0.0.1:" + port + "/api/v1/claude-code/hook", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ hook_event_name: "PreToolUse", tool_input: { command: "cat secret-token-xyz" } }),
  });
  await res.json();
  server.close();
});
`,
    );
    const r = spawnSync(process.execPath, ["--import", pathToFileURL(PRELOAD).href, app], {
      env: { ...process.env, GAS_TIMING_LOG: log },
      encoding: "utf8",
      timeout: 20000,
    });
    assert.equal(r.status, 0, r.stderr);
    const text = await readFile(log, "utf8");
    assert.ok(!text.includes("secret-token-xyz"), "no content in the log");
    const records = text.trim().split("\n").map((l) => JSON.parse(l));
    const served = records.find((x) => x.k === "serve");
    const fetched = records.find((x) => x.k === "fetch");
    assert.equal(served.path, "/api/v1/claude-code/hook");
    assert.equal(served.m, "POST");
    assert.equal(fetched.ev, "PreToolUse");
    assert.equal(fetched.m, "POST");
    assert.equal(fetched.s, 200);
    assert.ok(fetched.t0 <= fetched.t1 && fetched.t1 <= fetched.t2, "start, headers, end in order");
    assert.ok(served.t0 >= fetched.t0 && served.t2 <= fetched.t2, "the request served lies inside the fetch that made it");
  } finally {
    await rm(dir, { recursive: true, force: true, maxRetries: 5 });
  }
});
