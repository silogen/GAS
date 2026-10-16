// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One smoke.sh scenario against a running unified gateway: a governed `run`
// over /mcp, then inference calls, then the ledger rows they must have left.
//
//   SMOKE_MCP_TOKEN=T node smoke_client.mjs --port P --db AUDIT_DB --session S \
//     --model M --expect local|frontier|router [--frontier-ready 0|1]

import Database from "better-sqlite3";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const arg = (k, d) => {
  const i = process.argv.indexOf(`--${k}`);
  return i > 0 ? process.argv[i + 1] : d;
};
const port = arg("port");
const token = process.env.SMOKE_MCP_TOKEN || arg("token");
const dbPath = arg("db");
const session = arg("session");
const model = arg("model");
const expect = arg("expect");
const frontierReady = arg("frontier-ready", "0") === "1";

const EASY = "What is the capital of France? Answer in one word.";
const HARD = "Prove that the square root of 2 is irrational, showing every step.";
const prompts = expect === "router" ? { easy: EASY, hard: HARD } : { one: EASY };

const problems = [];
const ok = (cond, msg) => {
  if (!cond) problems.push(msg);
};

const client = new Client({ name: "gas-smoke", version: "1.0.0" });
const transport = new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${port}/mcp`), {
  requestInit: { headers: { Authorization: `Bearer ${token}` } },
});
try {
  await client.connect(transport);
  const res = await client.callTool({ name: "run", arguments: { command: "echo SMOKE_OK" } });
  const text = (res.content || []).map((c) => c.text || "").join("\n");
  ok(/SMOKE_OK/.test(text), `run tool did not return SMOKE_OK: ${text.slice(0, 200)}`);
} catch (e) {
  problems.push(`mcp: ${e.message || e}`);
} finally {
  await client.close().catch(() => {});
}

const status = {};
for (const [kind, text] of Object.entries(prompts)) {
  const r = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "anthropic-version": "2023-06-01", "x-api-key": "local" },
    body: JSON.stringify({ model, max_tokens: 64, messages: [{ role: "user", content: text }] }),
    signal: AbortSignal.timeout(180_000),
  }).catch((e) => ({ status: 0, text: async () => String(e) }));
  status[kind] = r.status;
  if (r.status !== 200) problems.push(`${kind} prompt: HTTP ${r.status} ${(await r.text()).slice(0, 200)}`);
}
await new Promise((r) => setTimeout(r, 500));

const db = new Database(dbPath, { readonly: true });
const rows = db
  .prepare("SELECT data FROM events WHERE event='llm.request' AND session=? ORDER BY id")
  .all(session)
  .map((r) => JSON.parse(r.data));
const tools = db
  .prepare("SELECT COUNT(*) n FROM events WHERE event='axis.toolcall' AND session=? AND json_extract(data,'$.decision')='allow'")
  .get(session).n;
const samples = db.prepare("SELECT COUNT(*) n FROM sqlite_master WHERE name='device_samples'").get().n
  ? db.prepare("SELECT COUNT(*) n FROM device_samples").get().n
  : 0;
db.close();

ok(tools >= 1, "no allowed axis.toolcall in the ledger");
ok(rows.length === Object.keys(prompts).length, `${rows.length} llm.request rows, expected ${Object.keys(prompts).length}`);
const kinds = Object.keys(prompts);
rows.forEach((d, i) => {
  const r = d.routing || {};
  const kind = kinds[i];
  console.log(
    `  ${kind.padEnd(5)} http=${status[kind]} tier=${r.tier} router=${r.enabled ? "on" : "off"} ` +
      `selected=${r.selected_model} decision=${r.decision} trace=${d.trace_id ? "yes" : "no"}`,
  );
  ok(Boolean(d.trace_id), `${kind}: llm.request has no trace_id`);
  if (expect === "local") ok(r.tier === "local" && !r.enabled, `${kind}: expected local with router off`);
  if (expect === "frontier") ok(r.tier === "frontier", `${kind}: expected frontier`);
  if (expect === "router") {
    ok(r.enabled && r.reachable, `${kind}: router not consulted`);
    if (kind === "easy") ok(r.tier === "local", "easy: expected local");
    if (kind === "hard") {
      ok(String(r.selected_model).startsWith("claude-"), "hard: router did not pick a frontier model");
      ok(r.tier === (frontierReady ? "frontier" : "local"), `hard: expected tier ${frontierReady ? "frontier" : "local (no key)"}`);
    }
  }
});
console.log(`  toolcalls=${tools} device_samples=${samples}`);

if (problems.length) {
  for (const p of problems) console.log(`  FAIL ${p}`);
  process.exit(1);
}
console.log("  PASS");
