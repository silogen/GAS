#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Optional Lemonade nudge so the eval can record tokens. Direct Lemonade
// does not write llm.request into the AXIS audit DB. GPU joules stay 0
// unless the response happens to include them (it will not on /v1/messages).

const port = process.env.LEMONADE_PORT || "13305";
const base = process.env.EVAL_LLM_URL || `http://127.0.0.1:${port}`;
const model = process.env.LEMON_MODEL || "Qwen3-8B-GGUF";
const prompt = process.argv[2] || "reply with exactly: EVAL_OK";

const bodyMessages = {
  model,
  max_tokens: 16,
  messages: [{ role: "user", content: prompt }],
};

async function post(path, body) {
  const t0 = Date.now();
  const res = await fetch(`${base}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const duration_ms = Date.now() - t0;
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { ok: res.ok, duration_ms, json, text };
}

function usageOf(json) {
  const u = json?.usage || json?.result?.usage || {};
  return {
    prompt_tokens: Number(u.prompt_tokens || u.input_tokens || 0),
    completion_tokens: Number(u.completion_tokens || u.output_tokens || 0),
  };
}

const msg = await post("/v1/messages", bodyMessages);
let picked = msg;
if (!msg.ok || !(msg.text || "").includes("content")) {
  picked = await post("/api/v1/chat/completions", {
    model,
    max_tokens: 16,
    messages: [{ role: "user", content: prompt }],
  });
}

if (!picked.ok) {
  process.exit(1);
}
const u = usageOf(picked.json);
process.stdout.write(
  `${JSON.stringify({
    duration_ms: picked.duration_ms,
    prompt_tokens: u.prompt_tokens,
    completion_tokens: u.completion_tokens,
    energy_joules: 0,
  })}\n`,
);
