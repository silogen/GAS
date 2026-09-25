// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// System One proposer: POST { model, state, questions } → { model, answers, usage }.
// TypeSafe: /v1/systemone. Simple Jev: /v1/classifier (not Jev weights).
// Selector only. It does not mint.

import tls from "node:tls";
import { questionsFromCatalog } from "./catalog.js";

const TYPESAFE_BASE = "https://api.typesafe.ai";
const TYPESAFE_MODEL = "jev-1.13.0";
const SIMPLE_JEV_BASE = "https://simple-jev-demo-api.featherless.ai";
const SIMPLE_JEV_MODEL = "featherless-ai/gemma-4-26B-A4B-classifier";
const DEFAULT_THRESHOLD = 0.7;
const FETCH_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) DesksideGateway/catalog-jev";

function trustSystemCas() {
  if (
    typeof tls.getCACertificates !== "function" ||
    typeof tls.setDefaultCACertificates !== "function"
  ) {
    return;
  }
  try {
    const bundled = tls.getCACertificates("default") || [];
    const system = tls.getCACertificates("system") || [];
    tls.setDefaultCACertificates([...bundled, ...system]);
  } catch {
    /* leave Node defaults */
  }
}
trustSystemCas();

function resolveTransport({
  apiKey = process.env.TYPESAFE_API_KEY,
  baseUrl = process.env.TYPESAFE_BASE_URL,
} = {}) {
  if (apiKey && !baseUrl) {
    return {
      name: "typesafe-jev",
      url: `${TYPESAFE_BASE}/v1/systemone`,
      model: process.env.TYPESAFE_DEFAULT_MODEL || TYPESAFE_MODEL,
      headers: {
        Authorization: `Bearer ${apiKey}`,
        "Content-Type": "application/json",
        "User-Agent": FETCH_UA,
      },
    };
  }
  if (baseUrl) {
    const root = String(baseUrl).replace(/\/$/, "");
    const path =
      root.endsWith("/v1/classifier") || root.endsWith("/v1/systemone")
        ? root
        : `${root}/v1/systemone`;
    const headers = {
      "Content-Type": "application/json",
      "User-Agent": FETCH_UA,
    };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    return {
      name: "systemone-compat",
      url: path,
      model: process.env.TYPESAFE_DEFAULT_MODEL || TYPESAFE_MODEL,
      headers,
    };
  }
  return {
    name: "simple-jev",
    url: `${(process.env.SIMPLE_JEV_BASE || SIMPLE_JEV_BASE).replace(/\/$/, "")}/v1/classifier`,
    model: process.env.SIMPLE_JEV_MODEL || SIMPLE_JEV_MODEL,
    headers: { "Content-Type": "application/json", "User-Agent": FETCH_UA },
  };
}

function isRetryableScoreFail(err) {
  const msg = String(err?.message || err);
  return /nine finite logits|finite logit/i.test(msg) || /HTTP 429|HTTP 529/.test(msg);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function noulQuestionsForSimpleJev(questions) {
  const out = {};
  for (const [id, q] of Object.entries(questions)) {
    out[id] = { type: q.type, instructions: q.instructions };
  }
  return out;
}

async function postSystemOne(transport, body) {
  let res;
  try {
    res = await fetch(transport.url, {
      method: "POST",
      headers: transport.headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(60000),
    });
  } catch (e) {
    const code = e.cause?.code || e.code || "";
    const hint =
      code === "UNABLE_TO_GET_ISSUER_CERT_LOCALLY"
        ? " Node is not trusting the Windows cert store. Retry with node --use-system-ca."
        : "";
    throw new Error(
      `${transport.name} fetch failed ${transport.url}${code ? ` (${code})` : ""}: ${e.message}.${hint}`,
    );
  }
  const text = await res.text();
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text };
  }
  if (!res.ok) {
    const detail =
      parsed?.error?.message || parsed?.error || parsed?.message || parsed?.detail || text.slice(0, 400);
    throw new Error(`${transport.name} HTTP ${res.status}: ${detail}`);
  }
  if (!parsed?.answers || typeof parsed.answers !== "object") {
    throw new Error(`${transport.name} response missing answers`);
  }
  return parsed;
}

async function postSystemOneRetry(transport, body, attempts = 4) {
  let last;
  for (let i = 0; i < attempts; i++) {
    try {
      return await postSystemOne(transport, body);
    } catch (e) {
      last = e;
      if (!isRetryableScoreFail(e) || i === attempts - 1) throw e;
      await sleep(400 * 2 ** i);
    }
  }
  throw last;
}

async function postQuestionsIsolated(transport, { model, state, questions }) {
  const answers = {};
  const usage = { input_tokens: 0, output_tokens: 0 };
  let answeredModel = model;
  for (const [id, question] of Object.entries(questions)) {
    const one = await postSystemOneRetry(transport, {
      model,
      state,
      questions: { [id]: question },
    });
    Object.assign(answers, one.answers);
    answeredModel = one.model || answeredModel;
    usage.input_tokens += one.usage?.input_tokens || 0;
    usage.output_tokens += one.usage?.output_tokens || 0;
    await sleep(300);
  }
  return { model: answeredModel, answers, usage, isolated: true };
}

export async function callJevLive({
  catalog,
  state,
  threshold = DEFAULT_THRESHOLD,
  apiKey = process.env.TYPESAFE_API_KEY,
  baseUrl = process.env.TYPESAFE_BASE_URL,
} = {}) {
  const transport = resolveTransport({ apiKey, baseUrl });
  const questions = questionsFromCatalog(catalog);
  const wireQuestions =
    transport.name === "simple-jev" ? noulQuestionsForSimpleJev(questions) : questions;
  const body = { model: transport.model, state, questions: wireQuestions };
  let parsed;
  let isolated = false;
  try {
    parsed = await postSystemOneRetry(transport, body);
  } catch (e) {
    if (transport.name === "simple-jev" && isRetryableScoreFail(e)) {
      parsed = await postQuestionsIsolated(transport, {
        model: transport.model,
        state,
        questions: wireQuestions,
      });
      isolated = true;
    } else {
      throw e;
    }
  }

  return {
    live: true,
    replay: false,
    source: transport.name,
    model: parsed.model || transport.model,
    requested_model: transport.model,
    endpoint: transport.url,
    captured: new Date().toISOString().slice(0, 10),
    note:
      transport.name === "typesafe-jev"
        ? "Live TypeSafe System One call. Selector only; it did not mint."
        : "Live System One-compatible call (not TypeSafe Jev weights). Selector only; it did not mint.",
    state,
    threshold,
    questions: parsed.answers,
    usage: parsed.usage || null,
    isolated,
    request_questions: wireQuestions,
  };
}

export { DEFAULT_THRESHOLD, resolveTransport };
