// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// LAYA selector — an OPEN-SOURCE, LOCAL System-1 classifier (@receptron/laya,
// ONNX) that is Jev-compatible: same `questionsFromCatalog` input, same
// { answers: { label: { noul } } } output. A drop-in for the closed-source JEV
// (TypeSafe / Featherless) selector. Selector only: it SCORES labels, it does
// not mint — the broker grants.
//
// SECURITY — why LAYA is preferred over JEV here:
//   * LOCAL: LAYA runs on-box (ONNX), so the untrusted prompt NEVER leaves the
//     machine. JEV POSTs the prompt to a third-party API (api.typesafe.ai /
//     featherless.ai) — prompt exfiltration + an external trust dependency.
//     Open-source means the model/weights are auditable.
//   * PROPOSAL-ONLY: LAYA output is a bounded probability per catalog label, not
//     free text and not authority. A skewed or prompt-injected score can at most
//     propose a WRONG envelope; Remediation (WriteCapable) still needs approval,
//     and AXIS enforces the selected policy. The component that reads untrusted
//     text has no power.
//   * FAIL-CLOSED: any load/classify/timeout error throws; callers
//     (classifyTurn / loadJevScores) fall back to the narrowest envelope
//     (ReadOnly). A classifier outage can never WIDEN capability.
//   * OPTIONAL + PINNED: @receptron/laya is an optional dependency, dynamically
//     imported only when selected; absent → throws → fail-closed. The ~1.7 GB
//     model is downloaded once at load; load it at startup (not per request) and
//     verify/pre-stage it in a trusted environment.

import { questionsFromCatalog } from "./catalog.js";
import { DEFAULT_TOP_FLOOR } from "./catalog_admit.js";

let _instancePromise = null;
let _loaderOverride = null;

/** Test hook: inject a fake Laya loader (returns an object with systemOne). */
export function __setLayaLoaderForTests(fn) {
  _loaderOverride = fn;
  _instancePromise = null;
}

async function defaultLoader() {
  // Optional dependency, dynamic import — absent install throws → fail-closed.
  const mod = await import("@receptron/laya");
  return mod.Laya.load();
}

async function getLaya() {
  if (!_instancePromise) _instancePromise = (_loaderOverride || defaultLoader)();
  try {
    return await _instancePromise;
  } catch (e) {
    _instancePromise = null; // allow a later retry rather than caching the failure
    throw e;
  }
}

function withTimeout(p, ms) {
  return Promise.race([
    Promise.resolve(p),
    new Promise((_, rej) => setTimeout(() => rej(new Error("laya timeout")), ms)),
  ]);
}

/**
 * LAYA scores rank well but rarely clear 0.7 on paraphrased prompts, so the
 * default is the top label (selector_eval_heldout.json). AXIS_SELECTOR_RULE=threshold
 * restores per-label cutoffs.
 */
export function layaSelectionFromEnv(env = {}) {
  const rule = String(env.AXIS_SELECTOR_RULE || "").trim() === "threshold" ? "threshold" : "top";
  const floor = Number(env.AXIS_SELECTOR_FLOOR);
  return {
    rule,
    floor: Number.isFinite(floor) && floor > 0 && floor <= 1 ? floor : DEFAULT_TOP_FLOOR,
    threshold: Number(env.AXIS_JEV_THRESHOLD) || 0.7,
  };
}

/**
 * Score catalog labels for `state` using the local LAYA model. Returns a
 * JEV-shaped object consumed unchanged by decideBroker.
 * @param {{ catalog: object, state: string, threshold?: number, rule?: string, floor?: number, laya?: object, timeoutMs?: number }} args
 */
export async function callLayaLocal({
  catalog,
  state,
  threshold = 0.7,
  rule = "threshold",
  floor = DEFAULT_TOP_FLOOR,
  laya = null,
  timeoutMs = 8000,
} = {}) {
  const questions = questionsFromCatalog(catalog);
  const instance = laya || (await getLaya());
  const result = await withTimeout(instance.systemOne(state, questions), timeoutMs);
  const answers = result?.answers;
  if (!answers || typeof answers !== "object") {
    throw new Error("laya response missing answers");
  }
  // Normalize to { label: { noul } }. Non-numeric/absent noul -> 0 (fail-closed:
  // a missing score never crosses the threshold, so it won't mint capability).
  const normalized = {};
  for (const [label, ans] of Object.entries(answers)) {
    const noul = typeof ans?.noul === "number" ? ans.noul : 0;
    normalized[label] = { noul };
  }
  return {
    live: true,
    replay: false,
    source: "laya",
    model: "laya-system1",
    state,
    threshold,
    rule,
    floor,
    questions: normalized,
    usage: result.usage || null,
  };
}
